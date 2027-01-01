//! `clearadi-server` — standalone pure-Rust Anisette v1/v3 HTTP server backed
//! by ClearADI (`apple-adi` + `imsg::adi_provision`).
//!
//! Zero Apple binaries, zero `.so` libraries, zero Android APK downloads, and
//! zero CPU emulators. Drop-in compatible with Anisette v1 (`GET /`) and
//! Anisette v3 (`GET`/`POST /v3/get_headers`) clients.

use imsg::adi_provision::{provision_direct, DeviceHeaders};
use imsg::anisette::{AnisetteConfig, AnisetteProvider, DirectAnisette};
use imsg::error::{IMessageError, Result};
use rand::RngCore;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_HTTP_REQ_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
struct ServerOptions {
    bind: String,
    state_dir: PathBuf,
    bearer_token: Option<String>,
    auto_provision: bool,
    allow_remote_provision: bool,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PersistedDevice {
    unique_device_id: String,
    server_friendly_description: String,
    local_user_uuid: String,
    #[serde(default)]
    adi_identifier: String,
    #[serde(default)]
    rinfo: String,
    #[serde(default = "default_timezone")]
    timezone: String,
    #[serde(default = "default_locale")]
    locale: String,
    #[serde(default)]
    serial_number: String,
}

fn default_timezone() -> String {
    "UTC".to_string()
}

fn default_locale() -> String {
    "en_US".to_string()
}

impl PersistedDevice {
    fn to_config(&self) -> AnisetteConfig {
        AnisetteConfig {
            adi_identifier: self.adi_identifier.clone(),
            ds_id: -2,
            routing_info: self.rinfo.clone(),
            local_user_uuid: self.local_user_uuid.clone(),
            device_id: self.unique_device_id.clone(),
            serial_number: self.serial_number.clone(),
            timezone: if self.timezone.is_empty() {
                "UTC".into()
            } else {
                self.timezone.clone()
            },
            locale: if self.locale.is_empty() {
                "en_US".into()
            } else {
                self.locale.clone()
            },
            client_info: self.server_friendly_description.clone(),
        }
    }
}

struct SharedState {
    provider: Mutex<DirectAnisette>,
    state_dir: PathBuf,
    bearer_token: Option<String>,
    allow_remote_provision: bool,
    active_conns: AtomicUsize,
}

struct ActiveConnGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &AtomicUsize) -> Option<ActiveConnGuard<'_>> {
    loop {
        let cur = counter.load(Ordering::Acquire);
        if cur >= MAX_CONCURRENT_CONNS {
            return None;
        }
        if counter
            .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Some(ActiveConnGuard(counter));
        }
    }
}

fn is_loopback_bind(addr: &str) -> bool {
    let host = if let Some(rest) = addr.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if addr.matches(':').count() == 1 {
        addr.split(':').next().unwrap_or(addr)
    } else {
        addr
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn default_state_dir() -> PathBuf {
    for var in ["CLEARADI_STATE_DIR", "IMSG_STATE_DIR", "LIVE_STATE_DIR"] {
        if let Ok(v) = std::env::var(var) {
            if !v.trim().is_empty() {
                return PathBuf::from(v);
            }
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("clearadi");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/clearadi");
    }
    PathBuf::from(".clearadi-state")
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_json_0600(path: &Path, val: &Value) -> Result<()> {
    let mut suffix = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut suffix);
    let tmp = path.with_extension(format!(
        "tmp-{}-{}",
        std::process::id(),
        hex::encode(suffix)
    ));
    let body = serde_json::to_string_pretty(val)
        .map_err(|e| IMessageError::Storage(format!("encode {}: {e}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, body.as_bytes())?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn load_provider(dir: &Path) -> Result<Option<DirectAnisette>> {
    let dev_path = dir.join("device.json");
    let state_path = dir.join("direct-state.json");
    if !dev_path.exists() || !state_path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&dev_path)?;
    let dev: PersistedDevice = serde_json::from_str(&raw)
        .map_err(|e| IMessageError::Storage(format!("parse {}: {e}", dev_path.display())))?;
    DirectAnisette::load_state(&state_path, dev.to_config())
}

fn provision_and_save(dir: &Path) -> Result<DirectAnisette> {
    ensure_dir_0700(dir)?;
    let headers = DeviceHeaders::generate();
    let provisioned = provision_direct(-2, &headers)?;
    let mut adi_id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut adi_id);
    let persisted = PersistedDevice {
        unique_device_id: headers.unique_device_id,
        server_friendly_description: headers.server_friendly_description,
        local_user_uuid: headers.local_user_uuid,
        adi_identifier: hex::encode(adi_id),
        rinfo: provisioned.rinfo.clone(),
        timezone: "UTC".into(),
        locale: "en_US".into(),
        serial_number: String::new(),
    };
    let dev_val = serde_json::to_value(&persisted)
        .map_err(|e| IMessageError::Storage(format!("encode device.json: {e}")))?;
    write_json_0600(&dir.join("device.json"), &dev_val)?;
    let ani = DirectAnisette::new(persisted.to_config(), provisioned);
    ani.save_state(&dir.join("direct-state.json"))?;
    Ok(ani)
}

fn headers_json_v1(provider: &mut DirectAnisette) -> Result<Value> {
    let data = provider.get_data()?;
    let mut map = serde_json::Map::new();
    map.insert("X-Apple-I-MD".into(), json!(data.one_time_password));
    map.insert("X-Apple-I-MD-M".into(), json!(data.machine_id));
    map.insert(
        "X-Apple-I-MD-RINFO".into(),
        json!(data.routing_info_decimal()),
    );
    map.insert("X-Apple-I-MD-LU".into(), json!(data.local_user_uuid));
    map.insert("X-Mme-Device-Id".into(), json!(data.device_id));
    map.insert(
        "X-MMe-Client-Info".into(),
        json!(data.client_info_or_default()),
    );
    map.insert("X-Apple-I-Client-Time".into(), json!(data.client_time));
    map.insert("X-Apple-I-TimeZone".into(), json!(data.timezone));
    map.insert("X-Apple-Locale".into(), json!(data.locale));
    if !data.serial_number.is_empty() {
        map.insert("X-Apple-I-SRL-NO".into(), json!(data.serial_number));
    }
    Ok(Value::Object(map))
}

fn headers_json_v3(provider: &mut DirectAnisette) -> Result<Value> {
    let mut obj = match headers_json_v1(provider)? {
        Value::Object(m) => m,
        _ => unreachable!(),
    };
    obj.insert("result".into(), json!("Headers"));
    Ok(Value::Object(obj))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn check_bearer_auth(headers: &[(String, String)], expected: Option<&str>) -> bool {
    let Some(token) = expected else {
        return true;
    };
    let expected_hdr = format!("Bearer {token}");
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| ct_eq_str(v.trim(), &expected_hdr))
        .unwrap_or(false)
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<ParsedHttpRequest>> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(None);
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > MAX_HTTP_REQ_BYTES {
            return Ok(None);
        }
    };

    let head = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head.lines();
    let first = match lines.next() {
        Some(l) => l,
        None => return Ok(None),
    };
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_string();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }

    if content_length > MAX_HTTP_REQ_BYTES {
        return Ok(None);
    }
    let mut body_read = raw.len().saturating_sub(header_end);
    while body_read < content_length {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        body_read += n;
    }

    Ok(Some(ParsedHttpRequest {
        method,
        path,
        headers,
    }))
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
) -> std::io::Result<()> {
    let payload = body.to_string();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {payload}",
        payload.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn handle_connection(mut stream: TcpStream, state: &SharedState) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let req = match read_http_request(&mut stream) {
        Ok(Some(r)) => r,
        _ => return,
    };

    if req.path == "/healthz" {
        if req.method == "HEAD" {
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
            return;
        }
        if req.method != "GET" {
            let _ = write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &json!({"error": "method not allowed"}),
            );
            return;
        }
        let _ = write_json_response(
            &mut stream,
            200,
            "OK",
            &json!({"ok": true, "provisioned": true, "version": VERSION}),
        );
        return;
    }

    if !check_bearer_auth(&req.headers, state.bearer_token.as_deref()) {
        let _ = write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &json!({"result": "Unauthorized", "error": "missing or invalid Bearer token"}),
        );
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") | ("GET", "/anisette") => {
            let mut guard = match state.provider.lock() {
                Ok(g) => g,
                Err(_) => {
                    let _ = write_json_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"error": "provider mutex poisoned"}),
                    );
                    return;
                }
            };
            match headers_json_v1(&mut guard) {
                Ok(val) => {
                    let _ = write_json_response(&mut stream, 200, "OK", &val);
                }
                Err(e) => {
                    let _ = write_json_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"error": e.to_string()}),
                    );
                }
            }
        }
        ("GET", "/v3/get_headers") | ("POST", "/v3/get_headers") => {
            let mut guard = match state.provider.lock() {
                Ok(g) => g,
                Err(_) => {
                    let _ = write_json_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"result": "GetHeadersError", "message": "provider mutex poisoned"}),
                    );
                    return;
                }
            };
            match headers_json_v3(&mut guard) {
                Ok(val) => {
                    let _ = write_json_response(&mut stream, 200, "OK", &val);
                }
                Err(e) => {
                    let _ = write_json_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"result": "GetHeadersError", "message": e.to_string()}),
                    );
                }
            }
        }
        ("POST", "/v3/provision") => {
            if !state.allow_remote_provision {
                let _ = write_json_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    &json!({"error": "remote provisioning is disabled (pass --allow-remote-provision to enable)"}),
                );
                return;
            }
            match provision_and_save(&state.state_dir) {
                Ok(fresh) => {
                    if let Ok(mut guard) = state.provider.lock() {
                        *guard = fresh;
                    }
                    let _ = write_json_response(
                        &mut stream,
                        200,
                        "OK",
                        &json!({"result": "Provisioned", "ok": true}),
                    );
                }
                Err(e) => {
                    let _ = write_json_response(
                        &mut stream,
                        500,
                        "Internal Server Error",
                        &json!({"result": "ProvisionError", "message": e.to_string()}),
                    );
                }
            }
        }
        (_, "/" | "/anisette" | "/v3/get_headers" | "/v3/provision") => {
            let _ = write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &json!({"error": "method not allowed"}),
            );
        }
        _ => {
            let _ = write_json_response(
                &mut stream,
                404,
                "Not Found",
                &json!({"error": "not found"}),
            );
        }
    }
}

fn serve_listener(listener: TcpListener, state: Arc<SharedState>) -> std::io::Result<()> {
    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        if state.active_conns.load(Ordering::Acquire) >= MAX_CONCURRENT_CONNS {
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let _ = write_json_response(
                &mut stream,
                503,
                "Service Unavailable",
                &json!({"error": "server busy; too many concurrent connections"}),
            );
            continue;
        }
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            let Some(_guard) = try_acquire_conn(&shared.active_conns) else {
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                let _ = write_json_response(
                    &mut stream,
                    503,
                    "Service Unavailable",
                    &json!({"error": "server busy; too many concurrent connections"}),
                );
                return;
            };
            handle_connection(stream, &shared);
        });
    }
    Ok(())
}

fn print_usage() {
    println!(
        "\
clearadi-server {VERSION} — Pure-Rust Anisette v1/v3 HTTP server (zero Apple binaries)

USAGE:
  clearadi-server [serve] [OPTIONS]
  clearadi-server provision [--state-dir <DIR>] [--force]
  clearadi-server headers   [--state-dir <DIR>]

OPTIONS:
  --bind <ADDR>               Listen address (default: 127.0.0.1:6969, env: CLEARADI_BIND)
  --state-dir <DIR>           Persistent 0600 state directory (env: CLEARADI_STATE_DIR)
  --token-file <PATH>         Read Bearer token from a 0600 file (env: CLEARADI_TOKEN_FILE)
                              Token may also come from CLEARADI_TOKEN; never pass --token
  --no-auto-provision         Fail on startup if state is missing instead of provisioning
  --allow-remote-provision    Enable POST /v3/provision to rotate device identity

Non-loopback binds require a Bearer token and refuse to start without one.
  -V, --version               Print version and exit
  -h, --help                  Print this help message

ENDPOINTS:
  GET  /healthz               Health check JSON (unauthenticated)
  GET  /                      Anisette v1 headers JSON (SideStore, AltServer, FindMy.py)
  GET  /anisette              Alias for GET /
  GET|POST /v3/get_headers    Anisette v3 protocol response ({{\"result\":\"Headers\",...}})
  POST /v3/provision          Rotate identity (requires --allow-remote-provision)
"
    );
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn argv_has_flag(args: &[String], name: &str) -> bool {
    let eq = format!("{name}=");
    args.iter().any(|a| a == name || a.starts_with(&eq))
}

fn reject_token_argv(args: &[String]) -> Result<()> {
    if argv_has_flag(args, "--token") {
        return Err(IMessageError::Auth(
            "--token is rejected because argv is visible in process listings and shell history; \
             use CLEARADI_TOKEN or --token-file <PATH>"
                .into(),
        ));
    }
    Ok(())
}

fn read_token_file(path: &Path) -> Result<String> {
    let raw = imsg::store::read_private_nofollow(path)
        .map_err(|e| IMessageError::Auth(format!("read --token-file {}: {e}", path.display())))?;
    let raw = String::from_utf8(raw)
        .map_err(|e| IMessageError::Auth(format!("read --token-file {}: {e}", path.display())))?;
    Ok(raw.trim_end_matches(['\r', '\n']).to_string())
}

fn resolve_bearer_token(args: &[String]) -> Result<Option<String>> {
    reject_token_argv(args)?;
    if argv_has_flag(args, "--token-file") {
        let Some(path) = flag_val(args, "--token-file") else {
            return Err(IMessageError::Auth("usage: --token-file <PATH>".into()));
        };
        let token = read_token_file(Path::new(&path))?;
        if token.trim().is_empty() {
            return Ok(None);
        }
        return Ok(Some(token));
    }
    if let Ok(path) = std::env::var("CLEARADI_TOKEN_FILE") {
        if !path.trim().is_empty() {
            let token = read_token_file(Path::new(path.trim()))?;
            if token.trim().is_empty() {
                return Ok(None);
            }
            return Ok(Some(token));
        }
    }
    Ok(std::env::var("CLEARADI_TOKEN")
        .ok()
        .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
        .filter(|t| !t.trim().is_empty()))
}

fn validate_serve_options(opts: &ServerOptions) -> Result<()> {
    if !is_loopback_bind(&opts.bind) && opts.bearer_token.is_none() {
        return Err(IMessageError::Auth(format!(
            "refusing to bind non-loopback address {} without a Bearer token; set CLEARADI_TOKEN or --token-file",
            opts.bind
        )));
    }
    if opts.allow_remote_provision && opts.bearer_token.is_none() {
        return Err(IMessageError::Auth(
            "--allow-remote-provision requires CLEARADI_TOKEN or --token-file to prevent unauthenticated identity rotation".into(),
        ));
    }
    Ok(())
}

fn classify_subcommand(arg1: Option<&str>) -> std::result::Result<&str, String> {
    match arg1 {
        None | Some("serve") => Ok("serve"),
        Some(flag) if flag.starts_with('-') => Ok("serve"),
        Some("provision") => Ok("provision"),
        Some("headers") => Ok("headers"),
        Some(other) => Err(other.to_string()),
    }
}

fn run() -> Result<i32> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage();
        return Ok(0);
    }
    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("clearadi-server {VERSION}");
        return Ok(0);
    }

    let sub = match classify_subcommand(args.get(1).map(String::as_str)) {
        Ok(s) => s,
        Err(unknown) => {
            eprintln!(
                "error: unknown subcommand '{unknown}' (expected: serve, provision, headers)"
            );
            print_usage();
            return Ok(64);
        }
    };
    let state_dir = flag_val(&args, "--state-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_state_dir);

    match sub {
        "provision" => {
            let force = args.iter().any(|a| a == "--force");
            if !force && load_provider(&state_dir)?.is_some() {
                println!(
                    "already provisioned in {} (pass --force to rotate identity)",
                    state_dir.display()
                );
                return Ok(0);
            }
            let _ = provision_and_save(&state_dir)?;
            println!("provisioned ClearADI state in {}", state_dir.display());
            Ok(0)
        }
        "headers" => {
            let mut provider = load_provider(&state_dir)?.ok_or_else(|| {
                IMessageError::Anisette(format!(
                    "not provisioned in {}; run `clearadi-server provision` first",
                    state_dir.display()
                ))
            })?;
            let val = headers_json_v1(&mut provider)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&val).expect("serialize headers")
            );
            Ok(0)
        }
        _ => {
            let bind = flag_val(&args, "--bind")
                .or_else(|| std::env::var("CLEARADI_BIND").ok())
                .unwrap_or_else(|| "127.0.0.1:6969".into());
            let bearer_token = resolve_bearer_token(&args)?;
            let opts = ServerOptions {
                bind,
                state_dir,
                bearer_token,
                auto_provision: !args.iter().any(|a| a == "--no-auto-provision"),
                allow_remote_provision: args.iter().any(|a| a == "--allow-remote-provision"),
            };
            validate_serve_options(&opts)?;

            let provider = match load_provider(&opts.state_dir)? {
                Some(p) => p,
                None if opts.auto_provision => {
                    eprintln!(
                        "clearadi-server: provisioning fresh ClearADI identity in {}...",
                        opts.state_dir.display()
                    );
                    provision_and_save(&opts.state_dir)?
                }
                None => {
                    return Err(IMessageError::Anisette(format!(
                        "no ClearADI state in {} and --no-auto-provision was set",
                        opts.state_dir.display()
                    )));
                }
            };

            let listener = TcpListener::bind(&opts.bind)
                .map_err(|e| IMessageError::Network(format!("bind {}: {e}", opts.bind)))?;
            eprintln!(
                "clearadi-server {VERSION} listening on http://{} (state: {}, auth: {})",
                opts.bind,
                opts.state_dir.display(),
                if opts.bearer_token.is_some() {
                    "bearer-token"
                } else {
                    "none"
                }
            );
            let shared = Arc::new(SharedState {
                provider: Mutex::new(provider),
                state_dir: opts.state_dir,
                bearer_token: opts.bearer_token,
                allow_remote_provision: opts.allow_remote_provision,
                active_conns: AtomicUsize::new(0),
            });
            serve_listener(listener, shared)?;
            Ok(0)
        }
    }
}

fn main() {
    match run() {
        Ok(0) => {}
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use imsg::adi_provision::DirectProvisioned;

    fn test_provider() -> DirectAnisette {
        let cfg = AnisetteConfig {
            adi_identifier: "0102030405060708".into(),
            ds_id: -2,
            routing_info: "17106176".into(),
            local_user_uuid: "AA".repeat(32),
            device_id: "11111111-2222-4333-8444-555555555555".into(),
            serial_number: String::new(),
            timezone: "UTC".into(),
            locale: "en_US".into(),
            client_info: "<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                .into(),
        };
        let prov = DirectProvisioned {
            metadata: vec![0x11; 16],
            client_secret: [0x22; 32],
            mid: [0x33; 60],
            rinfo: "17106176".into(),
        };
        DirectAnisette::new(cfg, prov)
    }

    fn http_call(addr: std::net::SocketAddr, req: &str) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    #[test]
    fn localhost_server_serves_healthz_v1_v3_and_enforces_bearer_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(SharedState {
            provider: Mutex::new(test_provider()),
            state_dir: PathBuf::from("/nonexistent"),
            bearer_token: Some("s3cr3t-token".into()),
            allow_remote_provision: false,
            active_conns: AtomicUsize::new(0),
        });

        let handle_state = Arc::clone(&state);
        std::thread::spawn(move || {
            for _ in 0..7 {
                let (stream, _) = listener.accept().unwrap();
                handle_connection(stream, &handle_state);
            }
        });

        // 1. /healthz works without auth (both GET and HEAD)
        let (st, j) = http_call(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(st, 200);
        assert_eq!(j["ok"], true);

        let mut head_stream = TcpStream::connect(addr).unwrap();
        head_stream
            .write_all(b"HEAD /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut head_resp = String::new();
        head_stream.read_to_string(&mut head_resp).unwrap();
        assert!(head_resp.starts_with("HTTP/1.1 200 OK\r\n"));

        // 2. /v3/get_headers without token -> 401
        let (st, _) = http_call(
            addr,
            "GET /v3/get_headers HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert_eq!(st, 401);

        // 3. GET / with valid token -> v1 flat headers JSON
        let (st, j) = http_call(
            addr,
            "GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cr3t-token\r\n\r\n",
        );
        assert_eq!(st, 200);
        assert!(j["X-Apple-I-MD"].as_str().unwrap().len() > 20);
        assert!(j["X-Apple-I-MD-M"].as_str().unwrap().len() > 40);
        assert_eq!(j["X-Apple-I-MD-RINFO"], "17106176");

        // 4. POST /v3/get_headers with valid token -> v3 {"result":"Headers", ...}
        let (st, j) = http_call(
            addr,
            "POST /v3/get_headers HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cr3t-token\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert_eq!(st, 200);
        assert_eq!(j["result"], "Headers");
        assert!(j["X-Apple-I-MD"].as_str().is_some());

        // 5. POST /v3/provision when disabled -> 403
        let (st, _) = http_call(
            addr,
            "POST /v3/provision HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cr3t-token\r\nContent-Length: 0\r\n\r\n",
        );
        assert_eq!(st, 403);

        // 6. Unknown route -> 404
        let (st, _) = http_call(
            addr,
            "GET /does-not-exist HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer s3cr3t-token\r\n\r\n",
        );
        assert_eq!(st, 404);
    }

    #[test]
    fn cli_guards_reject_unknown_subcommand_and_unauthenticated_remote_provision() {
        assert_eq!(classify_subcommand(None), Ok("serve"));
        assert_eq!(classify_subcommand(Some("serve")), Ok("serve"));
        assert_eq!(classify_subcommand(Some("--bind")), Ok("serve"));
        assert_eq!(classify_subcommand(Some("provision")), Ok("provision"));
        assert_eq!(classify_subcommand(Some("headers")), Ok("headers"));
        assert!(classify_subcommand(Some("bogus")).is_err());

        let unsafe_opts = ServerOptions {
            bind: "0.0.0.0:6969".into(),
            state_dir: PathBuf::from("/tmp"),
            bearer_token: None,
            auto_provision: false,
            allow_remote_provision: true,
        };
        assert!(validate_serve_options(&unsafe_opts).is_err());

        let non_loopback_no_token = ServerOptions {
            allow_remote_provision: false,
            ..unsafe_opts.clone()
        };
        let err = validate_serve_options(&non_loopback_no_token)
            .unwrap_err()
            .to_string();
        assert!(err.contains("non-loopback"), "{err}");

        let loopback_ok = ServerOptions {
            bind: "127.0.0.1:6969".into(),
            allow_remote_provision: false,
            bearer_token: None,
            ..unsafe_opts.clone()
        };
        assert!(validate_serve_options(&loopback_ok).is_ok());

        let safe_opts = ServerOptions {
            bearer_token: Some("tok".into()),
            ..unsafe_opts
        };
        assert!(validate_serve_options(&safe_opts).is_ok());

        assert!(is_loopback_bind("127.0.0.1:6969"));
        assert!(is_loopback_bind("127.0.0.2:6969"));
        assert!(is_loopback_bind("[::1]:6969"));
        assert!(is_loopback_bind("localhost:6969"));
        assert!(!is_loopback_bind("0.0.0.0:6969"));
        assert!(!is_loopback_bind("192.168.1.10:6969"));
        assert!(!is_loopback_bind("127.example.com:6969"));
        assert!(!is_loopback_bind("127.0.0.1.example.com:6969"));
        assert!(!is_loopback_bind("localhost.:6969"));

        let argv_token = vec![
            "clearadi-server".into(),
            "serve".into(),
            "--token".into(),
            "secret".into(),
        ];
        let err = resolve_bearer_token(&argv_token).unwrap_err().to_string();
        assert!(err.contains("--token"), "{err}");
        assert!(err.contains("CLEARADI_TOKEN"), "{err}");
        assert!(err.contains("--token-file"), "{err}");

        assert!(ct_eq_str("Bearer abc", "Bearer abc"));
        assert!(!ct_eq_str("Bearer abc", "Bearer abd"));
        assert!(!ct_eq_str("Bearer abc", "Bearer ab"));

        // Concurrency counter enforces cap and releases cleanly on drop.
        let ctr = AtomicUsize::new(MAX_CONCURRENT_CONNS);
        assert!(try_acquire_conn(&ctr).is_none());
        ctr.store(MAX_CONCURRENT_CONNS - 1, Ordering::Release);
        {
            let _g = try_acquire_conn(&ctr).expect("one slot left");
            assert!(try_acquire_conn(&ctr).is_none());
        }
        assert_eq!(ctr.load(Ordering::Acquire), MAX_CONCURRENT_CONNS - 1);
    }

    #[cfg(unix)]
    #[test]
    fn token_file_reads_0600_and_refuses_0644() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let root =
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".into()))
                    .join(".cache")
                    .join("imsgd-tests");
            if let Some(parent) = root.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            match std::fs::create_dir(&root) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => panic!("create shared test root {}: {err}", root.display()),
            }
            let dir = root.join(format!(
                "clearadi-token-{}-{nanos}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).unwrap();
            dir
        };
        let ok = dir.join("ok");
        std::fs::write(&ok, b"secret-token\r\n").unwrap();
        std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file(&ok).unwrap(), "secret-token");

        let open = dir.join("open");
        std::fs::write(&open, b"secret-token\n").unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_token_file(&open).unwrap_err().to_string();
        assert!(err.contains("0600") || err.contains("group/other"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
