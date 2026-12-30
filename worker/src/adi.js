// Pure-JS HTTP driver for ClearADI running in WebAssembly (`apple_adi`).
// Runs in Node.js (with NODE_EXTRA_CA_CERTS=src/adi_apple_root.pem), Bun, and
// Cloudflare Workers (subject to Apple Root CA TLS trust on outbound fetch).

import init, { AdiSession, OtpSession } from '../pkg/apple_adi.js';

function appleHttps(url) {
  if (!url) return url;
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error('bag URL is not parseable');
  }
  if (
    u.protocol !== 'https:' ||
    !(u.hostname === 'apple.com' || u.hostname.endsWith('.apple.com'))
  ) {
    throw new Error('bag URL is not an Apple HTTPS endpoint');
  }
  return url;
}

const LOOKUP_URL = 'https://gsa.apple.com/grandslam/GsService2/lookup';

const START_BODY = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Header</key>
	<dict/>
	<key>Request</key>
	<dict/>
</dict>
</plist>`;

const END_BODY_TMPL = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Header</key>
	<dict/>
	<key>Request</key>
	<dict>
		<key>cpim</key>
		<string>{cpim}</string>
	</dict>
</dict>
</plist>`;

const CLIENT_INFO =
  '<Mac16,9> <macOS;26.5.2;25F84> <com.apple.AuthKit/1 (com.apple.akd/1.0)>';

function randomHex(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}

function randomUuid() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, '0').toUpperCase()).join('');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function b64encode(bytes) {
  let s = '';
  for (const x of bytes) s += String.fromCharCode(x);
  return btoa(s);
}

function b64decode(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function plistString(text, key) {
  const m = text.match(new RegExp(`<key>${key}</key>\\s*<string>([^<]*)</string>`));
  return m ? m[1] : null;
}

function plistInt(text, key) {
  const m = text.match(new RegExp(`<key>${key}</key>\\s*<integer>(-?\\d+)</integer>`));
  return m ? parseInt(m[1], 10) : null;
}

export class AdiClient {
  constructor({ wasmModule }) {
    this.wasmModule = wasmModule;
    this.ready = false;
    this.pb = null;
    this.deviceId = null;
    this.localUserUuid = null;
    this.rinfo = '17106176';
  }

  async init() {
    if (this.ready) return;
    await init(this.wasmModule);
    this.ready = true;
  }

  headers() {
    return {
      'User-Agent': 'akd/1.0 CFNetwork/3860.600.21 Darwin/25.5.0',
      'Content-Type': 'application/x-www-form-urlencoded',
      'X-Mme-Device-Id': this.deviceId,
      'X-MMe-Client-Info': CLIENT_INFO,
      'X-Apple-I-MD-LU': this.localUserUuid,
      'X-Apple-Client-App-Name': 'Setup',
      'X-Apple-I-Client-Time': new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    };
  }

  async postPlist(url, body) {
    const resp = await fetch(url, { method: 'POST', headers: this.headers(), body });
    const text = await resp.text();
    if (!resp.ok) throw new Error(`POST ${url}: HTTP ${resp.status}`);
    const ec = plistInt(text, 'ec') ?? 0;
    if (ec !== 0) {
      const em = plistString(text, 'em') || '';
      throw new Error(`POST ${url}: Apple error ec=${ec} (${em})`);
    }
    return text;
  }

  async provision() {
    await this.init();
    this.deviceId = randomUuid();
    this.localUserUuid = randomHex(32).toUpperCase();

    const bagResp = await fetch(LOOKUP_URL, { headers: this.headers() });
    if (!bagResp.ok) throw new Error(`lookup bag: HTTP ${bagResp.status}`);
    const bag = await bagResp.text();
    const startUrl = appleHttps(plistString(bag, 'midStartProvisioning'));
    const finishUrl = appleHttps(plistString(bag, 'midFinishProvisioning'));
    if (!startUrl || !finishUrl) {
      throw new Error('URL bag missing midStartProvisioning/midFinishProvisioning');
    }

    const start = await this.postPlist(startUrl, START_BODY);
    const spimB64 = plistString(start, 'spim');
    if (!spimB64) throw new Error('startMachineProvisioning response missing spim');

    const timeSecs = BigInt(Math.floor(Date.now() / 1000));
    const sess = new AdiSession(timeSecs);
    try {
      const startOut = sess.provisioning_start(b64decode(spimB64));
      const session =
        (startOut[0] | (startOut[1] << 8) | (startOut[2] << 16) | (startOut[3] << 24)) >>> 0;
      const cpim = startOut.slice(4);

      const end = await this.postPlist(
        finishUrl,
        END_BODY_TMPL.replace('{cpim}', b64encode(cpim)),
      );
      const ptmB64 = plistString(end, 'ptm');
      const tkB64 = plistString(end, 'tk');
      const rinfoVal = plistInt(end, 'X-Apple-I-MD-RINFO');
      if (rinfoVal !== null) this.rinfo = String(rinfoVal);
      if (!ptmB64 || !tkB64) throw new Error('finishMachineProvisioning missing ptm/tk');

      this.pb = sess.provisioning_end(session, b64decode(ptmB64), b64decode(tkB64));
      return this.pb;
    } finally {
      sess.free();
    }
  }

  async anisette() {
    if (!this.pb) await this.provision();
    const timeSecs = BigInt(Math.floor(Date.now() / 1000));
    const sess = new OtpSession(this.pb, timeSecs);
    let out;
    try {
      out = sess.otp_request();
    } finally {
      sess.free();
    }
    const otpLen = out[0] | (out[1] << 8);
    const otp = out.slice(2, 2 + otpLen);
    const mid = out.slice(2 + otpLen + 2);
    return {
      'X-Apple-I-MD': b64encode(otp),
      'X-Apple-I-MD-M': b64encode(mid),
      'X-Apple-I-MD-LU': this.localUserUuid,
      'X-Apple-I-MD-RINFO': this.rinfo,
      'X-Mme-Device-Id': this.deviceId,
      'X-MMe-Client-Info': CLIENT_INFO,
      'X-Apple-I-Client-Time': new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      'X-Apple-I-TimeZone': 'UTC',
      'X-Apple-Locale': 'en_US',
    };
  }
}
