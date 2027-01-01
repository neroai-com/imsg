//! Fork-only test helpers. Shared by library, binary, and workspace crate tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

/// HOME for tests. Panics when unset so a missing environment cannot silently
/// fall back to another user's directory.
pub fn test_home() -> PathBuf {
    PathBuf::from(std::env::var("HOME").expect("HOME must be set for tests"))
}

/// Shared scratch root: `$HOME/.cache/imsgd-tests`.
pub fn shared_test_root() -> PathBuf {
    test_home().join(".cache").join("imsgd-tests")
}

/// Create `root` at `0700` if it is missing, and keep an existing shared
/// root at `0700`. Never removes the shared root.
pub fn ensure_shared_test_root(root: &Path) {
    if let Some(parent) = root.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        match std::fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => panic!("create shared test root {}: {err}", root.display()),
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[cfg(not(unix))]
    {
        match std::fs::create_dir(root) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => panic!("create shared test root {}: {err}", root.display()),
        }
    }
}

/// Process-wide unique suffix: pid, nanoseconds, and an atomic counter.
/// macOS clocks can repeat within a process across parallel tests.
pub fn unique_scratch_name(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{nanos}-{seq}", std::process::id())
}

/// Per-test scratch directory under the shared `0700` root.
///
/// Callers remove only the directory this returns.
pub fn test_scratch_dir(prefix: &str) -> PathBuf {
    let root = shared_test_root();
    ensure_shared_test_root(&root);
    let dir = root.join(unique_scratch_name(prefix));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(&dir).unwrap();
    }
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn parallel_scratch_names_are_distinct() {
        const THREADS: usize = 16;
        const PER_THREAD: usize = 64;
        let names = Arc::new(Mutex::new(Vec::with_capacity(THREADS * PER_THREAD)));
        let mut joins = Vec::new();
        for _ in 0..THREADS {
            let names = Arc::clone(&names);
            joins.push(thread::spawn(move || {
                let mut local = Vec::with_capacity(PER_THREAD);
                for _ in 0..PER_THREAD {
                    local.push(unique_scratch_name("parallel-scratch"));
                }
                names.lock().unwrap().extend(local);
            }));
        }
        for join in joins {
            join.join().unwrap();
        }
        let names = names.lock().unwrap();
        let unique: HashSet<_> = names.iter().cloned().collect();
        assert_eq!(
            unique.len(),
            names.len(),
            "scratch names collided: {} unique of {}",
            unique.len(),
            names.len()
        );
    }

    #[test]
    fn shared_test_root_is_created_0700() {
        let root = shared_test_root();
        ensure_shared_test_root(&root);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "shared test root mode {mode:o}");
        }
    }
}
