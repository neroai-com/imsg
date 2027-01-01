//! Fork-only test helpers. Shared by library, binary, and workspace crate tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

/// HOME for tests. Panics when unset, empty, or relative so a missing or
/// unsafe environment cannot silently fall back to another directory.
pub fn test_home() -> PathBuf {
    test_home_from(std::env::var("HOME").ok().as_deref())
}

/// Parameterised HOME check. Does not read or write the process environment.
pub fn test_home_from(home: Option<&str>) -> PathBuf {
    let home = home
        .filter(|value| !value.is_empty())
        .expect("HOME must be set for tests");
    let path = PathBuf::from(home);
    if !path.is_absolute() {
        panic!("HOME must be an absolute path for tests");
    }
    path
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
        match std::fs::symlink_metadata(root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                panic!(
                    "shared test root {} is a symlink; refusing to chmod its target",
                    root.display()
                );
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => panic!("shared test root {} is not a directory", root.display()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::DirBuilder::new().mode(0o700).create(root) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        let meta = std::fs::symlink_metadata(root).unwrap();
                        if meta.file_type().is_symlink() {
                            panic!(
                                "shared test root {} is a symlink; refusing to chmod its target",
                                root.display()
                            );
                        }
                    }
                    Err(err) => panic!("create shared test root {}: {err}", root.display()),
                }
            }
            Err(err) => panic!("stat shared test root {}: {err}", root.display()),
        }
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(root).unwrap();
        if meta.file_type().is_symlink() {
            panic!(
                "shared test root {} is a symlink; refusing to chmod its target",
                root.display()
            );
        }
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
            let mode = std::fs::symlink_metadata(&root)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "shared test root mode {mode:o}");
        }
    }

    #[test]
    fn test_home_from_rejects_unset_empty_and_relative() {
        let unset = std::panic::catch_unwind(|| test_home_from(None));
        assert!(unset.is_err(), "unset HOME must panic");
        let empty = std::panic::catch_unwind(|| test_home_from(Some("")));
        assert!(empty.is_err(), "empty HOME must panic");
        let relative = std::panic::catch_unwind(|| test_home_from(Some("relative-home")));
        assert!(relative.is_err(), "relative HOME must panic");
        let absolute = test_home_from(Some("/tmp/imsg-test-home"));
        assert_eq!(absolute, PathBuf::from("/tmp/imsg-test-home"));
    }

    #[cfg(unix)]
    #[test]
    fn shared_test_root_symlink_is_refused_without_chmodding_target() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let parent = test_scratch_dir("shared-root-symlink");
        let target = parent.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = parent.join("imsgd-tests");
        symlink(&target, &link).unwrap();
        let refused = std::panic::catch_unwind(|| ensure_shared_test_root(&link));
        assert!(
            refused.is_err(),
            "symlinked shared test root must be refused"
        );
        let mode = std::fs::symlink_metadata(&target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "symlink target mode must stay {mode:o}");
        let link_meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(link_meta.file_type().is_symlink());
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&parent);
    }
}
