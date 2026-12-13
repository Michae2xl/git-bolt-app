//! Minimal RAII temporary directory creator using CSPRNG names and owner-only permissions.

use std::fs::{self, DirBuilder};
use std::io;
use std::path::{Path, PathBuf};

/// A private temporary directory removed automatically on drop.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create a uniquely named directory in `std::env::temp_dir()` with `prefix`.
    pub fn with_prefix(prefix: &str) -> io::Result<Self> {
        if prefix.contains('/')
            || prefix.contains('\\')
            || prefix.contains('\0')
            || prefix.contains("..")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "temp dir prefix must not contain path separators or '..'",
            ));
        }
        let base = std::env::temp_dir();
        for _ in 0..64 {
            let mut rnd = [0u8; 16];
            aws_lc_rs::rand::fill(&mut rnd)
                .map_err(|_| io::Error::other("CSPRNG failure generating temp dir name"))?;
            let path = base.join(format!("{prefix}{}", git_bolt::hex::to_hex(&rnd)));
            let mut builder = DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted attempts to create unique temp directory",
        ))
    }

    /// Create a uniquely named directory in `std::env::temp_dir()`.
    pub fn new() -> io::Result<Self> {
        Self::with_prefix("git-bolt-tmp-")
    }

    /// Return the path to the temporary directory.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.path) {
            eprintln!(
                "git-bolt-app: warning: failed to remove temp dir {}: {e}",
                self.path.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TempDir;
    use std::fs;

    #[test]
    fn tempdir_creates_unique_owner_only_dir_and_removes_on_drop() {
        let p1 = {
            let d1 = TempDir::with_prefix("git-bolt-unit-").unwrap();
            let d2 = TempDir::with_prefix("git-bolt-unit-").unwrap();
            assert_ne!(d1.path(), d2.path());
            assert!(d1.path().is_dir());
            assert!(
                d1.path()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with("git-bolt-unit-")
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(d1.path()).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
            fs::write(d1.path().join("child.txt"), b"ok").unwrap();
            d1.path().to_path_buf()
        };
        assert!(!p1.exists(), "TempDir must be removed on drop");
        assert!(TempDir::with_prefix("../escape-").is_err());
        assert!(TempDir::with_prefix("sub/dir-").is_err());
    }
}
