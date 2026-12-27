//! Fingerprint a local build without following a symlink permanently.
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BinaryStamp {
    len: u64,
    modified: Option<SystemTime>,
    pub(crate) sha256: [u8; 32],
}

impl BinaryStamp {
    fn matches(&self, meta: &fs::Metadata) -> bool {
        self.len == meta.len() && self.modified == meta.modified().ok()
    }

    pub(crate) fn read(mut file: File) -> io::Result<Self> {
        let meta = file.metadata()?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            hasher.update(&buffer[..n]);
        }
        let stamp = Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            sha256: hasher.finalize().into(),
        };
        if !stamp.matches(&file.metadata()?) {
            return Err(io::Error::other("Build changed while reading"));
        }
        Ok(stamp)
    }

    pub(crate) fn check(path: &Path, previous: Option<Self>) -> io::Result<Self> {
        let until = Instant::now() + Duration::from_millis(500);
        loop {
            let result = fs::metadata(path).and_then(|meta| {
                if let Some(stamp) = previous.filter(|stamp| stamp.matches(&meta)) {
                    return Ok(stamp);
                }
                Self::read(File::open(path)?)
            });
            if result.is_ok() || Instant::now() >= until {
                return result;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

pub(crate) fn watch_path() -> io::Result<PathBuf> {
    let running = std::env::current_exe()?;
    Ok(verified_watch_path(running, std::env::args_os().next()))
}

fn verified_watch_path(running: PathBuf, arg: Option<std::ffi::OsString>) -> PathBuf {
    // argv[0] can name an unrelated file, e.g. when launched through PATH.
    // Compare resolved paths once, then watch the original link for retargets.
    if let Some(path) = arg.and_then(|arg| std::path::absolute(arg).ok())
        && let Ok(target) = path.canonicalize()
        && running.canonicalize().is_ok_and(|exe| exe == target)
    {
        return path;
    }
    running
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_different_existing_argv_zero_is_never_executed_as_an_update() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(verified_watch_path(exe.clone(), Some(file!().into())), exe);
        assert_eq!(
            verified_watch_path(exe.clone(), Some(exe.clone().into_os_string())),
            exe
        );
    }
}
