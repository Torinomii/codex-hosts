//! Shared hermetic test sandbox helpers.
//!
//! Every routine test that touches disk storage, logs, IPC pipes, or child
//! processes runs inside an isolated temporary directory with ambient secrets
//! and live-account variables scrubbed so tests never penetrate the user's
//! `%LOCALAPPDATA%\CodexHosts` store, Windows Credential Manager, or live GUI.

use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;

/// RAII temporary sandbox directory removed on drop (even when a test panics).
pub(crate) struct SandboxDir(PathBuf);

impl SandboxDir {
    pub(crate) fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("codex-hosts-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create isolated test sandbox directory");
        Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Environment variables scrubbed from every isolated test child process so
/// ambient developer sessions or live vault tokens can never leak into tests.
const SCRUBBED_ENV_VARS: [&str; 6] = [
    "BW_SESSION",
    "CODEX_HOSTS_BW_PASSWORD",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "CODEX_HOSTS_OP_LIVE",
    "CODEX_HOSTS_LOG",
    "SSH_AUTH_SOCK",
];

/// Re-runs the named test in a clean child process backed by a fresh temporary
/// `CODEX_HOSTS_DATA_DIR`, sandboxed test keyring, sandboxed named-pipe/mutex
/// namespace, and scrubbed secret environment variables.
///
/// Returns `true` only inside the matching child process; the parent asserts
/// that the child executed and passed exactly once, then returns `false`.
pub(crate) fn run_isolated(test: &str) -> bool {
    if std::env::var("CODEX_HOSTS_ISOLATED_TEST").as_deref() == Ok(test) {
        return true;
    }
    let sandbox = SandboxDir::new("isolated");
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test, "--test-threads=1"])
        .env("CODEX_HOSTS_TEST_SANDBOX", "1")
        .env("CODEX_HOSTS_ISOLATED_TEST", test)
        .env("CODEX_HOSTS_DATA_DIR", sandbox.path());
    for var in SCRUBBED_ENV_VARS {
        command.env_remove(var);
    }
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "isolated test `{test}` failed:\n{stdout}\n{stderr}"
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::{self, CredentialKind};

    #[test]
    fn unit_tests_never_penetrate_real_user_store_keyring_tray_or_op_cli() {
        let dir = crate::storage::data_directory().unwrap();
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let real_store = PathBuf::from(local).join("CodexHosts");
            assert!(
                !dir.starts_with(&real_store),
                "test data_directory must never point inside live user store: {}",
                dir.display()
            );
        }

        // Credentials must land in the sandboxed test-keyring file, never Win32 keyring.
        let _lock = credentials::test_lock();
        let id = Uuid::new_v4();
        credentials::store(id, CredentialKind::Password, "sandbox-pw").unwrap();
        assert_eq!(
            credentials::load(id, CredentialKind::Password)
                .unwrap()
                .unwrap()
                .as_str(),
            "sandbox-pw"
        );
        assert!(
            dir.join("test-keyring.json").is_file(),
            "test keyring must be stored inside the sandbox data directory"
        );
        credentials::delete(id, CredentialKind::Password).unwrap();

        // System tray and live 1Password CLI auto-detection stay disabled in sandbox.
        assert!(
            crate::tray::Tray::new(
                eframe::egui::Context::default(),
                crate::i18n::Catalog::for_locale(Some("en")),
            )
            .is_err()
        );
        if std::env::var_os("CODEX_HOSTS_OP_LIVE").is_none() {
            assert!(crate::onepassword::cli::detect().is_none());
        }

        // Named mutexes are namespaced per sandbox.
        #[cfg(windows)]
        {
            let name = crate::storage::sandbox_mutex_name("codex-hosts-hardware-auth-v1");
            assert!(
                name.contains("-sandbox-"),
                "test mutex must be sandbox-namespaced: {name}"
            );
        }
    }
}
