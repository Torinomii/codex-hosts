//! Shared contract between MCP `open_host_editor` and the GUI editor window:
//! prefill validation (including non-disclosure of hidden or unserved hosts)
//! and the JSON callback file payload.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ssh::RemoteFailure;
use crate::storage::HostStore;

/// JSON payload written by the GUI `--codex-edit` window and read back by MCP
/// `open_host_editor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EditorCallback {
    pub(crate) status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error_message: Option<String>,
}

impl EditorCallback {
    pub(crate) fn status(status: &str, alias: Option<String>) -> Self {
        Self {
            status: status.to_owned(),
            alias,
            error_code: None,
            error_message: None,
        }
    }

    pub(crate) fn error(code: &str, message: impl Into<String>) -> Self {
        Self {
            status: "error".to_owned(),
            alias: None,
            error_code: Some(code.to_owned()),
            error_message: Some(message.into()),
        }
    }
}

/// Resolves an optional jump-host alias prefill against `store` without
/// disclosing hidden or unserved hosts:
/// - `Ok(None)` when `jump_alias` was omitted.
/// - `Ok(Some(None))` when `jump_alias` was explicitly empty (direct connection).
/// - `Ok(Some(Some(id)))` when the jump host exists, is served, and is visible.
/// - `Err(("ALIAS_NOT_FOUND", message))` otherwise.
pub(crate) fn resolve_codex_jump_prefill(
    store: &HostStore,
    jump_alias: Option<&str>,
) -> Result<Option<Option<Uuid>>, (&'static str, String)> {
    let Some(raw) = jump_alias else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Some(None));
    }
    store
        .find_alias(trimmed)
        .filter(|host| store.serves(host) && !host.advanced.codex_hidden)
        .map(|host| Some(Some(host.id)))
        .ok_or_else(|| {
            (
                "ALIAS_NOT_FOUND",
                format!("No saved host is named {trimmed}."),
            )
        })
}

/// Validates target alias and optional jump-host prefill before launching the
/// `--codex-edit` GUI window so hidden targets and hidden/unserved jump hops
/// are rejected consistently on both MCP and GUI sides.
pub(crate) fn validate_editor_prefill(
    store: &HostStore,
    alias: &str,
    jump_host: Option<&str>,
    observed_fingerprint: Option<&str>,
) -> Result<(), RemoteFailure> {
    let trimmed_alias = alias.trim();
    if store
        .find_alias(trimmed_alias)
        .is_some_and(|host| host.advanced.codex_hidden)
    {
        return Err(RemoteFailure::new(
            "HOST_HIDDEN",
            format!("The host {trimmed_alias} is hidden from Codex in its profile."),
        ));
    }
    if observed_fingerprint.is_some() {
        return Ok(());
    }
    resolve_codex_jump_prefill(store, jump_host)
        .map(|_| ())
        .map_err(|(code, message)| RemoteFailure::new(code, message))
}
