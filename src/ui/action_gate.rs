//! Centralized host action gate and confirmed-snapshot verification.
//!
//! All user-triggered mutations, probes, deletions, and transfers check lock
//! ownership (`vault_job` ∪ `pending_mirror_cleanups` ∪ in-flight editor
//! saves) and pre-confirmed profile/credential snapshots through this module
//! so invariants stay uniform across every entry point.

use uuid::Uuid;

use crate::model::HostProfile;

use super::{HostsApp, transfer};

pub(super) enum HostAction<'a> {
    Save(Uuid),
    SaveTags { host_id: Uuid, is_vault: bool },
    TestSingle(Uuid),
    TestAll,
    Delete(&'a [Uuid]),
    Transfer,
}

impl HostsApp {
    /// True when any active vault job or queued mirror cleanup owns `host_id`.
    pub(super) fn editor_locked_by_vault_job(&self, host_id: Uuid) -> bool {
        self.vault_job
            .as_ref()
            .is_some_and(|job| job.affects_host(host_id))
            || self
                .pending_mirror_cleanups
                .iter()
                .any(|item| item.host.id == host_id)
    }

    /// True when active vault jobs, pending mirror cleanups, or an in-flight
    /// editor save prevent running `action`.
    pub(super) fn is_host_action_blocked(&self, action: &HostAction<'_>) -> bool {
        match action {
            HostAction::Save(id) => {
                self.editor.as_ref().is_some_and(|editor| editor.saving)
                    || self.editor_locked_by_vault_job(*id)
            }
            HostAction::SaveTags { host_id, is_vault } => {
                if *is_vault {
                    self.vault_job_running()
                        || self
                            .editor
                            .as_ref()
                            .is_some_and(|editor| editor.saving || editor.tags_saving)
                        || self.editor_locked_by_vault_job(*host_id)
                } else {
                    self.editor_locked_by_vault_job(*host_id)
                }
            }
            HostAction::TestSingle(id) => {
                let waiting_on_own_save = self
                    .editor
                    .as_ref()
                    .is_some_and(|editor| editor.saving && self.pending_vault_save.is_some());
                !waiting_on_own_save && self.editor_locked_by_vault_job(*id)
            }
            HostAction::TestAll => {
                let saving_open_editor = self
                    .editor
                    .as_ref()
                    .is_some_and(|editor| editor.saving && self.pending_vault_save.is_some());
                !self.pending_mirror_cleanups.is_empty()
                    || (!saving_open_editor
                        && (self.editor.as_ref().is_some_and(|editor| {
                            self.editor_locked_by_vault_job(editor.profile.id)
                        }) || self
                            .store
                            .served_hosts()
                            .any(|host| self.editor_locked_by_vault_job(host.id))))
            }
            HostAction::Delete(ids) => ids.iter().any(|id| self.editor_locked_by_vault_job(*id)),
            HostAction::Transfer => {
                self.vault_job_running() || !self.pending_mirror_cleanups.is_empty()
            }
        }
    }

    /// Enforces [`Self::is_host_action_blocked`], posting the localized `"busy"`
    /// status when blocked.
    pub(super) fn check_host_action(&mut self, action: HostAction<'_>) -> bool {
        if self.is_host_action_blocked(&action) {
            self.set_status_key("busy");
            return false;
        }
        true
    }

    /// Verifies that a pre-confirmed delete snapshot still matches the
    /// refreshed store substantively (via [`HostProfile::matches_substantive`])
    /// and, when `check_secret` is true, that its local Credential Manager
    /// digest has not changed. Sets the localized error status and returns
    /// `None` on any mismatch or credential error.
    pub(super) fn verify_confirmed_delete_snapshot(
        &mut self,
        confirmed: &transfer::ConfirmedLocalDelete,
        require_vault: Option<bool>,
        check_secret: bool,
    ) -> Option<HostProfile> {
        let Some(current) = self
            .store
            .served_hosts()
            .find(|host| {
                host.id == confirmed.host.id
                    && require_vault.is_none_or(|want| host.is_vault_host() == want)
            })
            .cloned()
        else {
            self.set_status_key("host_changed");
            return None;
        };
        if !confirmed.host.matches_substantive(&current) {
            self.set_status_key("host_changed");
            return None;
        }
        if check_secret {
            match transfer::snapshot_local_secret_digest(&current) {
                Ok(digest) if digest == confirmed.secret_hash => {}
                Ok(_) => {
                    self.set_status_key("host_changed");
                    return None;
                }
                Err(error) => {
                    self.set_status_format("credential_error", &[("error", &error)]);
                    return None;
                }
            }
        }
        Some(current)
    }
}
