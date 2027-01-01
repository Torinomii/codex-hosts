//! Connection test orchestration, probe polling, host-key trust prompts,
//! legacy SSH opt-in prompts, and SSH jump-chain invalidation.

use super::*;

impl HostsApp {
    pub(super) fn start_test(&mut self) {
        if let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id)
            && !self.check_host_action(HostAction::TestSingle(id))
        {
            return;
        }
        if self.ask_persistence_confirmation(PendingAction::Test) {
            return;
        }
        let requested_id = self.editor.as_ref().map(|editor| editor.profile.id);
        // A vault host with nothing to save is tested as stored: writing
        // the unchanged item would only cost a round of password-manager
        // calls before the test. One being written is tested after it.
        let (saving, unchanged_vault_host) =
            self.editor.as_ref().map_or((false, false), |editor| {
                (
                    editor.saving,
                    editor.is_vault_host() && !editor.has_unsaved_changes(),
                )
            });
        let saved = if saving && self.pending_vault_save.is_some() {
            Ok(false)
        } else if unchanged_vault_host {
            self.refresh_hosts_preserving_editor().and_then(|()| {
                if requested_id.is_some_and(|id| {
                    self.editor.as_ref().map(|editor| editor.profile.id) == Some(id)
                        && self.store.served_hosts().any(|host| host.id == id)
                        && self
                            .editor
                            .as_ref()
                            .is_some_and(|editor| editor.matches_stored_original(&self.store))
                }) {
                    Ok(true)
                } else {
                    if let Some(id) = requested_id {
                        self.reload_clean_stale_editor(id, false);
                    }
                    Err(self.catalog.text("host_changed").to_owned())
                }
            })
        } else {
            self.persist_editor()
        };
        match saved {
            Ok(true) => {}
            Ok(false) => {
                if let Some(plan) = self.pending_vault_save.as_mut() {
                    plan.then_test = true;
                }
                self.set_vault_status(self.editor_group(), |texts| texts.saving);
                return;
            }
            Err(error) => {
                self.set_status(StatusKind::Error, error);
                return;
            }
        }
        let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id) else {
            return;
        };
        self.start_test_host(id);
        self.set_status_key("testing");
    }

    pub(super) fn host_test_running(&self, id: Uuid) -> bool {
        self.test_operations.contains_key(&id)
    }

    pub(super) fn start_test_host(&mut self, id: Uuid) {
        self.start_test_host_after(id, None);
    }

    pub(super) fn start_test_host_after(&mut self, id: Uuid, not_before: Option<Instant>) {
        if self.testing_all
            || self.host_test_running(id)
            || !self
                .store
                .hosts
                .iter()
                .any(|host| host.id == id && self.store.serves(host))
        {
            return;
        }
        self.start_test_workers(vec![id], Arc::new(self.store.hosts.clone()), not_before);
    }

    pub(super) fn start_test_workers(
        &mut self,
        ids: Vec<Uuid>,
        hosts: Arc<Vec<HostProfile>>,
        not_before: Option<Instant>,
    ) {
        let mut senders = HashMap::new();
        let mut receivers = Vec::new();
        for id in ids {
            if hosts.iter().any(|host| host.id == id) {
                let (sender, receiver) = mpsc::channel();
                senders.insert(id, sender);
                receivers.push((id, receiver));
            }
        }
        let ids = receivers.iter().map(|(id, _)| *id).collect();
        let repaint = self.repaint_context.clone();
        let worker = connection::probes::start(
            Arc::clone(&hosts),
            ids,
            connection::probes::Limits {
                not_before,
                ..Default::default()
            },
            move |id, outcome| {
                if let Some(sender) = senders.get(&id)
                    && sender.send(outcome).is_ok()
                {
                    repaint.request_repaint();
                }
            },
        );
        for (id, receiver) in receivers {
            self.test_operations.insert(
                id,
                TestOperation {
                    receiver,
                    _worker: Arc::clone(&worker),
                    snapshot: Arc::clone(&hosts),
                },
            );
            self.test_states.insert(id, HostTestState::Testing);
        }
    }

    pub(super) fn tests_idle(&self) -> bool {
        self.test_operations.is_empty() && self.probe_updates.is_empty()
    }

    pub(super) fn start_all_tests(&mut self) {
        if !self.tests_idle() {
            return;
        }
        if !self.check_host_action(HostAction::TestAll) {
            return;
        }
        if self.ask_persistence_confirmation(PendingAction::TestAll) {
            return;
        }
        if self
            .editor
            .as_ref()
            .is_some_and(HostEditor::has_unsaved_changes)
        {
            match self.persist_editor() {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(plan) = &mut self.pending_vault_save {
                        plan.then_test_all = true;
                    }
                    self.set_vault_status(self.editor_group(), |texts| texts.saving);
                    return;
                }
                Err(error) => {
                    self.set_status(StatusKind::Error, error);
                    return;
                }
            }
        }
        self.run_all_tests();
    }

    pub(super) fn run_all_tests(&mut self) {
        if !self.check_host_action(HostAction::TestAll) {
            return;
        }
        let ids: Vec<_> = self.store.served_hosts().map(|host| host.id).collect();
        if ids.is_empty() {
            self.set_status_key("test_all_empty");
            return;
        }
        let hosts = Arc::new(self.store.hosts.clone());
        self.test_states.clear();
        self.test_states
            .extend(ids.iter().copied().map(|id| (id, HostTestState::Testing)));
        self.testing_all = true;
        self.start_test_workers(ids, hosts, None);
        self.set_status_key("testing_all");
    }

    pub(super) fn poll_tests(&mut self) {
        if !self.tests_idle() {
            self.repaint_context
                .request_repaint_after(Duration::from_millis(250));
        }
        let mut completed = Vec::new();
        for (&id, operation) in &self.test_operations {
            match operation.receiver.try_recv() {
                Ok(outcome) => completed.push((id, outcome)),
                Err(mpsc::TryRecvError::Disconnected) => completed.push((
                    id,
                    connection::probes::Outcome::failed(RemoteFailure::new(
                        "TEST_WORKER_STOPPED",
                        "The connection test worker stopped unexpectedly.",
                    )),
                )),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        for (id, outcome) in completed {
            let mut still_matches = false;
            if let Some(operation) = self.test_operations.remove(&id) {
                still_matches = chain_matches_snapshot(id, &operation.snapshot, &self.store.hosts);
                if still_matches {
                    let verified = outcome
                        .result
                        .as_ref()
                        .map_or_else(|_| Vec::new(), |result| result.verified_host_keys.clone());
                    if !outcome.refreshed.is_empty() || !verified.is_empty() {
                        self.probe_updates.push(ProbeUpdate {
                            target_id: Some(id),
                            snapshot: operation.snapshot,
                            refreshed: outcome.refreshed,
                            verified,
                        });
                    }
                }
            }
            if still_matches {
                self.finish_test(id, outcome.result);
            } else if self.test_states.get(&id) == Some(&HostTestState::Testing) {
                self.test_states.remove(&id);
            }
        }
        if (!self.testing_all || self.test_operations.is_empty())
            && !self.probe_updates.is_empty()
            && !self.save_probe_updates()
        {
            return;
        }
        if self.testing_all && self.tests_idle() {
            self.testing_all = false;
            let succeeded = self
                .test_states
                .values()
                .filter(|state| **state == HostTestState::Succeeded)
                .count()
                .to_string();
            let failed = self
                .test_states
                .values()
                .filter(|state| **state == HostTestState::Failed)
                .count()
                .to_string();
            let text = self.catalog.format(
                "status_test_all_done",
                &[("succeeded", &succeeded), ("failed", &failed)],
            );
            let kind = if failed == "0" {
                StatusKind::Success
            } else {
                StatusKind::Warning
            };
            self.set_status(kind, text);
        }
    }

    pub(super) fn save_probe_updates(&mut self) -> bool {
        if let Some(retry_at) = self.probe_retry_at {
            let now = Instant::now();
            if now < retry_at {
                self.repaint_context
                    .request_repaint_after(retry_at.saturating_duration_since(now));
                return false;
            }
        }
        let updates = std::mem::take(&mut self.probe_updates);
        let mut stale_targets = Vec::new();
        match self.mutate_store_if_changed(|store| {
            let (changed, stale) = merge_probe_batch(store, &updates);
            stale_targets = stale;
            Ok(((), changed))
        }) {
            Ok(()) => {
                self.probe_save_retries = 0;
                self.probe_retry_at = None;
                for stale_id in stale_targets {
                    if self.test_states.get(&stale_id) == Some(&HostTestState::Succeeded) {
                        self.test_states.remove(&stale_id);
                    }
                }
                if let Some(id) = self.editor.as_ref().map(|editor| editor.profile.id) {
                    self.sync_editor_verification_from_store(id);
                }
                true
            }
            Err(_) if self.probe_save_retries < 5 => {
                self.probe_updates = updates;
                self.probe_save_retries += 1;
                let delay = Duration::from_millis(50 * u64::from(self.probe_save_retries));
                self.probe_retry_at = Some(Instant::now() + delay);
                self.repaint_context.request_repaint_after(delay);
                false
            }
            Err(error) => {
                self.probe_save_retries = 0;
                self.probe_retry_at = None;
                if self.test_operations.is_empty() {
                    self.testing_all = false;
                }
                self.set_status_format("storage_error", &[("error", &error)]);
                false
            }
        }
    }

    pub(super) fn finish_test(
        &mut self,
        id: Uuid,
        result: Result<crate::ssh::RemoteResult, RemoteFailure>,
    ) {
        match result {
            Ok(result) => {
                self.test_states.insert(id, HostTestState::Succeeded);
                let identity = result.stdout.trim().to_owned();
                if !self.testing_all && self.selected == Some(id) {
                    self.set_status_format("status_test_ok", &[("identity", identity.as_str())]);
                }
            }
            Err(error) if error.code == "SSH_LEGACY_REQUIRED" => {
                if !self.testing_all
                    && self.selected == Some(id)
                    && let Some(details) = error.legacy_ssh_needed
                {
                    self.test_states.insert(id, HostTestState::Testing);
                    self.legacy_ssh_prompt = Some(LegacySshPrompt {
                        details,
                        retry_test: id,
                    });
                } else {
                    self.test_states.insert(id, HostTestState::Failed);
                }
            }
            Err(error)
                if matches!(error.code, "HOSTKEY_UNKNOWN" | "HOSTKEY_MISMATCH")
                    && error
                        .host_key
                        .as_ref()
                        .is_some_and(|details| details.observed_fingerprint.is_some()) =>
            {
                if !self.testing_all && self.selected == Some(id) {
                    let details = error.host_key.unwrap_or_default();
                    self.test_states.insert(id, HostTestState::Testing);
                    self.fingerprint_prompt = Some(FingerprintPrompt {
                        host_id: error.host_id.unwrap_or(id),
                        alias: error
                            .host_alias
                            .map(|value| value.into_string())
                            .unwrap_or_default(),
                        expected: details
                            .expected_fingerprint
                            .map(|value| value.into_string()),
                        observed: details
                            .observed_fingerprint
                            .map(|value| value.into_string())
                            .unwrap_or_default(),
                        expected_algorithm: details
                            .expected_algorithm
                            .map(|value| value.into_string()),
                        observed_algorithm: details
                            .observed_algorithm
                            .map(|value| value.into_string()),
                        observed_endpoint: details.observed_endpoint,
                        retry_test: Some(id),
                        retry_not_before: details.retry_not_before,
                        close_after_choice: false,
                    });
                } else {
                    self.test_states.insert(id, HostTestState::Failed);
                }
            }
            Err(error) => {
                self.test_states.insert(id, HostTestState::Failed);
                if !self.testing_all && self.selected == Some(id) {
                    if matches!(error.code, "TEST_TIMEOUT" | TOTAL_TIMEOUT_CODE) {
                        self.set_status_key("status_test_timeout");
                    } else {
                        self.set_status_format("status_test_failed", &[("error", error.code)]);
                    }
                }
            }
        }
    }

    pub(super) fn sync_editor_verification_from_store(&mut self, id: Uuid) {
        let Some(stored) = self.store.hosts.iter().find(|host| host.id == id) else {
            return;
        };
        let Some(editor) = self
            .editor
            .as_mut()
            .filter(|editor| editor.profile.id == id)
        else {
            return;
        };
        if !stored.connection_details_equal(&editor.original) {
            return;
        }
        for profile in [&mut editor.profile, &mut editor.original] {
            profile.sync_all_verification(stored);
        }
    }

    pub(super) fn apply_legacy_ssh_choice(&mut self, enable: bool) {
        let Some(prompt) = self.legacy_ssh_prompt.take() else {
            return;
        };
        let target = prompt.retry_test;
        if !enable {
            self.test_states.insert(target, HostTestState::Failed);
            self.set_status_key("status_cancelled");
            return;
        }
        let details = &prompt.details;
        let id = details.hop_host_id;
        let previous = self.store.hosts.iter().find(|host| host.id == id).cloned();
        let conflict = self.catalog.text("host_changed").to_owned();
        if let Err(error) = self.mutate_store(|store| {
            let route_matches = probe_uses_hop(store, target, id);
            let host = store
                .hosts
                .iter_mut()
                .find(|host| host.id == id)
                .ok_or_else(|| conflict.clone())?;
            if !route_matches
                || host.protocol != Protocol::Ssh
                || host.alias != details.alias
                || host.address != details.address
                || host.port != details.port
                || !previous.as_ref().is_some_and(|old| {
                    host.connection_details_equal(old)
                        && crate::model::same_vault_ref(host.vault.as_ref(), old.vault.as_ref())
                        && host.host_fingerprint == old.host_fingerprint
                })
            {
                return Err(conflict);
            }
            host.advanced.allow_legacy_ssh = true;
            host.verified = false;
            Ok(())
        }) {
            self.set_status_format("storage_error", &[("error", &error)]);
            self.legacy_ssh_prompt = Some(prompt);
            return;
        }
        if let Some(editor) = &mut self.editor
            && editor.profile.id == id
        {
            for profile in [&mut editor.original, &mut editor.profile] {
                profile.advanced.allow_legacy_ssh = true;
                profile.verified = false;
            }
        }
        crate::ssh::invalidate_profile(id);
        self.invalidate_dependent_tests(&HashSet::from([id]));
        self.start_test_host_after(target, details.retry_not_before);
        self.set_status_key("testing");
    }

    pub(super) fn apply_fingerprint_choice(&mut self, trust: bool, context: &egui::Context) {
        let Some(prompt) = self.fingerprint_prompt.take() else {
            return;
        };
        if !trust {
            if let Some(target) = prompt.retry_test {
                self.test_states.insert(target, HostTestState::Failed);
            }
            self.set_status_key("status_cancelled");
            if prompt.close_after_choice {
                match self.write_callback("cancelled", Some(&prompt.alias)) {
                    Ok(()) => context.send_viewport_cmd(egui::ViewportCommand::Close),
                    Err(error) => {
                        self.set_status_format("callback_error", &[("error", &error)]);
                        self.fingerprint_prompt = Some(prompt);
                    }
                }
            }
            return;
        }

        let previous_hosts = self.store.hosts.clone();
        let previous = previous_hosts
            .iter()
            .find(|host| host.id == prompt.host_id)
            .cloned();
        let conflict = self.catalog.text("host_changed").to_owned();
        if let Err(error) = self.mutate_store(|store| {
            if prompt.retry_test.is_some_and(|target| {
                !probe_uses_hop(store, target, prompt.host_id)
                    || !chain_matches_snapshot(target, &previous_hosts, &store.hosts)
            }) {
                return Err(conflict);
            }
            let host = store
                .hosts
                .iter_mut()
                .find(|host| host.id == prompt.host_id)
                .ok_or_else(|| "HOST_NOT_FOUND".to_owned())?;
            if !previous.as_ref().is_some_and(|previous| {
                host.protocol == Protocol::Ssh
                    && host.alias == prompt.alias
                    && prompt
                        .observed_endpoint
                        .as_ref()
                        .is_none_or(|(address, port)| {
                            host.address == *address && host.port == *port
                        })
                    && host.connection_details_equal(previous)
                    && crate::model::same_vault_ref(host.vault.as_ref(), previous.vault.as_ref())
                    && host.host_fingerprint == prompt.expected
                    && host.host_key_algorithm == prompt.expected_algorithm
            }) {
                return Err(conflict);
            }
            host.host_fingerprint = Some(prompt.observed.clone());
            host.host_key_algorithm = prompt.observed_algorithm.clone();
            host.host_key_first_seen_unix = None;
            host.host_key_last_verified_unix = None;
            host.verified = false;
            Ok(())
        }) {
            self.set_status_format("storage_error", &[("error", &error)]);
            self.fingerprint_prompt = Some(prompt);
            return;
        }

        if let Some(editor) = &mut self.editor
            && editor.profile.id == prompt.host_id
        {
            editor.profile.host_fingerprint = Some(prompt.observed.clone());
            editor.profile.host_key_algorithm = prompt.observed_algorithm.clone();
            editor.profile.host_key_first_seen_unix = None;
            editor.profile.host_key_last_verified_unix = None;
            editor.profile.verified = false;
            editor.original.host_fingerprint = Some(prompt.observed.clone());
            editor.original.host_key_algorithm = prompt.observed_algorithm.clone();
            editor.original.host_key_first_seen_unix = None;
            editor.original.host_key_last_verified_unix = None;
            editor.original.verified = false;
        }
        if prompt.close_after_choice {
            match self.write_callback("trusted", Some(&prompt.alias)) {
                Ok(()) => context.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(error) => {
                    self.set_status_format("callback_error", &[("error", &error)]);
                }
            }
        } else if let Some(target) = prompt.retry_test {
            self.start_test_host_after(target, prompt.retry_not_before);
            if self.selected == Some(target) {
                self.set_status_key("testing");
            }
        }
    }

    /// Cancels in-flight connection tests, clears stale test states, and prunes
    /// queued probe updates for every host in `changed_ids` AND every host
    /// whose resolved SSH jump chain includes any hop in `changed_ids`.
    pub(super) fn invalidate_dependent_tests(&mut self, changed_ids: &HashSet<Uuid>) {
        if changed_ids.is_empty() {
            return;
        }
        let mut affected = changed_ids.clone();
        for host in &self.store.hosts {
            if host_chain_contains_any(host, &self.store.hosts, changed_ids) {
                affected.insert(host.id);
            }
        }
        let op_affected: Vec<Uuid> = self
            .test_operations
            .iter()
            .filter_map(|(&id, op)| {
                if affected.contains(&id) {
                    return Some(id);
                }
                op.snapshot
                    .iter()
                    .find(|host| host.id == id)
                    .is_some_and(|host| host_chain_contains_any(host, &op.snapshot, changed_ids))
                    .then_some(id)
            })
            .collect();
        affected.extend(op_affected);
        for id in &affected {
            self.test_operations.remove(id);
            self.test_states.remove(id);
        }
        self.probe_updates.retain_mut(|update| {
            if let Some(target_id) = update.target_id
                && (changed_ids.contains(&target_id)
                    || update
                        .snapshot
                        .iter()
                        .find(|host| host.id == target_id)
                        .is_some_and(|host| {
                            host_chain_contains_any(host, &update.snapshot, changed_ids)
                        }))
            {
                return false;
            }
            update.refreshed.retain(|(key, _, _)| {
                !changed_ids.contains(&key.id)
                    && !update
                        .snapshot
                        .iter()
                        .find(|host| host.id == key.id)
                        .is_some_and(|host| {
                            host_chain_contains_any(host, &update.snapshot, changed_ids)
                        })
            });
            update.verified.retain(|verified| {
                !changed_ids.contains(&verified.host_id)
                    && !update
                        .snapshot
                        .iter()
                        .find(|host| host.id == verified.host_id)
                        .is_some_and(|host| {
                            host_chain_contains_any(host, &update.snapshot, changed_ids)
                        })
            });
            !update.refreshed.is_empty() || !update.verified.is_empty()
        });
    }
}

pub(super) fn probe_uses_hop(store: &HostStore, target: Uuid, hop: Uuid) -> bool {
    store
        .served_hosts()
        .find(|host| host.id == target)
        .and_then(|host| crate::model::resolve_ssh_chain(host, &store.hosts).ok())
        .is_some_and(|chain| chain.iter().any(|host| host.id == hop))
}

pub(super) fn host_chain_contains_any(
    host: &HostProfile,
    hosts: &[HostProfile],
    targets: &HashSet<Uuid>,
) -> bool {
    if targets.contains(&host.id) {
        return true;
    }
    if host.protocol != Protocol::Ssh {
        return false;
    }
    let mut visited = HashSet::from([host.id]);
    let mut current = host.jump_host;
    while let Some(jump_id) = current {
        if targets.contains(&jump_id) {
            return true;
        }
        if !visited.insert(jump_id) {
            break;
        }
        current = hosts
            .iter()
            .find(|candidate| candidate.id == jump_id)
            .and_then(|candidate| candidate.jump_host);
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvalidChainReason {
    MissingJump(Uuid),
    NonSshJump(Uuid),
    Cycle(Uuid),
    TooDeep,
}

fn ssh_chain_trace<'a>(
    host: &'a HostProfile,
    hosts: &'a [HostProfile],
) -> (Vec<&'a HostProfile>, Option<InvalidChainReason>) {
    let mut prefix = Vec::new();
    let mut visited = HashSet::new();
    let mut current = host;
    loop {
        if prefix.len() >= 8 {
            return (prefix, Some(InvalidChainReason::TooDeep));
        }
        if current.protocol != Protocol::Ssh {
            return (prefix, Some(InvalidChainReason::NonSshJump(current.id)));
        }
        if !visited.insert(current.id) {
            return (prefix, Some(InvalidChainReason::Cycle(current.id)));
        }
        prefix.push(current);
        let Some(jump_id) = current.jump_host else {
            return (prefix, None);
        };
        let Some(jump) = hosts.iter().find(|candidate| candidate.id == jump_id) else {
            return (prefix, Some(InvalidChainReason::MissingJump(jump_id)));
        };
        current = jump;
    }
}

pub(super) fn chain_matches_snapshot(
    id: Uuid,
    snapshot: &[HostProfile],
    live_hosts: &[HostProfile],
) -> bool {
    let Some(tested) = snapshot.iter().find(|host| host.id == id) else {
        return false;
    };
    let Some(live) = live_hosts.iter().find(|host| host.id == id) else {
        return false;
    };
    if tested.protocol != live.protocol {
        return false;
    }
    match tested.protocol {
        Protocol::Telnet => {
            live.connection_details_equal(tested)
                && live.host_fingerprint == tested.host_fingerprint
        }
        Protocol::Ssh => {
            let (tested_prefix, tested_err) = ssh_chain_trace(tested, snapshot);
            let (live_prefix, live_err) = ssh_chain_trace(live, live_hosts);
            tested_err == live_err
                && tested_prefix.len() == live_prefix.len()
                && tested_prefix
                    .iter()
                    .zip(live_prefix.iter())
                    .all(|(old, cur)| {
                        old.id == cur.id
                            && cur.connection_details_equal(old)
                            && cur.host_fingerprint == old.host_fingerprint
                    })
        }
    }
}

pub(super) fn merge_probe_batch(
    store: &mut HostStore,
    updates: &[ProbeUpdate],
) -> (bool, Vec<Uuid>) {
    // Validate pre-refresh snapshots against the immutable pre-merge store so
    // multiple probes in one Test All batch sharing a refreshed jump host do
    // not invalidate each other, then validate each verification against its
    // own actual prepared facts independently of whether the mirror accepted
    // the refresh.
    let pre_merge_hosts = store.hosts.clone();
    let mut changed = false;
    let mut stale_targets = Vec::new();
    let mut accepted_targets = Vec::with_capacity(updates.len());

    for update in updates {
        let pre_matches = update
            .target_id
            .is_none_or(|id| chain_matches_snapshot(id, &update.snapshot, &pre_merge_hosts));
        accepted_targets.push(pre_matches);
        if !pre_matches {
            if let Some(target_id) = update.target_id {
                stale_targets.push(target_id);
            }
            continue;
        }
        for (key, facts, has_populated_password) in &update.refreshed {
            let Some(old) = update.snapshot.iter().find(|host| host.id == key.id) else {
                continue;
            };
            let pre_ok = pre_merge_hosts.iter().any(|h| {
                h.id == key.id
                    && crate::vault_hosts::ItemKey::of(h).as_ref() == Some(key)
                    && crate::model::same_vault_ref(h.vault.as_ref(), old.vault.as_ref())
                    && h.connection_details_equal(old)
            });
            if pre_ok
                && store.served_hosts().any(|current| {
                    let current_rev = current
                        .vault()
                        .map(|vault| vault.revision_date.as_str())
                        .unwrap_or_default();
                    crate::vault_hosts::ItemKey::of(current).as_ref() == Some(key)
                        && crate::vault_hosts::check_incoming_revision_fresh(
                            current_rev,
                            &facts.revision,
                        )
                        .is_ok()
                })
            {
                changed |= crate::vault_hosts::refresh_mirror(&mut store.hosts, key, facts);
                if *has_populated_password
                    && let Some(current) = store.hosts.iter_mut().find(|host| host.id == key.id)
                    && current.advanced.allow_empty_vault_password
                {
                    current.advanced.allow_empty_vault_password = false;
                    changed = true;
                }
            }
        }
    }

    for (update, pre_matches) in updates.iter().zip(accepted_targets) {
        if !pre_matches {
            continue;
        }
        let mut tested_snapshot = (*update.snapshot).clone();
        for (key, facts, has_populated_password) in &update.refreshed {
            if let Some(snap_host) = tested_snapshot.iter_mut().find(|host| host.id == key.id) {
                crate::vault_hosts::apply(facts, key, snap_host);
                if *has_populated_password {
                    snap_host.advanced.allow_empty_vault_password = false;
                }
            }
        }
        if let Some(target_id) = update.target_id
            && !chain_matches_snapshot(target_id, &tested_snapshot, &store.hosts)
        {
            stale_targets.push(target_id);
            continue;
        }
        for verified in &update.verified {
            if !chain_matches_snapshot(verified.host_id, &tested_snapshot, &store.hosts) {
                continue;
            }
            let Some(tested) = tested_snapshot
                .iter()
                .find(|host| host.id == verified.host_id)
            else {
                continue;
            };
            if store.served_hosts().any(|host| host.id == tested.id)
                && let Some(current) = store.hosts.iter_mut().find(|host| host.id == tested.id)
                && current.connection_details_equal(tested)
                && crate::vault_hosts::ItemKey::of(current)
                    == crate::vault_hosts::ItemKey::of(tested)
            {
                changed |= apply_verified_host_key(current, verified);
            }
        }
    }
    (changed, stale_targets)
}

#[cfg(test)]
pub(super) fn merge_probe_updates(
    store: &mut HostStore,
    update: &ProbeUpdate,
) -> (bool, Option<Uuid>) {
    let (changed, stale) = merge_probe_batch(store, std::slice::from_ref(update));
    (changed, stale.into_iter().next())
}

pub(super) fn apply_verified_host_key(host: &mut HostProfile, verified: &VerifiedHostKey) -> bool {
    if host.id != verified.host_id
        || host.host_fingerprint.as_deref() != Some(verified.fingerprint.as_str())
    {
        return false;
    }

    let first_seen = host
        .host_key_first_seen_unix
        .or(Some(verified.verified_at_unix));
    let last_verified = Some(
        host.host_key_last_verified_unix
            .unwrap_or_default()
            .max(verified.verified_at_unix),
    );
    let changed = !host.verified
        || host.host_key_algorithm.as_deref() != Some(verified.algorithm.as_str())
        || host.host_key_first_seen_unix != first_seen
        || host.host_key_last_verified_unix != last_verified;

    host.verified = true;
    host.host_key_algorithm = Some(verified.algorithm.clone());
    host.host_key_first_seen_unix = first_seen;
    host.host_key_last_verified_unix = last_verified;
    changed
}
