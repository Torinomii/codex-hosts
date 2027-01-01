//! Vault-backed hosts, whichever password manager holds them: the Login
//! items of one configured folder or vault, mirrored into the host store so
//! the window, the tools, and the session pool see them as ordinary profiles
//! with local state attached.
//!
//! The item is the source of truth. Its name is the alias; its first
//! `ssh://` or `telnet://` URL is the endpoint; its username and password
//! are the login; the codex-hosts `description` and `tags` custom fields
//! carry the remark and the tags. Everything else in the profile (host-key
//! trust, privilege settings, approval, retention, jump host, advanced
//! limits) is local and survives every refresh. Each provider module reads
//! its own item format into [`HostFacts`]; this module does the rest.

use std::collections::BTreeMap;

use codex_hosts_bw::FieldEdit;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{HostProfile, Protocol, VaultHostRef, VaultProvider, normalize_tags};
use crate::ssh::RemoteFailure;

mod admission;
pub(crate) mod cache;
#[cfg(test)]
mod cache_tests;
mod guards;
pub(crate) mod probe;
mod reconcile;
#[cfg(test)]
mod tests;

pub(crate) use admission::{
    Admission, AdmittedLogin, VaultLogin, admit, audit_metrics, check_admitted_access, discover,
    drop_mirror, refresh_quietly, reload_admitted_host_with_password, resolve_login_password,
};
#[cfg(test)]
pub(crate) use admission::{keep_approved_target, reload_admitted_host};
pub(crate) use guards::{
    ArchiveError, DeleteGuardHold, DeleteLocalGuard, PreWriteUndo, TransferTargetPin,
    VaultPreflightError, acquire_delete_local_guards, commit_vault_security_floors,
    ensure_security_floor_nonblocking, prepare_vault_transfer_write,
    promote_pending_security_floor, record_pending_security_floor, revert_pre_write_undo,
    tighten_editor_mirror, verify_source_unchanged, verify_vault_write_target,
};
#[cfg(test)]
pub(crate) use guards::{ensure_security_floor, prune_superseded_pending_floors};
pub(crate) use reconcile::{
    Listed, Reconciled, clear_provider_mirrors, preserve_durable_floor_on_removal,
    provider_mirror_baseline, reconcile_with_options, reconcile_with_password_presence,
};
#[cfg(test)]
pub(crate) use reconcile::{reconcile, reconcile_with_baseline};

/// Custom field holding the host description.
pub(crate) const DESCRIPTION_FIELD: &str = "description";
/// Custom field holding the tags, comma separated.
pub(crate) const TAGS_FIELD: &str = "tags";

/// Why an item is not served as a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ItemProblem {
    /// Not a Login item.
    NotLogin,
    /// The name is empty.
    NoName,
    /// The name contains control characters or exceeds the alias length limit.
    InvalidName,
    /// No `ssh://` or `telnet://` URL.
    NoHostUri,
    /// Neither the item nor its URL names a user.
    NoUsername,
    /// A local host or another item already uses the name.
    NameTaken,
}

impl ItemProblem {
    /// The reason in words, for tool errors.
    pub(crate) fn reason(&self) -> &'static str {
        match self {
            Self::NotLogin => "it is no longer a Login item",
            Self::NoName => "its name is empty",
            Self::InvalidName => "its name contains control characters or is too long",
            Self::NoHostUri => "it has no ssh:// or telnet:// URI",
            Self::NoUsername => "neither the item nor its URI names a user",
            Self::NameTaken => "its name is used by another host",
        }
    }
}

/// What a Login item says about its host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostFacts {
    pub(crate) alias: String,
    pub(crate) protocol: Protocol,
    pub(crate) address: String,
    pub(crate) port: u16,
    pub(crate) username: String,
    pub(crate) description: String,
    pub(crate) tags: Vec<String>,
    pub(crate) revision: String,
}

/// Unambiguous versioned marker prefix for lossless JSON-encoded tag arrays,
/// preventing legacy literal tags such as `[]` or `["prod"]` from being
/// silently reinterpreted as JSON arrays.
const ENCODED_TAGS_PREFIX: &str = "v1:";

/// Parses the vault tags field. Recognizes `v1:[...]` lossless JSON arrays
/// emitted for multiword or punctuation-bearing tags while remaining fully
/// compatible with human-typed comma/semicolon/whitespace lists and legacy
/// literal tags such as `[]` or `["prod"]`.
pub(crate) fn parse_tags(text: &str) -> Vec<String> {
    let trimmed = text.trim();
    if let Some(json) = trimmed.strip_prefix(ENCODED_TAGS_PREFIX)
        && json.starts_with('[')
        && let Ok(parsed) = serde_json::from_str::<Vec<String>>(json)
    {
        let normalized = normalize_tags(parsed);
        if !normalized.is_empty() && format_tags(&normalized) == trimmed {
            return normalized;
        }
    }
    normalize_tags(text.split([',', ';', '\n']).flat_map(str::split_whitespace))
}

fn tag_needs_json_encoding(tag: &str) -> bool {
    tag.starts_with(ENCODED_TAGS_PREFIX)
        || tag
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, ',' | ';' | '"' | '\\'))
}

/// Joins tags for the tags field: keeps simple tokens human-readable
/// (`"prod, web"`), and uses a prefixed lossless JSON array (`v1:[...]`)
/// whenever any tag contains whitespace, delimiters, quotes, backslashes, or
/// the encoding marker prefix.
pub(crate) fn format_tags(tags: &[String]) -> String {
    let normalized = normalize_tags(tags);
    if normalized.iter().any(|tag| tag_needs_json_encoding(tag)) {
        serde_json::to_string(&normalized)
            .map(|json| format!("{ENCODED_TAGS_PREFIX}{json}"))
            .unwrap_or_else(|_| normalized.join(", "))
    } else {
        normalized.join(", ")
    }
}

/// Normalizes a multiline vault description, preserving all lines while
/// standardizing line endings and trimming surrounding whitespace.
pub(crate) fn normalize_description(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .to_owned()
}

/// One item of one password manager, as a profile refers to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ItemKey {
    pub(crate) provider: VaultProvider,
    /// Also the profile id, so Credential Manager records (sudo passwords)
    /// and pool keys stay stable even if the mirror is rebuilt.
    pub(crate) id: Uuid,
    /// The provider's own id when it is not `id`.
    pub(crate) external_id: Option<String>,
}

impl ItemKey {
    pub(crate) fn bitwarden(id: Uuid) -> Self {
        Self {
            provider: VaultProvider::Bitwarden,
            id,
            external_id: None,
        }
    }

    /// The item `host` mirrors, for a vault-backed host.
    pub(crate) fn of(host: &HostProfile) -> Option<Self> {
        host.vault().map(|vault| Self {
            provider: vault.provider,
            id: vault.item_id,
            external_id: vault.external_id.clone(),
        })
    }
}

/// What the editor wants written into a host's item, for any provider. No
/// `Debug`: the password edit is a secret.
pub(crate) struct HostWrite {
    pub(crate) provider: VaultProvider,
    /// The host's id; `None` creates the item.
    pub(crate) item_id: Option<Uuid>,
    /// The provider's own id of an existing item, when it is not `item_id`.
    pub(crate) external_id: Option<String>,
    pub(crate) name: String,
    pub(crate) host_uri: String,
    pub(crate) username: String,
    pub(crate) password: FieldEdit<Zeroizing<String>>,
    pub(crate) description: String,
    pub(crate) tags: Vec<String>,
    /// Keep the remote item's existing description instead of overwriting it
    /// (used for tag-only writes and edits on summary-only mirrors whose
    /// description field was not edited).
    pub(crate) preserve_existing_description: bool,
    /// When set, apply `(added, removed)` tag changes against the remote
    /// item's verified tags instead of replacing the entire tag list.
    pub(crate) tag_delta: Option<(Vec<String>, Vec<String>)>,
    /// When true, patch ONLY the codex-hosts tags field on the verified remote
    /// item, leaving its title, URI, username, password, and description untouched.
    pub(crate) tags_only: bool,
    /// The revision the editor read; a different one in the vault means
    /// someone else changed the item meanwhile.
    pub(crate) expected_revision: String,
}

impl HostWrite {
    /// The same write without the password, kept while a job runs.
    pub(crate) fn clone_without_password(&self) -> Self {
        Self {
            provider: self.provider,
            item_id: self.item_id,
            external_id: self.external_id.clone(),
            name: self.name.clone(),
            host_uri: self.host_uri.clone(),
            username: self.username.clone(),
            password: FieldEdit::Keep,
            description: self.description.clone(),
            tags: self.tags.clone(),
            preserve_existing_description: self.preserve_existing_description,
            tag_delta: self.tag_delta.clone(),
            tags_only: self.tags_only,
            expected_revision: self.expected_revision.clone(),
        }
    }

    /// The codex-hosts fields by name; empty ones are left out.
    pub(crate) fn codex_fields(&self) -> BTreeMap<String, String> {
        let mut fields = BTreeMap::new();
        if !self.description.trim().is_empty() {
            fields.insert(
                DESCRIPTION_FIELD.to_owned(),
                self.description.trim().to_owned(),
            );
        }
        if !self.tags.is_empty() {
            fields.insert(TAGS_FIELD.to_owned(), format_tags(&self.tags));
        }
        fields
    }

    /// Resolves codex-hosts metadata against the verified remote item's raw
    /// `current_description` and `current_tags`, honoring
    /// `preserve_existing_description` (preserving multiline text verbatim)
    /// and `tag_delta`.
    pub(crate) fn resolved_codex_fields(
        &self,
        current_description: &str,
        current_tags: &[String],
    ) -> BTreeMap<String, String> {
        let description = if self.preserve_existing_description {
            current_description
        } else {
            self.description.trim()
        };
        let tags = if let Some((added, removed)) = &self.tag_delta {
            let mut merged: Vec<String> = current_tags
                .iter()
                .filter(|tag| !removed.iter().any(|drop| crate::model::same_tag(drop, tag)))
                .cloned()
                .collect();
            merged.extend(added.iter().cloned());
            normalize_tags(merged)
        } else {
            normalize_tags(&self.tags)
        };
        let mut fields = BTreeMap::new();
        if !description.trim().is_empty() {
            fields.insert(DESCRIPTION_FIELD.to_owned(), description.to_owned());
        }
        if !tags.is_empty() {
            fields.insert(TAGS_FIELD.to_owned(), format_tags(&tags));
        }
        fields
    }
}

/// Why writing a host's item did not happen.
pub(crate) enum WriteFailure {
    /// The item changed in the vault since the editor read it.
    Conflict,
    /// The written item does not describe a host after all.
    Problem(ItemProblem),
    /// A failure that occurred strictly before any remote create/edit CLI
    /// mutation was dispatched (e.g. pre-write read, config check, or patch).
    BeforeWrite(RemoteFailure),
    Remote(RemoteFailure),
}

impl From<RemoteFailure> for WriteFailure {
    fn from(error: RemoteFailure) -> Self {
        Self::Remote(error)
    }
}

/// The check every password manager makes before it writes an item: one
/// whose revision is not the one the editor read was changed elsewhere
/// meanwhile. A write that read nothing (`expected` empty) creates or
/// replaces without asking. This is a pre-write check, not an atomic
/// compare-and-swap.
pub(crate) fn check_revision(expected: &str, current: Option<&str>) -> Result<(), WriteFailure> {
    if expected.is_empty() || current.is_some_and(|current| same_revision(current, expected)) {
        Ok(())
    } else {
        Err(WriteFailure::Conflict)
    }
}

/// How far apart two readings of one revision time can be. A server may
/// answer a write with the time it set and keep that time rounded to its
/// database's precision (Bitwarden on SQL Server keeps 1/300 s), so the
/// revision a write returned and the one a later read shows can differ by
/// a few milliseconds while naming the same change; another client's
/// change lands much later.
const SAME_REVISION_MILLIS: i64 = 10;

/// Whether two readings of an item's revision name the same change, for
/// any password manager: equal, or two UTC times (`2026-11-07T12:35:03.9233333Z`)
/// a few milliseconds apart. Counters such as 1Password's versions compare
/// as they are.
pub(crate) fn same_revision(current: &str, expected: &str) -> bool {
    current == expected
        || matches!(
            (revision_millis(current), revision_millis(expected)),
            (Some(current), Some(expected)) if (current - expected).abs() <= SAME_REVISION_MILLIS
        )
}

/// Whether `candidate` is demonstrably strictly older than `than` using
/// provider-aware ordering (monotonic unsigned integer versions for 1Password,
/// UTC RFC3339 timestamps separated by more than `SAME_REVISION_MILLIS` for
/// Bitwarden). Returns `false` for equal, newer, mismatched, or unparseable
/// revisions so callers preserve protection conservatively.
pub(crate) fn revision_is_strictly_older(candidate: &str, than: &str) -> bool {
    let (candidate, than) = (candidate.trim(), than.trim());
    if candidate.is_empty() || than.is_empty() || same_revision(candidate, than) {
        return false;
    }
    if let (Some(c), Some(t)) = (revision_millis(candidate), revision_millis(than)) {
        return t.saturating_sub(c) > SAME_REVISION_MILLIS;
    }
    if candidate.bytes().all(|b| b.is_ascii_digit())
        && than.bytes().all(|b| b.is_ascii_digit())
        && let (Ok(c), Ok(t)) = (candidate.parse::<u64>(), than.parse::<u64>())
    {
        return c < t;
    }
    false
}

/// Milliseconds since 1970 of a UTC time written as
/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z`; `None` for any other text.
fn revision_millis(text: &str) -> Option<i64> {
    fn number(text: &str, digits: usize) -> Option<i64> {
        (text.len() == digits && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    }
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let mut date = date.split('-');
    let (year, month, day) = (
        number(date.next()?, 4)?,
        number(date.next()?, 2)?,
        number(date.next()?, 2)?,
    );
    let (clock, fraction) = time.split_once('.').unwrap_or((time, "0"));
    let mut clock = clock.split(':');
    let (hour, minute, second) = (
        number(clock.next()?, 2)?,
        number(clock.next()?, 2)?,
        number(clock.next()?, 2)?,
    );
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if date.next().is_some()
        || clock.next().is_some()
        || !(1..=12).contains(&month)
        || !(1..=max_day).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || fraction.is_empty()
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let millis = format!("{fraction:0<3}")[..3].parse::<i64>().ok()?;
    // Days from 1970-01-01 to the civil date (Howard Hinnant's algorithm).
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis)
}

/// Rejects empty revisions and revisions demonstrably older than
/// `stored_revision` before admitting or merging a remote vault read.
pub(crate) fn check_incoming_revision_fresh(
    stored_revision: &str,
    incoming_revision: &str,
) -> Result<(), RemoteFailure> {
    if incoming_revision.trim().is_empty() {
        return Err(RemoteFailure::new(
            "STORE_WRITE_FAILED",
            "The password manager returned an item without a revision.",
        ));
    }
    if !stored_revision.trim().is_empty()
        && revision_is_strictly_older(incoming_revision, stored_revision)
    {
        return Err(RemoteFailure::new(
            "STORE_WRITE_FAILED",
            "The password manager returned a stale item revision; refresh and retry.",
        ));
    }
    Ok(())
}

/// Writes the facts into a mirror profile; local state (including the SSH
/// authentication method: a vault host may log in with a local key or the
/// agent, the item password serves password logins) is untouched. A changed
/// endpoint drops the host-key trust, as the editor does, so the next
/// connection verifies the new server afresh. A revision that names the
/// change the mirror already holds ([`same_revision`]) stays as it is, so
/// the form the user has open still matches the stored host.
pub(crate) fn apply(facts: &HostFacts, item: &ItemKey, host: &mut HostProfile) -> bool {
    apply_with_completeness(
        facts,
        item,
        host,
        item.provider == VaultProvider::OnePassword,
    )
}

pub(super) fn apply_with_completeness(
    facts: &HostFacts,
    item: &ItemKey,
    host: &mut HostProfile,
    metadata_complete: bool,
) -> bool {
    let before = host.clone();
    let revision = match host.vault.as_ref() {
        Some(held)
            if held.provider == item.provider
                && held.item_id == item.id
                && same_revision(&facts.revision, &held.revision_date) =>
        {
            held.revision_date.clone()
        }
        _ => facts.revision.clone(),
    };
    let endpoint_changed = host.address.trim() != facts.address
        || host.port != facts.port
        || host.protocol != facts.protocol;
    host.alias = facts.alias.clone();
    host.description = facts.description.clone();
    host.tags = facts.tags.clone();
    host.address = facts.address.clone();
    host.port = facts.port;
    host.protocol = facts.protocol;
    host.username = facts.username.clone();
    host.login_password_id = None;
    host.vault = Some(VaultHostRef {
        provider: item.provider,
        item_id: item.id,
        external_id: item.external_id.clone(),
        item_name: facts.alias.clone(),
        revision_date: revision,
        metadata_complete,
    });
    if endpoint_changed {
        host.host_fingerprint = None;
        host.host_key_algorithm = None;
        host.host_key_first_seen_unix = None;
        host.host_key_last_verified_unix = None;
        host.verified = false;
    }
    *host != before
}

/// A fresh mirror for an item seen for the first time; the profile id is
/// the item key's id.
#[cfg(test)]
pub(crate) fn mirror(facts: &HostFacts, item: &ItemKey) -> HostProfile {
    mirror_with_completeness(facts, item, item.provider == VaultProvider::OnePassword)
}

pub(crate) fn mirror_with_completeness(
    facts: &HostFacts,
    item: &ItemKey,
    metadata_complete: bool,
) -> HostProfile {
    let mut host = HostProfile::new(facts.alias.clone());
    host.id = item.id;
    apply_with_completeness(facts, item, &mut host, metadata_complete);
    host
}

/// Applies refreshed facts to an existing mirror. A name clash preserves
/// its local alias; the return value says whether the mirror changed.
pub(crate) fn refresh_mirror(hosts: &mut [HostProfile], item: &ItemKey, facts: &HostFacts) -> bool {
    let clash = hosts
        .iter()
        .any(|host| host.id != item.id && host.alias.trim().eq_ignore_ascii_case(&facts.alias));
    let Some(host) = hosts.iter_mut().find(|host| host.id == item.id) else {
        return false;
    };
    let before = host.clone();
    apply(facts, item, host);
    if clash {
        host.alias.clone_from(&before.alias);
    }
    *host != before
}
