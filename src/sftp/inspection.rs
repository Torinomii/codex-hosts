use std::collections::BTreeMap;

use super::*;

pub(crate) enum InspectionRequest {
    Stat { follow_symlinks: bool },
    List { max_entries: usize },
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum InspectionResult {
    Stat(StatResult),
    List(ListResult),
}

#[derive(Serialize)]
struct Metadata {
    schema_version: u32,
    status: &'static str,
    host_alias: String,
    remote_path: String,
    resolved_remote_path: String,
    verified_host_keys: Vec<VerifiedHostKey>,
}

#[derive(Serialize)]
pub(crate) struct StatResult {
    #[serde(flatten)]
    metadata: Metadata,
    exists: bool,
    #[serde(flatten)]
    attrs: Option<StatAttrs>,
}

#[derive(Serialize)]
struct Attrs {
    entry_type: &'static str,
    size: Option<u64>,
    permissions: Option<u32>,
    permissions_octal: Option<String>,
    mtime_unix: Option<u32>,
}

impl From<&FileAttrs> for Attrs {
    fn from(attrs: &FileAttrs) -> Self {
        Self {
            entry_type: attrs.entry_type(),
            size: attrs.size,
            permissions: attrs.permissions,
            permissions_octal: attrs.permissions_octal(),
            mtime_unix: attrs.mtime,
        }
    }
}

#[derive(Serialize)]
struct StatAttrs {
    #[serde(flatten)]
    entry: Attrs,
    uid: Option<u32>,
    gid: Option<u32>,
    atime_unix: Option<u32>,
}

#[derive(Serialize)]
struct ListEntry {
    name: String,
    #[serde(flatten)]
    attrs: Attrs,
}

#[derive(Serialize)]
pub(crate) struct ListResult {
    #[serde(flatten)]
    metadata: Metadata,
    entries: Vec<ListEntry>,
    total_entries: usize,
    truncated: bool,
}

impl InspectionRequest {
    pub(crate) fn validate(&self, host: &HostProfile, path: &str) -> Result<(), RemoteFailure> {
        require_ssh(host)?;
        validate_path(path)
    }

    pub(crate) async fn run(
        self,
        path: String,
        host: &HostProfile,
        hosts: &[HostProfile],
        limits: OperationLimits,
        cancellation: &CancellationToken,
    ) -> Result<InspectionResult, RemoteFailure> {
        let event = match self {
            Self::Stat { .. } => "sftp_stat",
            Self::List { .. } => "sftp_list",
        };
        let audit = crate::logging::Span::new("sftp", event, Some(&host.alias));
        let outcome = self.inspect(path, host, hosts, limits, cancellation).await;
        audit.finish(&outcome, || {
            outcome
                .as_ref()
                .map_or(serde_json::Value::Null, InspectionResult::audit_metrics)
        });
        outcome
    }

    async fn inspect(
        self,
        path: String,
        host: &HostProfile,
        hosts: &[HostProfile],
        limits: OperationLimits,
        cancellation: &CancellationToken,
    ) -> Result<InspectionResult, RemoteFailure> {
        let remote_path = &path;
        let session = run_session(host, hosts, limits, cancellation, None, async |sftp, _| {
            let resolved = sftp.expand_path(remote_path).await?;
            let output = match self {
                Self::Stat { follow_symlinks } => {
                    let kind = if follow_symlinks { STAT } else { LSTAT };
                    Inspection::Stat(sftp.stat_optional(kind, &resolved).await?)
                }
                Self::List { max_entries } => {
                    let (entries, total) =
                        list(sftp, &resolved, max_entries.clamp(1, 5000)).await?;
                    Inspection::List(entries, total)
                }
            };
            Ok((String::from_utf8_lossy(&resolved).into_owned(), output))
        })
        .await?;
        let (resolved_remote_path, output) = session.value;
        let metadata = Metadata {
            schema_version: crate::tool::SCHEMA_VERSION,
            status: "ok",
            host_alias: host.alias.clone(),
            remote_path: path,
            resolved_remote_path,
            verified_host_keys: session.verified_host_keys,
        };
        Ok(match output {
            Inspection::Stat(attrs) => InspectionResult::Stat(StatResult {
                metadata,
                exists: attrs.is_some(),
                attrs: attrs.map(|attrs| StatAttrs {
                    entry: Attrs::from(&attrs),
                    uid: attrs.uid,
                    gid: attrs.gid,
                    atime_unix: attrs.atime,
                }),
            }),
            Inspection::List(entries, total_entries) => InspectionResult::List(ListResult {
                metadata,
                truncated: total_entries > entries.len(),
                entries,
                total_entries,
            }),
        })
    }
}

enum Inspection {
    Stat(Option<FileAttrs>),
    List(Vec<ListEntry>, usize),
}

impl InspectionResult {
    pub(crate) fn audit_metrics(&self) -> serde_json::Value {
        match self {
            Self::Stat(result) => serde_json::json!({"exists": result.exists}),
            Self::List(result) => serde_json::json!({
                "returned_entries": result.entries.len(), "total_entries": result.total_entries,
                "output_truncated": result.truncated,
            }),
        }
    }

    pub(crate) fn verified_host_keys(&self) -> &[VerifiedHostKey] {
        match self {
            Self::Stat(result) => &result.metadata.verified_host_keys,
            Self::List(result) => &result.metadata.verified_host_keys,
        }
    }
}

async fn list(
    sftp: &mut Sftp,
    path: &[u8],
    max: usize,
) -> Result<(Vec<ListEntry>, usize), RemoteFailure> {
    let handle = sftp.open_dir(path).await?;
    // Keep only the first max entries in sort order even for very large directories.
    let mut entries = BTreeMap::new();
    let mut total = 0;
    while let Some(batch) = sftp.read_dir(&handle).await? {
        for entry in batch {
            if matches!(entry.name.as_slice(), b"." | b"..") {
                continue;
            }
            let name = String::from_utf8_lossy(&entry.name).into_owned();
            let key = (!entry.attrs.is_directory(), name, total);
            total += 1;
            if entries.len() < max
                || entries
                    .last_key_value()
                    .is_some_and(|(last, _)| &key < last)
            {
                entries.insert(key, Attrs::from(&entry.attrs));
                if entries.len() > max {
                    entries.pop_last();
                }
            }
        }
    }
    sftp.close_file(&handle).await?;
    Ok((
        entries
            .into_iter()
            .map(|((_, name, _), attrs)| ListEntry { name, attrs })
            .collect(),
        total,
    ))
}
