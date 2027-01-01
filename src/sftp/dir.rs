use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path};

use super::file::{self, UploadOptions};
use super::glob::Excludes;
use super::manager::{TransferInfo, TransferKind};
use super::*;

pub(crate) struct DirRequest {
    pub(crate) direction: Direction,
    pub(crate) local_path: PathBuf,
    pub(crate) remote_path: String,
    pub(crate) overwrite: bool,
    pub(crate) skip_existing: bool,
    pub(crate) create_parents: bool,
    pub(crate) exclude: Vec<String>,
    pub(crate) max_files: Option<usize>,
    pub(crate) atomic: Option<bool>,
    pub(crate) resume: bool,
}

pub(crate) struct PreparedDir(DirRequest);

#[derive(Serialize)]
pub(crate) struct DirTransferResult {
    schema_version: u32,
    status: &'static str,
    host_alias: String,
    direction: Direction,
    protocol: &'static str,
    local_path: PathBuf,
    remote_path: String,
    pub(crate) resolved_remote_path: String,
    pub(crate) files_transferred: usize,
    pub(crate) files_skipped: usize,
    pub(crate) directories_created: usize,
    pub(crate) symlinks_skipped: usize,
    pub(crate) bytes_transferred: u64,
    pub(crate) resumed_from_bytes: u64,
    pub(crate) duration_ms: u128,
    pub(crate) verified_host_keys: Vec<VerifiedHostKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) warning: Option<String>,
}

impl DirRequest {
    pub(super) async fn prepare(
        mut self,
        host: &HostProfile,
    ) -> Result<PreparedDir, RemoteFailure> {
        require_ssh(host)?;
        validate_path(&self.remote_path)?;
        validate_options(
            self.direction,
            self.atomic,
            self.resume,
            self.overwrite,
            self.skip_existing,
        )?;
        if !self.local_path.is_absolute() {
            return Err(local_error("The local directory path must be absolute."));
        }
        self.local_path = normalize_local_root(&self.local_path);
        local_task(move || {
            local_ancestors(&self.local_path, false)?;
            match metadata(&self.local_path)? {
                Some(attrs) if attrs.is_dir() && !is_local_link(&attrs) => {}
                None if self.direction == Direction::Download => {
                    if !self.create_parents
                        && let Some(parent) = self.local_path.parent()
                        && metadata(parent)?.is_none()
                    {
                        return Err(local_error(
                            "The local parent directory does not exist (set create_parents:true to create it).",
                        ));
                    }
                }
                _ => {
                    return Err(local_error(
                        "The local root must be a directory without symlinks.",
                    ));
                }
            }
            Ok(PreparedDir(self))
        })
        .await
    }
}

impl PreparedDir {
    pub(super) fn audit(&self) -> TransferAudit {
        TransferAudit::new(self.0.direction, self.0.atomic, self.0.resume)
    }

    pub(super) fn review_summary(&self) -> String {
        let request = &self.0;
        let mut summary =
            review_paths(request.direction, &request.local_path, &request.remote_path);
        summary.push_str(" [recursive]");
        for (enabled, flag) in [
            (request.overwrite, " [overwrite]"),
            (request.skip_existing, " [skip existing]"),
            (request.create_parents, " [create parents]"),
            (request.resume, " [resume]"),
            (
                request.atomic == Some(false) && !request.resume,
                " [direct write]",
            ),
        ] {
            if enabled {
                summary.push_str(flag);
            }
        }
        summary
    }

    pub(super) fn info(&self) -> TransferInfo {
        TransferInfo {
            direction: self.0.direction,
            kind: TransferKind::Directory,
            local_path: self.0.local_path.clone(),
            remote_path: self.0.remote_path.clone(),
            total_bytes: None,
            total_files: None,
            audit: self.audit(),
        }
    }

    pub(super) async fn run(
        self,
        host: &HostProfile,
        hosts: &[HostProfile],
        limits: OperationLimits,
        cancellation: &CancellationToken,
        callback: Option<ProgressCallback>,
    ) -> Result<DirTransferResult, RemoteFailure> {
        let request = &self.0;
        let max = request.max_files.unwrap_or(2000).min(10_000);
        let session = run_session(
            host,
            hosts,
            limits,
            cancellation,
            callback,
            async |sftp, meter| {
                let expanded = sftp.expand_path(&request.remote_path).await?;
                let resolved = String::from_utf8_lossy(&expanded).into_owned();
                // Trailing separators can cause LSTAT to follow a directory symlink.
                let end = expanded
                    .iter()
                    .rposition(|byte| *byte != b'/')
                    .map_or(1, |index| index + 1);
                let root = &expanded[..end];
                meter.progress.resolved_remote_path = Some(resolved.clone());
                meter.report();
                let excludes = Excludes::new(&request.exclude);
                let tree = match request.direction {
                    Direction::Upload => {
                        let local = request.local_path.clone();
                        let activity = meter.activity.clone();
                        local_task(move || scan_local(&local, &excludes, max, &activity)).await?
                    }
                    Direction::Download => {
                        remote_ancestors(sftp, root, false).await?;
                        scan_remote(sftp, root, &excludes, max).await?
                    }
                };
                if request.direction == Direction::Download {
                    tree.check_download_collisions(request.resume)?;
                }
                tree.report(meter);
                transfer_tree(sftp, root, request, tree, meter).await?;
                meter.progress.current_file = None;
                Ok(resolved)
            },
        )
        .await?;
        let progress = session.progress;
        Ok(DirTransferResult {
            schema_version: crate::tool::SCHEMA_VERSION,
            status: "ok",
            host_alias: host.alias.clone(),
            direction: self.0.direction,
            protocol: "sftp",
            local_path: self.0.local_path,
            remote_path: self.0.remote_path,
            resolved_remote_path: session.value,
            files_transferred: progress.files_transferred,
            files_skipped: progress.files_skipped,
            directories_created: progress.directories_created,
            symlinks_skipped: progress.symlinks_skipped,
            bytes_transferred: progress.bytes_transferred,
            resumed_from_bytes: progress.resumed_from_bytes,
            duration_ms: progress.elapsed.as_millis(),
            verified_host_keys: session.verified_host_keys,
            warning: session.warning,
        })
    }
}

struct Entry {
    relative: PathBuf,
    remote: Vec<u8>,
    kind: EntryKind,
}

enum EntryKind {
    Directory,
    File(Option<u64>),
}

const MAX_DIR_DEPTH: usize = 128;
const DEFAULT_MAX_DIRS: usize = 2_000;

#[derive(Default)]
struct Tree {
    entries: Vec<Entry>,
    files: usize,
    dirs: usize,
    links: usize,
}

impl Tree {
    fn dir(
        &mut self,
        relative: PathBuf,
        remote: Vec<u8>,
        depth: usize,
        max: usize,
    ) -> Result<(), RemoteFailure> {
        if depth > MAX_DIR_DEPTH || self.dirs >= max.max(DEFAULT_MAX_DIRS) {
            return Err(RemoteFailure::new(
                "SFTP_LIMIT",
                "The directory transfer exceeds its directory count or depth limit.",
            ));
        }
        self.dirs += 1;
        self.entries.push(Entry {
            relative,
            remote,
            kind: EntryKind::Directory,
        });
        Ok(())
    }

    fn file(
        &mut self,
        relative: PathBuf,
        remote: Vec<u8>,
        size: Option<u64>,
        max: usize,
    ) -> Result<(), RemoteFailure> {
        if self.files >= max {
            return Err(RemoteFailure::new(
                "SFTP_LIMIT",
                "The directory transfer exceeds its max_files limit.",
            ));
        }
        self.files += 1;
        self.entries.push(Entry {
            relative,
            remote,
            kind: EntryKind::File(size),
        });
        Ok(())
    }

    fn report(&self, meter: &mut ProgressMeter) {
        meter.progress.total_files = Some(self.files);
        meter.progress.symlinks_skipped = self.links;
        meter.set_total(
            self.entries
                .iter()
                .try_fold(0u64, |total, entry| match entry.kind {
                    EntryKind::Directory => Some(total),
                    EntryKind::File(size) => total.checked_add(size?),
                }),
        );
    }

    fn check_download_collisions(&self, check_resume_partials: bool) -> Result<(), RemoteFailure> {
        self.check_download_collisions_with_case(check_resume_partials, cfg!(windows))
    }

    fn check_download_collisions_with_case(
        &self,
        check_resume_partials: bool,
        case_insensitive: bool,
    ) -> Result<(), RemoteFailure> {
        let mut seen: HashMap<PathFoldKey, Vec<(&Path, bool)>> = HashMap::new();
        for entry in &self.entries {
            let is_dir = matches!(entry.kind, EntryKind::Directory);
            let normalized = PathFoldKey::new(&entry.relative, case_insensitive);
            let bucket = seen.entry(normalized).or_default();
            if let Some(&(prev, _)) = bucket
                .iter()
                .find(|(prev, _)| paths_collide(prev, &entry.relative, case_insensitive))
            {
                return Err(local_error(format!(
                    "Remote download paths conflict on the local filesystem: '{}' and '{}'.",
                    prev.display(),
                    entry.relative.display()
                )));
            }
            bucket.push((entry.relative.as_path(), is_dir));
        }
        // Check ancestor directory components against file entries so
        // case-colliding `Logs` (dir) and `logs` (file) fail before writing.
        for entry in &self.entries {
            let mut ancestor = entry.relative.parent();
            while let Some(parent) = ancestor {
                if parent.as_os_str().is_empty() {
                    break;
                }
                let parent_key = PathFoldKey::new(parent, case_insensitive);
                if let Some(bucket) = seen.get(&parent_key)
                    && let Some(&(prev, prev_is_dir)) = bucket
                        .iter()
                        .find(|(prev, _)| paths_collide(prev, parent, case_insensitive))
                    && !prev_is_dir
                {
                    return Err(local_error(format!(
                        "Remote download path '{}' conflicts with file '{}' on the local filesystem.",
                        entry.relative.display(),
                        prev.display()
                    )));
                }
                ancestor = parent.parent();
            }
        }
        if check_resume_partials {
            let mut partials: HashMap<PathFoldKey, Vec<PathBuf>> = HashMap::new();
            for entry in &self.entries {
                if matches!(entry.kind, EntryKind::File(_)) {
                    let partial = file::partial_path(&entry.relative)?;
                    let partial_key = PathFoldKey::new(&partial, case_insensitive);
                    if seen.get(&partial_key).is_some_and(|bucket| {
                        bucket
                            .iter()
                            .any(|(prev, _)| paths_collide(prev, &partial, case_insensitive))
                    }) {
                        return Err(local_error(
                            "A download path conflicts with a resume partial file.",
                        ));
                    }
                    let bucket = partials.entry(partial_key).or_default();
                    if bucket
                        .iter()
                        .any(|prev| paths_collide(prev, &partial, case_insensitive))
                    {
                        return Err(local_error(
                            "A download path conflicts with a resume partial file.",
                        ));
                    }
                    bucket.push(partial);
                }
            }
        }
        Ok(())
    }
}

#[derive(Hash, PartialEq, Eq)]
enum PathFoldKey {
    Exact(String),
    #[cfg(windows)]
    WindowsUpper(Vec<u16>),
    #[cfg(not(windows))]
    SimpleUpper(String),
}

impl PathFoldKey {
    fn new(path: &Path, case_insensitive: bool) -> Self {
        let normalized = normalize_collision_path(path);
        if !case_insensitive {
            return Self::Exact(normalized);
        }
        #[cfg(windows)]
        {
            Self::WindowsUpper(windows_invariant_uppercase(&normalized))
        }
        #[cfg(not(windows))]
        {
            let folded = normalized
                .chars()
                .map(|ch| {
                    let mut upper = ch.to_uppercase();
                    match (upper.next(), upper.next()) {
                        (Some(mapped), None) => mapped,
                        _ => ch,
                    }
                })
                .collect();
            Self::SimpleUpper(folded)
        }
    }
}

fn normalize_collision_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn paths_collide(left: &Path, right: &Path, case_insensitive: bool) -> bool {
    let left_norm = normalize_collision_path(left);
    let right_norm = normalize_collision_path(right);
    if !case_insensitive {
        return left_norm == right_norm;
    }
    #[cfg(windows)]
    {
        windows_ordinal_equal(&left_norm, &right_norm)
    }
    #[cfg(not(windows))]
    {
        PathFoldKey::new(left, true) == PathFoldKey::new(right, true)
    }
}

#[cfg(windows)]
fn windows_invariant_uppercase(text: &str) -> Vec<u16> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LCMapStringEx(
            lp_locale_name: *const u16,
            dw_map_flags: u32,
            lp_src_str: *const u16,
            cch_src: i32,
            lp_dest_str: *mut u16,
            cch_dest: i32,
            lp_version_information: *const std::ffi::c_void,
            lp_reserved: *const std::ffi::c_void,
            sort_handle: usize,
        ) -> i32;
    }
    const LCMAP_UPPERCASE: u32 = 0x0000_0200;
    const INVARIANT: [u16; 1] = [0];
    let src: Vec<u16> = text.encode_utf16().collect();
    if src.is_empty() {
        return src;
    }
    let Ok(src_len) = i32::try_from(src.len()) else {
        return src;
    };
    let needed = unsafe {
        LCMapStringEx(
            INVARIANT.as_ptr(),
            LCMAP_UPPERCASE,
            src.as_ptr(),
            src_len,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if needed <= 0 {
        return src;
    }
    let mut dst = vec![0u16; needed as usize];
    let written = unsafe {
        LCMapStringEx(
            INVARIANT.as_ptr(),
            LCMAP_UPPERCASE,
            src.as_ptr(),
            src_len,
            dst.as_mut_ptr(),
            needed,
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if written <= 0 {
        return src;
    }
    dst.truncate(written as usize);
    dst
}

#[cfg(windows)]
fn windows_ordinal_equal(left: &str, right: &str) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CompareStringOrdinal(
            lp_string1: *const u16,
            cch_count1: i32,
            lp_string2: *const u16,
            cch_count2: i32,
            b_ignore_case: i32,
        ) -> i32;
    }
    const CSTR_EQUAL: i32 = 2;
    let left_u16: Vec<u16> = left.encode_utf16().collect();
    let right_u16: Vec<u16> = right.encode_utf16().collect();
    if left_u16.len() != right_u16.len() {
        return false;
    }
    let Ok(len) = i32::try_from(left_u16.len()) else {
        return left_u16 == right_u16;
    };
    unsafe {
        CompareStringOrdinal(left_u16.as_ptr(), len, right_u16.as_ptr(), len, 1) == CSTR_EQUAL
    }
}

fn scan_local(
    root: &Path,
    exclude: &Excludes,
    max: usize,
    activity: &watch::Sender<Instant>,
) -> Result<Tree, RemoteFailure> {
    let mut tree = Tree::default();
    let mut pending = VecDeque::from([(PathBuf::new(), Vec::new(), 0usize)]);
    while let Some((relative, remote, depth)) = pending.pop_front() {
        if activity.is_closed() {
            return Err(RemoteFailure::new(
                "CANCELLED",
                "The SFTP operation was cancelled.",
            ));
        }
        activity.send_replace(Instant::now());
        let local = root.join(&relative);
        if !metadata(&local)?.is_some_and(|attrs| attrs.is_dir() && !is_local_link(&attrs)) {
            return Err(local_error(
                "A local source directory changed during enumeration.",
            ));
        }
        let entries = fs::read_dir(&local)
            .map_err(|_| local_error("A local source directory could not be listed."))?;
        for entry in entries {
            if activity.is_closed() {
                return Err(RemoteFailure::new(
                    "CANCELLED",
                    "The SFTP operation was cancelled.",
                ));
            }
            activity.send_replace(Instant::now());
            let entry =
                entry.map_err(|_| local_error("A local source entry could not be listed."))?;
            let name = entry.file_name();
            let name_bytes = name.as_encoded_bytes();
            let remote = join_remote(&remote, name_bytes);
            if exclude.matches(&String::from_utf8_lossy(&remote)) {
                continue;
            }
            validate_local_entry_name(name_bytes)?;
            let relative = relative.join(name);
            let Some(attrs) = metadata(&entry.path())? else {
                continue;
            };
            if is_local_link(&attrs) {
                tree.links += 1;
            } else if attrs.is_dir() {
                let next_depth = depth + 1;
                tree.dir(relative.clone(), remote.clone(), next_depth, max)?;
                pending.push_back((relative, remote, next_depth));
            } else if attrs.is_file() {
                tree.file(relative, remote, Some(attrs.len()), max)?;
            }
        }
    }
    Ok(tree)
}

async fn scan_remote(
    sftp: &mut Sftp,
    root: &[u8],
    exclude: &Excludes,
    max: usize,
) -> Result<Tree, RemoteFailure> {
    let mut tree = Tree::default();
    let mut pending = VecDeque::from([(PathBuf::new(), Vec::new(), 0usize)]);
    while let Some((relative, remote, depth)) = pending.pop_front() {
        let dir = join_remote(root, &remote);
        if !sftp.attrs(LSTAT, &dir).await?.is_directory() {
            return Err(failed(
                "The remote source must be a directory without symlinks.",
            ));
        }
        let handle = sftp.open_dir(&dir).await?;
        while let Some(batch) = sftp.read_dir(&handle).await? {
            for entry in batch {
                // Servers can include directory pseudo-entries in READDIR.
                // They are never interpreted as child paths.
                if matches!(entry.name.as_slice(), b"." | b"..")
                    && entry.attrs.kind().is_none_or(|kind| kind == DIRECTORY)
                {
                    continue;
                }
                validate_name(&entry.name)?;
                let child = join_remote(&remote, &entry.name);
                if exclude.matches(&String::from_utf8_lossy(&child)) {
                    continue;
                }
                let attrs = if entry.attrs.kind().is_some() {
                    entry.attrs
                } else {
                    sftp.attrs(LSTAT, &join_remote(root, &child)).await?
                };
                match attrs.kind() {
                    Some(DIRECTORY) => {
                        let relative = relative.join(local_name(&entry.name)?);
                        let next_depth = depth + 1;
                        tree.dir(relative.clone(), child.clone(), next_depth, max)?;
                        pending.push_back((relative, child, next_depth));
                    }
                    Some(REGULAR) => tree.file(
                        relative.join(local_name(&entry.name)?),
                        child,
                        attrs.size,
                        max,
                    )?,
                    Some(SYMLINK) => tree.links += 1,
                    _ => {}
                }
            }
        }
        sftp.close_file(&handle).await?;
    }
    Ok(tree)
}

async fn transfer_tree(
    sftp: &mut Sftp,
    root: &[u8],
    request: &DirRequest,
    tree: Tree,
    meter: &mut ProgressMeter,
) -> Result<(), RemoteFailure> {
    let local_root = request.local_path.clone();
    let parents = request.create_parents;
    meter.progress.directories_created += match request.direction {
        Direction::Upload => {
            let created = remote_ancestors(sftp, root, parents).await?;
            let root_created = remote_dir(sftp, root)
                .await?
                .ok_or_else(|| failed("The remote destination root is a symlink."))?;
            created + usize::from(root_created)
        }
        Direction::Download => {
            local_task(move || {
                let created = local_ancestors(&local_root, parents)?;
                let root_created = local_dir(&local_root)?
                    .ok_or_else(|| local_error("The local destination root is a symlink."))?;
                Ok(created + usize::from(root_created))
            })
            .await?
        }
    };
    let mut blocked = HashSet::new();
    for entry in tree.entries {
        if entry
            .relative
            .parent()
            .is_some_and(|parent| blocked.contains(parent))
        {
            if matches!(entry.kind, EntryKind::Directory) {
                blocked.insert(entry.relative);
            }
            continue;
        }
        let local = request.local_path.join(&entry.relative);
        let remote = join_remote(root, &entry.remote);
        match entry.kind {
            EntryKind::Directory => {
                let created = match request.direction {
                    Direction::Upload => remote_dir(sftp, &remote).await?,
                    Direction::Download => local_task(move || local_dir(&local)).await?,
                };
                if let Some(created) = created {
                    meter.progress.directories_created += usize::from(created);
                } else {
                    meter.progress.symlinks_skipped += 1;
                    blocked.insert(entry.relative);
                }
            }
            EntryKind::File(_) => {
                meter.progress.current_file =
                    Some(String::from_utf8_lossy(&entry.remote).into_owned());
                meter.report_if_due();
                let outcome = match request.direction {
                    Direction::Upload => upload_entry(sftp, &remote, local, request, meter).await,
                    Direction::Download => {
                        download_entry(sftp, &remote, local, request, meter).await
                    }
                };
                match outcome {
                    Ok(Outcome::Written) => {
                        meter.progress.files_transferred += 1;
                        meter.report();
                        if request.direction == Direction::Upload {
                            // Reclaim any non-POSIX overwrite backup before staging the next file
                            // so recursive overwrites do not accumulate disk usage across files,
                            // draining the REMOVE reply under the transfer's active timeout/cancel
                            // budget so the shared SFTP channel stays synchronized.
                            sftp.reclaim_published_backups().await?;
                        }
                    }
                    Ok(Outcome::Symlink) => meter.progress.symlinks_skipped += 1,
                    Ok(Outcome::Existing) => meter.progress.files_skipped += 1,
                    Err(error) if request.skip_existing && error.code == "SFTP_ALREADY_EXISTS" => {
                        let _ = sftp.cleanup_stage().await;
                        meter.progress.files_skipped += 1;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        meter.report_if_due();
    }
    Ok(())
}

enum Outcome {
    Written,
    Symlink,
    Existing,
}

async fn upload_entry(
    sftp: &mut Sftp,
    remote: &[u8],
    local: PathBuf,
    request: &DirRequest,
    meter: &mut ProgressMeter,
) -> Result<Outcome, RemoteFailure> {
    if let Some(attrs) = sftp.stat_optional(LSTAT, remote).await? {
        if attrs.kind() == Some(SYMLINK) {
            return Ok(Outcome::Symlink);
        }
        if request.skip_existing && attrs.kind() == Some(REGULAR) {
            return Ok(Outcome::Existing);
        }
    }
    let source = local_task(move || {
        local_ancestors(&local, false)?;
        if metadata(&local)?.is_some_and(|attrs| is_local_link(&attrs)) {
            return Ok(None);
        }
        file::open_source(&local).map(Some)
    })
    .await?;
    let Some(source) = source else {
        return Ok(Outcome::Symlink);
    };
    file::upload(
        sftp,
        remote,
        source,
        UploadOptions {
            overwrite: request.overwrite,
            mode: None,
            atomic: request.atomic.unwrap_or(!request.resume),
            resume: request.resume,
            no_symlinks: true,
        },
        meter,
    )
    .await?;
    Ok(Outcome::Written)
}

async fn download_entry(
    sftp: &mut Sftp,
    remote: &[u8],
    local: PathBuf,
    request: &DirRequest,
    meter: &mut ProgressMeter,
) -> Result<Outcome, RemoteFailure> {
    let attrs = sftp.attrs(LSTAT, remote).await?;
    if attrs.kind() == Some(SYMLINK) {
        return Ok(Outcome::Symlink);
    }
    if attrs.kind() != Some(REGULAR) {
        return Err(failed("A remote source entry is no longer a regular file."));
    }
    let check = local.clone();
    let overwrite = request.overwrite;
    let skip = request.skip_existing;
    let existing = local_task(move || {
        local_ancestors(&check, false)?;
        if let Some(attrs) = metadata(&check)? {
            if is_local_link(&attrs) {
                return Ok(Some(Outcome::Symlink));
            }
            if attrs.is_file() && skip {
                return Ok(Some(Outcome::Existing));
            }
            if attrs.is_dir() {
                return Err(is_directory());
            }
            if !overwrite {
                return Err(already_exists());
            }
            if !attrs.is_file() {
                return Err(local_error("The local destination must be a regular file."));
            }
        }
        Ok(None)
    })
    .await?;
    if let Some(existing) = existing {
        return Ok(existing);
    }
    let (_, temporary) = file::download(
        sftp,
        remote,
        &local,
        attrs.size,
        false,
        request.resume,
        meter,
    )
    .await?;
    temporary.publish(&local, overwrite, meter).await?;
    Ok(Outcome::Written)
}

fn join_remote(parent: &[u8], child: &[u8]) -> Vec<u8> {
    let mut path = parent.to_vec();
    if !path.is_empty() && !child.is_empty() && !path.ends_with(b"/") {
        path.push(b'/');
    }
    path.extend_from_slice(child);
    path
}

fn validate_name(name: &[u8]) -> Result<(), RemoteFailure> {
    if matches!(name, b"" | b"." | b"..")
        || name.iter().any(|byte| matches!(byte, b'/' | b'\\' | 0))
    {
        return Err(failed(
            "The SFTP server sent an unsafe directory entry name.",
        ));
    }
    Ok(())
}

fn local_name(name: &[u8]) -> Result<OsString, RemoteFailure> {
    #[cfg(unix)]
    let name = {
        use std::os::unix::ffi::OsStrExt;
        OsStr::from_bytes(name)
    };
    #[cfg(not(unix))]
    let name = OsStr::new(
        std::str::from_utf8(name)
            .map_err(|_| failed("A remote directory entry name cannot be represented locally."))?,
    );

    let mut components = Path::new(name).components();
    if components.next() != Some(Component::Normal(name)) || components.next().is_some() {
        return Err(failed(
            "The SFTP server sent an unsafe directory entry name.",
        ));
    }
    #[cfg(windows)]
    {
        let value = name.to_string_lossy();
        let stem = value
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            });
        if device
            || value.ends_with(['.', ' '])
            || value
                .chars()
                .any(|ch| ch.is_control() || matches!(ch, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(failed(
                "The SFTP server sent an unsafe directory entry name.",
            ));
        }
    }
    Ok(name.to_owned())
}

async fn remote_ancestors(
    sftp: &mut Sftp,
    path: &[u8],
    create: bool,
) -> Result<usize, RemoteFailure> {
    let mut created = 0;
    let end = path
        .iter()
        .rposition(|byte| *byte != b'/')
        .map_or(0, |index| index + 1);
    let mut start = 0;
    for (index, byte) in path[..end].iter().enumerate() {
        if *byte != b'/' {
            continue;
        }
        let component = &path[start..index];
        start = index + 1;
        if component.is_empty() {
            continue;
        }
        let prefix = &path[..index];
        if is_windows_drive_prefix(prefix) {
            continue;
        }
        // Use STAT for existing OS ancestors above the transferred root so standard
        // symlinked system roots (such as macOS /tmp -> private/tmp or /home -> /var/home)
        // work normally, while the target root and all tree entries still refuse symlinks.
        match sftp.stat_optional(STAT, prefix).await? {
            Some(attrs) if attrs.is_directory() => {}
            None if create => {
                sftp.mkdir(prefix).await?;
                created += 1;
            }
            None => {
                return Err(RemoteFailure::new(
                    "SFTP_NOT_FOUND",
                    "A remote parent directory was not found.",
                ));
            }
            _ => {
                return Err(failed("A remote parent path is not a directory."));
            }
        }
    }
    Ok(created)
}

async fn remote_dir(sftp: &mut Sftp, path: &[u8]) -> Result<Option<bool>, RemoteFailure> {
    match sftp.stat_optional(LSTAT, path).await? {
        Some(attrs) if attrs.kind() == Some(SYMLINK) => Ok(None),
        Some(attrs) if attrs.is_directory() => Ok(Some(false)),
        Some(_) => Err(already_exists()),
        None => match sftp.mkdir(path).await {
            Ok(()) => Ok(Some(true)),
            Err(error) => match sftp.stat_optional(LSTAT, path).await? {
                Some(attrs) if attrs.is_directory() => Ok(Some(false)),
                Some(attrs) if attrs.kind() == Some(SYMLINK) => Ok(None),
                _ => Err(error),
            },
        },
    }
}

fn metadata(path: &Path) -> Result<Option<Metadata>, RemoteFailure> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(local_error(
            "The local directory entry could not be inspected.",
        )),
    }
}

fn normalize_local_root(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        normalized.push(component.as_os_str());
    }
    normalized
}

fn validate_local_entry_name(name: &[u8]) -> Result<(), RemoteFailure> {
    if name.is_empty()
        || matches!(name, b"." | b"..")
        || name.iter().any(|byte| matches!(byte, 0 | b'/' | b'\\'))
    {
        return Err(local_error(
            "A local directory entry has an unsupported path name.",
        ));
    }
    Ok(())
}

pub(super) fn is_local_link(metadata: &Metadata) -> bool {
    // On Windows, Rust's is_symlink() already checks name-surrogate reparse
    // points (symlinks, junctions, mount points) without misclassifying
    // OneDrive Cloud Files, WOF, or deduplicated files.
    metadata.file_type().is_symlink()
}

fn local_ancestors(path: &Path, create: bool) -> Result<usize, RemoteFailure> {
    let mut created = 0;
    for parent in path
        .ancestors()
        .skip(1)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        // Windows ancestors of C:\ also include the drive prefix C:.
        if parent
            .components()
            .all(|component| matches!(component, Component::Prefix(_)))
        {
            continue;
        }
        match metadata(parent)? {
            Some(attrs) if attrs.is_dir() && !is_local_link(&attrs) => {}
            None if create => {
                created += usize::from(
                    local_dir(parent)?
                        .ok_or_else(|| local_error("A local parent path is a symlink."))?,
                );
            }
            None => {}
            _ => {
                return Err(local_error(
                    "A local parent path is not a directory without symlinks.",
                ));
            }
        }
    }
    Ok(created)
}

fn local_dir(path: &Path) -> Result<Option<bool>, RemoteFailure> {
    let created = fs::create_dir(path).is_ok();
    match metadata(path)? {
        Some(attrs) if is_local_link(&attrs) => Ok(None),
        Some(attrs) if attrs.is_dir() => Ok(Some(created)),
        _ => Err(local_error(
            "A local destination directory could not be created.",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_collision_check_rejects_case_distinct_and_file_dir_conflicts() {
        let mut tree = Tree::default();
        tree.file(
            PathBuf::from("Report.txt"),
            b"Report.txt".to_vec(),
            Some(1),
            100,
        )
        .unwrap();
        tree.file(
            PathBuf::from("report.txt"),
            b"report.txt".to_vec(),
            Some(1),
            100,
        )
        .unwrap();
        assert!(
            tree.check_download_collisions_with_case(false, true)
                .is_err(),
            "case-insensitive destination must reject Report.txt + report.txt"
        );

        let mut dir_vs_file = Tree::default();
        dir_vs_file
            .file(PathBuf::from("logs"), b"logs".to_vec(), Some(1), 100)
            .unwrap();
        dir_vs_file
            .file(
                PathBuf::from("Logs").join("app.log"),
                b"Logs/app.log".to_vec(),
                Some(1),
                100,
            )
            .unwrap();
        assert!(
            dir_vs_file
                .check_download_collisions_with_case(false, true)
                .is_err(),
            "case-insensitive destination must reject file 'logs' vs 'Logs/app.log'"
        );

        // H3: Windows ordinal case folding treats Greek final sigma (ς),
        // lowercase sigma (σ), and uppercase sigma (Σ) as identical, whereas
        // contextual `str::to_lowercase()` folds `AΣ` -> `aς` != `aσ`.
        let mut greek = Tree::default();
        greek
            .file(PathBuf::from("AΣ"), "AΣ".as_bytes().to_vec(), Some(1), 100)
            .unwrap();
        greek
            .file(PathBuf::from("aσ"), "aσ".as_bytes().to_vec(), Some(1), 100)
            .unwrap();
        assert!(
            greek
                .check_download_collisions_with_case(false, true)
                .is_err(),
            "H3: Windows ordinal case folding must reject 'AΣ' vs 'aσ'"
        );

        // Windows ordinal case folding maps U+1FB3 (`ᾳ`) to U+1FBC (`ᾼ`),
        // which Rust's multi-char SpecialCasing (`ΑΙ`) hides.
        #[cfg(windows)]
        {
            let mut iota = Tree::default();
            iota.file(
                PathBuf::from("ᾳ.txt"),
                "ᾳ.txt".as_bytes().to_vec(),
                Some(1),
                100,
            )
            .unwrap();
            iota.file(
                PathBuf::from("ᾼ.txt"),
                "ᾼ.txt".as_bytes().to_vec(),
                Some(1),
                100,
            )
            .unwrap();
            assert!(
                iota.check_download_collisions_with_case(false, true)
                    .is_err(),
                "H1: Windows ordinal case folding must reject 'ᾳ.txt' vs 'ᾼ.txt'"
            );
        }

        // Non-expanding Windows ordinal comparison keeps `ß` distinct from `SS`.
        let mut eszett = Tree::default();
        eszett
            .file(PathBuf::from("ß"), "ß".as_bytes().to_vec(), Some(1), 100)
            .unwrap();
        eszett
            .file(PathBuf::from("SS"), b"SS".to_vec(), Some(1), 100)
            .unwrap();
        assert!(
            eszett
                .check_download_collisions_with_case(false, true)
                .is_ok(),
            "H3: 1-to-1 ordinal folding must not falsely collide 'ß' with 'SS'"
        );
    }
}
