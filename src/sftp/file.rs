use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::*;

pub(super) fn open_source(path: &Path) -> Result<(File, u64), RemoteFailure> {
    let error = || local_error("The local source must be a readable regular file.");
    if !fs::metadata(path).map_err(|_| error())?.is_file() {
        return Err(error());
    }
    let file = File::open(path).map_err(|_| error())?;
    let metadata = file.metadata().map_err(|_| error())?;
    if !metadata.is_file() {
        return Err(error());
    }
    Ok((file, metadata.len()))
}

pub(super) fn check_destination(path: &Path, overwrite: bool) -> Result<(), RemoteFailure> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Err(is_directory()),
        Ok(_) if fs::metadata(path).is_ok_and(|metadata| metadata.is_dir()) => Err(is_directory()),
        Ok(_) if !overwrite => Err(already_exists()),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(local_error("The local destination could not be inspected.")),
    }
}

pub(super) fn partial_path(path: &Path) -> Result<PathBuf, RemoteFailure> {
    let name = path
        .file_name()
        .ok_or_else(|| local_error("The local destination needs a file name."))?;
    let mut partial = std::ffi::OsString::from(".");
    partial.push(name);
    partial.push(".codex-hosts-part");
    Ok(path.with_file_name(partial))
}

pub(super) struct TemporaryDownload {
    file: Option<File>,
    path: PathBuf,
    keep_on_drop: bool,
    _partial_guard: Option<PartialGuard>,
}

struct PartialGuard(PathBuf);

fn active_partials() -> &'static std::sync::Mutex<std::collections::HashSet<PathBuf>> {
    static PARTIALS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::LazyLock::new(Default::default);
    &PARTIALS
}

impl PartialGuard {
    fn acquire(path: &Path) -> Result<Self, RemoteFailure> {
        let parent = path
            .parent()
            .ok_or_else(|| local_error("The partial file needs a parent directory."))?;
        let parent = parent
            .canonicalize()
            .map_err(|_| local_error("The partial file parent could not be resolved."))?;
        let name = path
            .file_name()
            .ok_or_else(|| local_error("The partial file needs a file name."))?;
        let key = if cfg!(windows) {
            parent.join(name.to_string_lossy().to_lowercase())
        } else {
            parent.join(name)
        };
        let mut active = active_partials()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !active.insert(key.clone()) {
            return Err(local_error("The partial download is already in use."));
        }
        Ok(Self(key))
    }
}

impl Drop for PartialGuard {
    fn drop(&mut self) {
        active_partials()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.0);
    }
}

impl TemporaryDownload {
    fn create(
        destination: &Path,
        create_parents: bool,
        resume: bool,
    ) -> Result<Self, RemoteFailure> {
        let parent = destination
            .parent()
            .ok_or_else(|| local_error("The local destination needs a parent directory."))?;
        if create_parents {
            fs::create_dir_all(parent)
                .map_err(|_| local_error("The local parent directories could not be created."))?;
        }
        let path = if resume {
            partial_path(destination)?
        } else {
            parent.join(format!(".codex-hosts-part-{}", uuid::Uuid::new_v4()))
        };
        let guard = resume.then(|| PartialGuard::acquire(&path)).transpose()?;
        let mut options = File::options();
        options.read(resume).write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Exclusive open prevents another process from concurrently writing
            // to the same deterministic resume partial file.
            options.share_mode(0);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = match options.open(&path) {
            Err(error) if resume && error.kind() == io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&path)
                    .map_err(|_| local_error("The partial download could not be inspected."))?;
                if !metadata.is_file() || dir::is_local_link(&metadata) {
                    return Err(local_error("The partial download must be a regular file."));
                }
                let mut existing = File::options();
                existing.read(true).write(true);
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    existing.share_mode(0).custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
                }
                let file = existing
                    .open(&path)
                    .map_err(|_| local_error("A temporary download file could not be opened."))?;
                let opened = file
                    .metadata()
                    .map_err(|_| local_error("The partial download could not be inspected."))?;
                if !opened.is_file() || dir::is_local_link(&opened) {
                    return Err(local_error("The partial download must be a regular file."));
                }
                Ok(file)
            }
            result => {
                result.map_err(|_| local_error("A temporary download file could not be opened."))
            }
        }?;
        Ok(Self {
            file: Some(file),
            path,
            keep_on_drop: resume,
            _partial_guard: guard,
        })
    }

    fn file(&mut self) -> &mut File {
        self.file
            .as_mut()
            .expect("the temporary download file is still open")
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), RemoteFailure> {
        self.file
            .as_mut()
            .expect("the temporary download is open while writing")
            .write_all(bytes)
            .map_err(|_| local_error("The temporary download file could not be written."))
    }

    fn sync_and_close(mut self) -> Result<Self, RemoteFailure> {
        let file = self
            .file
            .take()
            .expect("the temporary download is open before sync");
        file.sync_all()
            .map_err(|_| local_error("The temporary download file could not be synced."))?;
        Ok(self)
    }

    pub(super) async fn publish(
        self,
        destination: &Path,
        overwrite: bool,
        meter: &ProgressMeter,
    ) -> Result<(), RemoteFailure> {
        let destination = destination.to_owned();
        let activity = meter.activity.clone();
        local_task(move || {
            if activity.is_closed() {
                return Err(RemoteFailure::new(
                    "CANCELLED",
                    "The SFTP operation was cancelled.",
                ));
            }
            self.publish_blocking(&destination, overwrite)
        })
        .await
    }

    fn publish_blocking(
        mut self,
        destination: &Path,
        overwrite: bool,
    ) -> Result<(), RemoteFailure> {
        let result = if overwrite {
            fs::rename(&self.path, destination)
        } else {
            publish_new(&self.path, destination)
        };
        result.map_err(|error| {
            if fs::metadata(destination).is_ok_and(|metadata| metadata.is_dir()) {
                is_directory()
            } else if !overwrite
                && (error.kind() == io::ErrorKind::AlreadyExists
                    || fs::symlink_metadata(destination).is_ok())
            {
                already_exists()
            } else {
                local_error("The temporary download could not be published at the destination.")
            }
        })?;
        self.keep_on_drop = false;
        Ok(())
    }
}

#[cfg(windows)]
fn publish_new(source: &Path, destination: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileW(source: *const u16, destination: *const u16) -> i32;
    }
    // The source and destination share the same parent. Canonicalizing it
    // gives the Windows API an extended-length path without following the leaf.
    let parent = source
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .canonicalize()?;
    let encode = |path: &Path| -> io::Result<Vec<u16>> {
        let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
        let full = parent.join(name);
        Ok(full.as_os_str().encode_wide().chain([0]).collect())
    };
    let source = encode(source)?;
    let destination = encode(destination)?;
    // Both pointers refer to live, NUL-terminated UTF-16 path buffers.
    if unsafe { MoveFileW(source.as_ptr(), destination.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn publish_new(source: &Path, destination: &Path) -> io::Result<()> {
    match fs::hard_link(source, destination) {
        Ok(()) => Ok(()),
        Err(error)
            if error.kind() == io::ErrorKind::Unsupported
                && fs::symlink_metadata(destination).is_err() =>
        {
            fs::rename(source, destination)
        }
        Err(error) => Err(error),
    }
}

impl Drop for TemporaryDownload {
    fn drop(&mut self) {
        drop(self.file.take());
        if !self.keep_on_drop {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct UploadOptions {
    pub(super) overwrite: bool,
    pub(super) mode: Option<u32>,
    pub(super) atomic: bool,
    pub(super) resume: bool,
    pub(super) no_symlinks: bool,
}

pub(super) async fn upload(
    sftp: &mut Sftp,
    path: &[u8],
    (mut source, size): (File, u64),
    options: UploadOptions,
    meter: &mut ProgressMeter,
) -> Result<String, RemoteFailure> {
    let lstat = sftp.stat_optional(LSTAT, path).await?;
    let attrs = if options.no_symlinks {
        lstat
    } else if lstat
        .as_ref()
        .is_some_and(|attrs| attrs.kind() == Some(SYMLINK))
    {
        // Keep lstat when the symlink is dangling so !overwrite still reports SFTP_ALREADY_EXISTS.
        sftp.stat_optional(STAT, path).await?.or(lstat)
    } else {
        lstat
    };
    if attrs.as_ref().is_some_and(FileAttrs::is_directory) {
        return Err(is_directory());
    }
    if options.no_symlinks
        && attrs
            .as_ref()
            .is_some_and(|attrs| attrs.kind() != Some(REGULAR))
    {
        return Err(failed(
            "The remote destination is no longer a regular file.",
        ));
    }
    if attrs.is_some() && !options.overwrite && !options.resume {
        return Err(already_exists());
    }
    let mut offset = 0;
    let mut sha256 = Sha256::new();
    let mut fresh = true;
    if let Some(attrs) = attrs.filter(|_| options.resume) {
        if attrs.kind().is_some_and(|kind| kind != REGULAR) {
            return Err(resume_mismatch());
        }
        let prefix = attrs.size.ok_or_else(resume_mismatch)?;
        if prefix > size {
            return Err(resume_mismatch());
        }
        if prefix > 0 {
            let read_handle = sftp.open_file(path, FXF_READ, None).await?;
            let check_len = prefix.min(CHUNK_SIZE as u64) as usize;
            let checked = sftp
                .read_exact_range(&read_handle, prefix - check_len as u64, check_len)
                .await;
            sftp.close_file(&read_handle).await?;
            let tail = checked?;
            (source, sha256) = local_task({
                let activity = meter.activity.clone();
                move || {
                    let hash = validate_and_hash_prefix(&mut source, prefix, &tail, &activity)?;
                    Ok((source, hash))
                }
            })
            .await?;
            meter.reuse(prefix);
        }
        if prefix == size {
            if let Some(mode) = options.mode {
                sftp.set_path_mode(path, mode).await?;
            }
            return Ok(checksum(sha256));
        }
        offset = prefix;
        fresh = false;
    }
    let destination = if options.atomic {
        let mut temp = path
            .iter()
            .rposition(|byte| *byte == b'/')
            .map_or_else(Vec::new, |index| path[..=index].to_vec());
        temp.extend_from_slice(format!(".codex-hosts-upload-{}", uuid::Uuid::new_v4()).as_bytes());
        temp
    } else {
        path.to_vec()
    };
    let handle = if options.atomic {
        sftp.open_stage(&destination, options.mode).await?
    } else {
        let flags = if !fresh {
            FXF_WRITE
        } else {
            FXF_WRITE
                | FXF_CREAT
                | if options.overwrite && !options.resume {
                    FXF_TRUNC
                } else {
                    FXF_EXCL
                }
        };
        sftp.open_file(path, flags, options.mode).await?
    };
    sha256 = stream_upload(sftp, source, &handle, offset, sha256, meter).await?;
    if let Some(mode) = options.mode {
        sftp.set_mode(&handle, &destination, mode).await?;
    }
    sftp.close_file(&handle).await?;
    if options.atomic {
        sftp.publish_stage(path, options.overwrite).await?;
    }
    Ok(checksum(sha256))
}

async fn stream_upload(
    sftp: &mut Sftp,
    mut source: File,
    handle: &[u8],
    mut offset: u64,
    mut sha256: Sha256,
    meter: &mut ProgressMeter,
) -> Result<Sha256, RemoteFailure> {
    let mut in_flight = HashMap::with_capacity(WINDOW);
    let mut eof = false;
    let mut chunk = vec![0; CHUNK_SIZE];
    while !eof || !in_flight.is_empty() {
        while !eof && in_flight.len() < WINDOW {
            let size;
            (source, chunk, size) = local_task(move || {
                let size = loop {
                    match source.read(&mut chunk) {
                        Ok(size) => break size,
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(local_error("The local source could not be read.")),
                    }
                };
                Ok((source, chunk, size))
            })
            .await?;
            if size == 0 {
                eof = true;
                break;
            }
            sha256.update(&chunk[..size]);
            let mut write = string_field(handle)?;
            write.extend_from_slice(&offset.to_be_bytes());
            push_string(&mut write, &chunk[..size])?;
            let id = sftp.send(WRITE, &write).await?;
            meter.note_activity();
            in_flight.insert(id, size);
            offset = next_offset(offset, size)?;
        }
        if !in_flight.is_empty() {
            let packet = sftp.receive().await?;
            let (_, id, _) = reply_fields(&packet)?;
            let size = in_flight.remove(&id).ok_or_else(malformed)?;
            require_ok(&packet)?;
            meter.advance(size);
        }
    }
    Ok(sha256)
}

fn next_offset(offset: u64, size: usize) -> Result<u64, RemoteFailure> {
    offset
        .checked_add(size as u64)
        .ok_or_else(|| failed("The file exceeds the SFTP offset range."))
}

fn checksum(hash: Sha256) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(64);
    for byte in hash.finalize() {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0xf)]));
    }
    result
}

struct ReadRange {
    start: u64,
    bytes: Vec<u8>,
    pending_id: Option<u32>,
    eof: bool,
}

impl ReadRange {
    async fn request(&mut self, sftp: &mut Sftp, handle: &[u8]) -> Result<(), RemoteFailure> {
        let mut read = string_field(handle)?;
        read.extend_from_slice(&next_offset(self.start, self.bytes.len())?.to_be_bytes());
        read.extend_from_slice(&((CHUNK_SIZE - self.bytes.len()) as u32).to_be_bytes());
        self.pending_id = Some(sftp.send(READ, &read).await?);
        Ok(())
    }
}

pub(super) async fn download(
    sftp: &mut Sftp,
    path: &[u8],
    destination: &Path,
    remote_size: Option<u64>,
    create_parents: bool,
    resume: bool,
    meter: &mut ProgressMeter,
) -> Result<(String, TemporaryDownload), RemoteFailure> {
    let handle = sftp.open_file(path, FXF_READ, None).await?;
    let opened = sftp.attrs(FSTAT, &handle).await?;
    if opened.is_directory() {
        return Err(is_directory());
    }
    let remote_size = opened.size.or(remote_size);
    let destination = destination.to_owned();
    let (mut temporary, prefix) = local_task(move || {
        let mut temporary = TemporaryDownload::create(&destination, create_parents, resume)?;
        let size = temporary
            .file()
            .metadata()
            .map_err(|_| local_error("The partial download size could not be read."))?
            .len();
        Ok((temporary, size))
    })
    .await?;
    if remote_size.is_some_and(|size| prefix > size) {
        return Err(resume_mismatch());
    }
    let mut sha256 = Sha256::new();
    if prefix > 0 {
        let check_len = prefix.min(CHUNK_SIZE as u64) as usize;
        let tail = sftp
            .read_exact_range(&handle, prefix - check_len as u64, check_len)
            .await?;
        (temporary, sha256) = local_task({
            let activity = meter.activity.clone();
            move || {
                let hash = validate_and_hash_prefix(temporary.file(), prefix, &tail, &activity)?;
                Ok((temporary, hash))
            }
        })
        .await?;
        meter.reuse(prefix);
    }
    (temporary, sha256) =
        stream_download(sftp, &handle, temporary, prefix, sha256, remote_size, meter).await?;
    sftp.close_file(&handle).await?;
    let temporary = local_task(move || temporary.sync_and_close()).await?;
    Ok((checksum(sha256), temporary))
}

async fn stream_download(
    sftp: &mut Sftp,
    handle: &[u8],
    mut temporary: TemporaryDownload,
    mut next_start: u64,
    mut sha256: Sha256,
    mut size_hint: Option<u64>,
    meter: &mut ProgressMeter,
) -> Result<(TemporaryDownload, Sha256), RemoteFailure> {
    let mut ranges = VecDeque::<ReadRange>::with_capacity(WINDOW);
    let mut saw_eof = false;
    let mut reached_eof = false;
    while !reached_eof || !ranges.is_empty() {
        // Keep at most one window of logical ranges in memory even if the
        // server replies out of order or returns many short reads.
        if ranges.is_empty() && size_hint.is_some_and(|size| next_start >= size) {
            // A stat size is a hint. Probe once past it to confirm EOF without
            // queuing a full window of speculative reads.
            let mut range = ReadRange {
                start: next_start,
                bytes: Vec::with_capacity(CHUNK_SIZE),
                pending_id: None,
                eof: false,
            };
            range.request(sftp, handle).await?;
            ranges.push_back(range);
            next_start = next_offset(next_start, CHUNK_SIZE)?;
            size_hint = None;
        } else {
            while !saw_eof
                && ranges.len() < WINDOW
                && size_hint.is_none_or(|size| next_start < size)
            {
                let mut range = ReadRange {
                    start: next_start,
                    bytes: Vec::with_capacity(CHUNK_SIZE),
                    pending_id: None,
                    eof: false,
                };
                range.request(sftp, handle).await?;
                ranges.push_back(range);
                next_start = next_offset(next_start, CHUNK_SIZE)?;
            }
        }
        let packet = sftp.receive().await?;
        let (kind, id, mut fields) = reply_fields(&packet)?;
        let range = ranges
            .iter_mut()
            .find(|range| range.pending_id == Some(id))
            .ok_or_else(malformed)?;
        range.pending_id = None;
        match kind {
            DATA => {
                let bytes = fields.string()?;
                fields.finish()?;
                if bytes.is_empty() || bytes.len() > CHUNK_SIZE - range.bytes.len() {
                    return Err(malformed());
                }
                meter.note_activity();
                range.bytes.extend_from_slice(bytes);
                if range.bytes.len() < CHUNK_SIZE {
                    range.request(sftp, handle).await?;
                }
            }
            STATUS => match status_fields(fields)? {
                FX_EOF => {
                    range.eof = true;
                    saw_eof = true;
                }
                code => return Err(status_error(code)),
            },
            _ => return Err(malformed()),
        }
        while ranges
            .front()
            .is_some_and(|range| range.pending_id.is_none())
        {
            let range = ranges
                .pop_front()
                .expect("the completed range is at the front");
            if reached_eof && !range.bytes.is_empty() {
                return Err(failed(
                    "The server sent file data after reporting end of file.",
                ));
            }
            reached_eof |= range.eof;
            if !range.bytes.is_empty() {
                let length = range.bytes.len();
                sha256.update(&range.bytes);
                temporary = local_task(move || {
                    temporary.write(&range.bytes)?;
                    Ok(temporary)
                })
                .await?;
                meter.advance(length);
            }
        }
    }
    Ok((temporary, sha256))
}
fn validate_and_hash_prefix(
    file: &mut File,
    prefix: u64,
    tail: &[u8],
    activity: &watch::Sender<Instant>,
) -> Result<Sha256, RemoteFailure> {
    let mut bytes = vec![0; CHUNK_SIZE];
    file.seek(SeekFrom::Start(prefix - tail.len() as u64))
        .map_err(|_| local_error("The local file could not be positioned for resume."))?;
    file.read_exact(&mut bytes[..tail.len()]).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            resume_mismatch()
        } else {
            local_error("The local file could not be read for resume.")
        }
    })?;
    if &bytes[..tail.len()] != tail {
        return Err(resume_mismatch());
    }
    file.rewind()
        .map_err(|_| local_error("The local file could not be positioned for resume."))?;
    let mut remaining = prefix;
    let mut since_heartbeat = 0;
    let mut hash = Sha256::new();
    while remaining != 0 {
        if activity.is_closed() {
            return Err(RemoteFailure::new(
                "CANCELLED",
                "The SFTP operation was cancelled.",
            ));
        }
        let count = remaining.min(CHUNK_SIZE as u64) as usize;
        file.read_exact(&mut bytes[..count])
            .map_err(|_| local_error("The local prefix could not be read for resume."))?;
        hash.update(&bytes[..count]);
        remaining -= count as u64;
        since_heartbeat += count;
        if since_heartbeat >= CHUNK_SIZE * WINDOW {
            activity.send_replace(Instant::now());
            since_heartbeat = 0;
        }
    }
    Ok(hash)
}
