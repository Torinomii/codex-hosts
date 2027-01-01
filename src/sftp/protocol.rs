use std::time::Duration;

use russh::{Channel, ChannelMsg, ChannelStream, client};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{
    Instant, RemoteFailure, already_exists, failed, is_directory, malformed, resume_mismatch, ssh,
    watch,
};

pub(super) const MAX_PACKET_SIZE: usize = 4 * 1024 * 1024;

pub(super) const INIT: u8 = 1;
pub(super) const VERSION: u8 = 2;
pub(super) const OPEN: u8 = 3;
pub(super) const CLOSE: u8 = 4;
pub(super) const READ: u8 = 5;
pub(super) const WRITE: u8 = 6;
pub(super) const LSTAT: u8 = 7;
pub(super) const FSTAT: u8 = 8;
pub(super) const SETSTAT: u8 = 9;
pub(super) const FSETSTAT: u8 = 10;
pub(super) const OPENDIR: u8 = 11;
pub(super) const READDIR: u8 = 12;
pub(super) const REMOVE: u8 = 13;
pub(super) const MKDIR: u8 = 14;
pub(super) const REALPATH: u8 = 16;
pub(super) const STAT: u8 = 17;
pub(super) const RENAME: u8 = 18;
pub(super) const EXTENDED: u8 = 200;
pub(super) const POSIX_RENAME: &[u8] = b"posix-rename@openssh.com";
pub(super) const STATUS: u8 = 101;
pub(super) const HANDLE: u8 = 102;
pub(super) const DATA: u8 = 103;
pub(super) const NAME: u8 = 104;
pub(super) const ATTRS: u8 = 105;

pub(super) const FXF_READ: u32 = 1;
pub(super) const FXF_WRITE: u32 = 2;
pub(super) const FXF_CREAT: u32 = 8;
pub(super) const FXF_TRUNC: u32 = 16;
pub(super) const FXF_EXCL: u32 = 32;
pub(super) const FX_OK: u32 = 0;
pub(super) const FX_EOF: u32 = 1;
pub(super) const FX_NO_SUCH_FILE: u32 = 2;
pub(super) const FX_PERMISSION_DENIED: u32 = 3;
pub(super) const FX_FAILURE: u32 = 4;
pub(super) const FX_OP_UNSUPPORTED: u32 = 8;
// Some servers return these later-version statuses on a v3 channel.
pub(super) const FX_NO_SUCH_PATH: u32 = 10;
pub(super) const FX_FILE_ALREADY_EXISTS: u32 = 11;
pub(super) const ATTR_SIZE: u32 = 1;
pub(super) const ATTR_UID_GID: u32 = 2;
pub(super) const ATTR_PERMISSIONS: u32 = 4;
pub(super) const ATTR_TIMES: u32 = 8;
pub(super) const ATTR_EXTENDED: u32 = 0x8000_0000;
pub(super) const FILE_TYPE_MASK: u32 = 0o170000;
pub(super) const DIRECTORY: u32 = 0o040000;
pub(super) const REGULAR: u32 = 0o100000;
pub(super) const SYMLINK: u32 = 0o120000;

struct PendingChannel(Option<Channel<client::Msg>>);

impl Drop for PendingChannel {
    fn drop(&mut self) {
        if let Some(channel) = self.0.take() {
            tokio::spawn(async move {
                let _ = channel.close().await;
            });
        }
    }
}

pub(super) struct Sftp {
    stream: ChannelStream<client::Msg>,
    next_id: u32,
    activity: watch::Sender<Instant>,
    supports_posix_rename: bool,
    outgoing: Vec<u8>,
    sent: usize,
    header: [u8; 4],
    incoming: Vec<u8>,
    received: usize,
    stage: Option<Stage>,
    published_backups: Vec<Vec<u8>>,
    pending_backup_remove: Option<(u32, Vec<u8>)>,
    warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StagePhase {
    MovingAside,
    Publishing,
    Restoring,
    Other,
}

#[derive(Clone)]
struct Stage {
    path: Vec<u8>,
    pending_open: Option<u32>,
    pending_request: Option<(u32, StagePhase)>,
    handle: Option<Vec<u8>>,
    /// `(destination, backup)` recorded before sending `RENAME(dest -> backup)`
    /// during a non-POSIX overwrite fallback so cancellation or publish failure
    /// restores the original file or reports the preserved backup path.
    backup: Option<(Vec<u8>, Vec<u8>)>,
}

fn sibling_backup_path(path: &[u8]) -> Vec<u8> {
    let suffix = format!(".codex-hosts-backup-{}", uuid::Uuid::new_v4().simple());
    match path.iter().rposition(|byte| *byte == b'/') {
        Some(index) => {
            let mut backup = path[..=index].to_vec();
            backup.extend_from_slice(suffix.as_bytes());
            backup
        }
        None => suffix.into_bytes(),
    }
}

impl Sftp {
    pub(super) async fn open(
        chain: &ssh::ConnectedChain,
        activity: watch::Sender<Instant>,
    ) -> Result<Self, RemoteFailure> {
        let channel = chain
            .target_handle()
            .channel_open_session()
            .await
            .map_err(|_| failed("An SSH session channel could not be opened."))?;
        let mut pending = PendingChannel(Some(channel));
        let channel = pending
            .0
            .as_mut()
            .expect("the subsystem channel is pending");
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|_| failed("The SFTP subsystem request could not be sent."))?;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::WindowAdjusted { .. } | ChannelMsg::ExtendedData { .. }) => {}
                Some(ChannelMsg::Failure) => {
                    return Err(RemoteFailure::new(
                        "SFTP_UNAVAILABLE",
                        "The SSH server rejected the SFTP subsystem.",
                    ));
                }
                _ => return Err(failed("The SSH channel closed before SFTP could start.")),
            }
        }
        let mut stream = pending
            .0
            .take()
            .expect("the accepted subsystem channel is pending")
            .into_stream();
        write_packet(&mut stream, INIT, &3u32.to_be_bytes()).await?;
        let packet = read_packet(&mut stream).await?;
        let (kind, mut version) = packet_fields(&packet)?;
        if kind != VERSION || version.u32()? != 3 {
            return Err(failed("The SFTP server did not negotiate version 3."));
        }
        let mut supports_posix_rename = false;
        while !version.0.is_empty() {
            let name = version.string()?;
            let value = version.string()?;
            supports_posix_rename |= name == POSIX_RENAME && value == b"1";
        }
        activity.send_replace(Instant::now());
        Ok(Self {
            stream,
            next_id: 0,
            activity,
            supports_posix_rename,
            outgoing: Vec::new(),
            sent: 0,
            header: [0; 4],
            incoming: Vec::new(),
            received: 0,
            stage: None,
            published_backups: Vec::new(),
            pending_backup_remove: None,
            warnings: Vec::new(),
        })
    }

    pub(super) fn take_warning(&mut self) -> Option<String> {
        if self.warnings.is_empty() {
            None
        } else {
            Some(std::mem::take(&mut self.warnings).join(" "))
        }
    }

    fn queue_packet(&mut self, kind: u8, payload: &[u8]) -> Result<u32, RemoteFailure> {
        if payload.len() >= MAX_PACKET_SIZE - 4 {
            return Err(failed("The outgoing SFTP packet exceeds 4 MiB."));
        }
        self.next_id = self.next_id.wrapping_add(1);
        self.outgoing
            .extend_from_slice(&((payload.len() + 5) as u32).to_be_bytes());
        self.outgoing.push(kind);
        self.outgoing.extend_from_slice(&self.next_id.to_be_bytes());
        self.outgoing.extend_from_slice(payload);
        Ok(self.next_id)
    }

    pub(super) async fn send(&mut self, kind: u8, payload: &[u8]) -> Result<u32, RemoteFailure> {
        let id = self.queue_packet(kind, payload)?;
        self.flush_frame().await?;
        Ok(id)
    }

    // Retain partial frame offsets so cancellation can clean up on this same channel.
    async fn flush_frame(&mut self) -> Result<(), RemoteFailure> {
        while self.sent < self.outgoing.len() {
            let sent = self
                .stream
                .write(&self.outgoing[self.sent..])
                .await
                .map_err(|_| failed("The SSH channel could not send an SFTP packet."))?;
            if sent == 0 {
                return Err(failed(
                    "The SSH channel closed while sending an SFTP packet.",
                ));
            }
            self.sent += sent;
            self.activity.send_replace(Instant::now());
        }
        self.outgoing.clear();
        self.sent = 0;
        Ok(())
    }

    pub(super) async fn receive(&mut self) -> Result<Vec<u8>, RemoteFailure> {
        if self.incoming.is_empty() {
            fill_frame(
                &mut self.stream,
                &mut self.header,
                &mut self.received,
                &self.activity,
            )
            .await?;
            let length = u32::from_be_bytes(self.header) as usize;
            if length == 0 || length > MAX_PACKET_SIZE {
                return Err(malformed());
            }
            self.incoming.resize(length, 0);
            self.received = 0;
        }
        fill_frame(
            &mut self.stream,
            &mut self.incoming,
            &mut self.received,
            &self.activity,
        )
        .await?;
        self.received = 0;
        Ok(std::mem::take(&mut self.incoming))
    }

    async fn await_reply(&mut self, id: u32) -> Result<Vec<u8>, RemoteFailure> {
        let packet = self.receive().await?;
        let (_, received, _) = reply_fields(&packet)?;
        if id != received {
            return Err(malformed());
        }
        Ok(packet)
    }

    async fn stage_response(
        &mut self,
        kind: u8,
        payload: &[u8],
        phase: StagePhase,
    ) -> Result<Vec<u8>, RemoteFailure> {
        let id = self.queue_packet(kind, payload)?;
        if let Some(stage) = &mut self.stage {
            stage.pending_request = Some((id, phase));
        }
        self.flush_frame().await?;
        let packet = self.await_reply(id).await?;
        if let Some(stage) = &mut self.stage {
            stage.pending_request = None;
        }
        Ok(packet)
    }

    async fn response(&mut self, kind: u8, payload: &[u8]) -> Result<Vec<u8>, RemoteFailure> {
        if self.stage.is_some() {
            return self.stage_response(kind, payload, StagePhase::Other).await;
        }
        let id = self.send(kind, payload).await?;
        self.await_reply(id).await
    }

    pub(super) async fn open_file(
        &mut self,
        path: &[u8],
        flags: u32,
        mode: Option<u32>,
    ) -> Result<Vec<u8>, RemoteFailure> {
        let mut request = string_field(path)?;
        request.extend_from_slice(&flags.to_be_bytes());
        push_mode(&mut request, mode);
        let packet = self.response(OPEN, &request).await?;
        if flags & FXF_EXCL != 0
            && packet.first() == Some(&STATUS)
            && status(&packet)? == FX_FAILURE
            && self.attrs(LSTAT, path).await.is_ok()
        {
            return Err(already_exists());
        }
        parse_handle(&packet)
    }

    pub(super) async fn close_file(&mut self, handle: &[u8]) -> Result<(), RemoteFailure> {
        let packet = self.response(CLOSE, &string_field(handle)?).await?;
        require_ok(&packet)
    }

    pub(super) async fn set_mode(
        &mut self,
        handle: &[u8],
        path: &[u8],
        mode: u32,
    ) -> Result<(), RemoteFailure> {
        let mut attrs = string_field(handle)?;
        push_mode(&mut attrs, Some(mode));
        let packet = self.response(FSETSTAT, &attrs).await?;
        if status(&packet)? == FX_OP_UNSUPPORTED {
            return self.set_path_mode(path, mode).await;
        }
        require_ok(&packet)
    }

    pub(super) async fn set_path_mode(
        &mut self,
        path: &[u8],
        mode: u32,
    ) -> Result<(), RemoteFailure> {
        let mut attrs = string_field(path)?;
        push_mode(&mut attrs, Some(mode));
        let packet = self.response(SETSTAT, &attrs).await?;
        require_ok(&packet)
    }

    pub(super) async fn stat_optional(
        &mut self,
        kind: u8,
        path: &[u8],
    ) -> Result<Option<FileAttrs>, RemoteFailure> {
        match self.attrs(kind, path).await {
            Ok(attrs) => Ok(Some(attrs)),
            Err(error) if error.code == "SFTP_NOT_FOUND" => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn open_dir(&mut self, path: &[u8]) -> Result<Vec<u8>, RemoteFailure> {
        let packet = self.response(OPENDIR, &string_field(path)?).await?;
        parse_handle(&packet)
    }

    pub(super) async fn read_dir(
        &mut self,
        handle: &[u8],
    ) -> Result<Option<Vec<RemoteEntry>>, RemoteFailure> {
        let packet = self.response(READDIR, &string_field(handle)?).await?;
        if packet.first() == Some(&STATUS) && status(&packet)? == FX_EOF {
            return Ok(None);
        }
        let mut fields = expect_reply(&packet, NAME)?;
        let count = fields.u32()? as usize;
        if count == 0 || count > fields.0.len() / 12 {
            return Err(malformed());
        }
        let mut entries = Vec::new();
        for _ in 0..count {
            let name = fields.string()?;
            fields.string()?;
            let attrs = parse_attrs(&mut fields)?;
            entries.push(RemoteEntry {
                name: name.to_vec(),
                attrs,
            });
        }
        fields.finish()?;
        Ok(Some(entries))
    }

    pub(super) async fn mkdir(&mut self, path: &[u8]) -> Result<(), RemoteFailure> {
        let mut request = string_field(path)?;
        push_mode(&mut request, None);
        require_ok(&self.response(MKDIR, &request).await?)
    }

    pub(super) async fn open_stage(
        &mut self,
        path: &[u8],
        mode: Option<u32>,
    ) -> Result<Vec<u8>, RemoteFailure> {
        let mut request = string_field(path)?;
        request.extend_from_slice(&(FXF_WRITE | FXF_CREAT | FXF_EXCL).to_be_bytes());
        push_mode(&mut request, mode);
        let open_id = self.queue_packet(OPEN, &request)?;
        self.stage = Some(Stage {
            path: path.to_vec(),
            pending_open: Some(open_id),
            pending_request: None,
            handle: None,
            backup: None,
        });
        self.flush_frame().await?;
        let packet = self.await_reply(open_id).await?;
        if let Some(stage) = &mut self.stage {
            stage.pending_open = None;
        }
        if packet.first() == Some(&STATUS) && status(&packet)? != FX_OK {
            // An explicit rejection means the stage was never ours.
            self.stage = None;
        }
        let handle = parse_handle(&packet)?;
        if let Some(stage) = &mut self.stage {
            stage.handle = Some(handle.clone());
        }
        Ok(handle)
    }

    pub(super) async fn publish_stage(
        &mut self,
        path: &[u8],
        overwrite: bool,
    ) -> Result<(), RemoteFailure> {
        let staged = self
            .stage
            .as_mut()
            .expect("an upload was staged before publishing");
        staged.handle = None;
        let stage_path = staged.path.clone();
        let use_extension = overwrite && self.supports_posix_rename;
        let mut rename = if use_extension {
            string_field(POSIX_RENAME)?
        } else {
            Vec::new()
        };
        push_string(&mut rename, &stage_path)?;
        push_string(&mut rename, path)?;
        let kind = if use_extension { EXTENDED } else { RENAME };
        let code = status(
            &self
                .stage_response(kind, &rename, StagePhase::Publishing)
                .await?,
        )?;
        if !use_extension
            && matches!(code, FX_FAILURE | FX_FILE_ALREADY_EXISTS)
            && let Some(attrs) = self.stat_optional(LSTAT, path).await?
        {
            let target_is_dir = attrs.is_directory()
                || (attrs.kind() == Some(SYMLINK)
                    && self
                        .stat_optional(STAT, path)
                        .await?
                        .is_some_and(|resolved| resolved.is_directory()));
            if target_is_dir {
                return Err(is_directory());
            }
            if !overwrite {
                return Err(already_exists());
            }
            // Refuse to move an existing destination aside unless its file type
            // is positively known to be a replaceable file or symlink so a
            // directory cannot be displaced on servers omitting LSTAT mode bits.
            if !matches!(attrs.kind(), Some(REGULAR | SYMLINK)) {
                return Err(failed(
                    "The existing remote destination type could not be verified as a replaceable file.",
                ));
            }
            // Recoverable fallback when `posix-rename@openssh.com` is
            // unavailable: record the backup path BEFORE moving the existing
            // destination aside, verify the moved object's type, publish the
            // stage, and reclaim the backup safely.
            let backup = sibling_backup_path(path);
            let mut move_aside = Vec::new();
            push_string(&mut move_aside, path)?;
            push_string(&mut move_aside, &backup)?;
            if let Some(stage) = &mut self.stage {
                stage.backup = Some((path.to_vec(), backup.clone()));
            }
            let aside_code = status(
                &self
                    .stage_response(RENAME, &move_aside, StagePhase::MovingAside)
                    .await?,
            )?;
            if aside_code != FX_OK {
                if let Some(stage) = &mut self.stage {
                    stage.backup = None;
                }
                return Err(status_error(aside_code));
            }
            // Confirm the moved destination was not concurrently swapped for a
            // directory or unknown type before publishing over its path.
            let moved_attrs = self.stat_optional(LSTAT, &backup).await?;
            let moved_is_dir = moved_attrs.as_ref().is_some_and(|a| a.is_directory());
            let moved_ok = moved_attrs
                .as_ref()
                .is_some_and(|a| matches!(a.kind(), Some(REGULAR | SYMLINK)));
            if moved_is_dir || !moved_ok {
                let mut restore = Vec::new();
                push_string(&mut restore, &backup)?;
                push_string(&mut restore, path)?;
                let restore_res = self
                    .stage_response(RENAME, &restore, StagePhase::Restoring)
                    .await
                    .and_then(|packet| status(&packet));
                if let Some(stage) = &mut self.stage {
                    stage.backup = None;
                }
                return match restore_res {
                    Ok(FX_OK) if moved_is_dir => Err(is_directory()),
                    Ok(FX_OK) => Err(failed(
                        "The existing remote destination type could not be verified as a replaceable file.",
                    )),
                    _ => Err(RemoteFailure::new(
                        "SFTP_FAILED",
                        format!(
                            "SFTP destination could not be verified as a replaceable file and could not be restored; the original entry is preserved at '{}'.",
                            String::from_utf8_lossy(&backup),
                        ),
                    )),
                };
            }
            let publish_code = status(
                &self
                    .stage_response(RENAME, &rename, StagePhase::Publishing)
                    .await?,
            )?;
            if publish_code == FX_OK {
                self.stage = None;
                self.published_backups.push(backup);
                return Ok(());
            }
            let mut restore = Vec::new();
            push_string(&mut restore, &backup)?;
            push_string(&mut restore, path)?;
            let restore_res = self
                .stage_response(RENAME, &restore, StagePhase::Restoring)
                .await
                .and_then(|packet| status(&packet));
            if let Some(stage) = &mut self.stage {
                stage.backup = None;
            }
            match restore_res {
                Ok(FX_OK) => return Err(status_error(publish_code)),
                _ => {
                    return Err(RemoteFailure::new(
                        "SFTP_FAILED",
                        format!(
                            "SFTP publish failed ({}) and could not restore the original destination; the original file is preserved at '{}'.",
                            status_error(publish_code).message,
                            String::from_utf8_lossy(&backup),
                        ),
                    ));
                }
            }
        }
        if code != FX_OK {
            return Err(status_error(code));
        }
        self.stage = None;
        Ok(())
    }

    pub(super) async fn cleanup_stage(&mut self) -> Option<String> {
        let mut stage = self.stage.take()?;
        let backup_for_warning = stage.backup.as_ref().map(|(_, backup)| backup.clone());
        let outcome = tokio::time::timeout(Duration::from_secs(3), async {
            self.flush_frame().await?;
            if let Some(open_id) = stage.pending_open {
                // Cancellation may have arrived while OPEN was still in flight.
                let packet = self.drain_through_packet(open_id).await?;
                stage.handle = match parse_handle(&packet) {
                    Ok(handle) => Some(handle),
                    Err(_) if packet.first() == Some(&STATUS) && status(&packet)? != FX_OK => {
                        return Ok(None);
                    }
                    Err(_) => None,
                };
            }
            let mut stage_published = false;
            if let Some((req_id, phase)) = stage.pending_request {
                let packet = self.drain_through_packet(req_id).await?;
                match phase {
                    StagePhase::MovingAside => {
                        if packet.first() == Some(&STATUS) && status(&packet)? != FX_OK {
                            stage.backup = None;
                        }
                    }
                    StagePhase::Publishing => {
                        if packet.first() == Some(&STATUS) && status(&packet)? == FX_OK {
                            stage_published = true;
                        }
                    }
                    StagePhase::Restoring => {
                        if packet.first() == Some(&STATUS) && status(&packet)? == FX_OK {
                            stage.backup = None;
                        }
                    }
                    StagePhase::Other => {}
                }
            }
            if let Some(handle) = stage.handle {
                let id = self.send(CLOSE, &string_field(&handle)?).await?;
                let _ = self.drain_through_packet(id).await?;
            }
            let mut warning = None;
            if let Some((dest_path, backup_path)) = stage.backup {
                let backup_display = String::from_utf8_lossy(&backup_path).into_owned();
                if stage_published {
                    warning = Some(format!(
                        "The upload published right before cancellation; the original file is preserved at '{backup_display}'."
                    ));
                } else if self.stat_optional(LSTAT, &dest_path).await?.is_none() {
                    if self.stat_optional(LSTAT, &backup_path).await?.is_some() {
                        let mut restore = Vec::new();
                        push_string(&mut restore, &backup_path)?;
                        push_string(&mut restore, &dest_path)?;
                        let packet = self.response(RENAME, &restore).await?;
                        if status(&packet)? != FX_OK {
                            warning = Some(format!(
                                "Cleanup could not restore the original destination; the original file is preserved at '{backup_display}'."
                            ));
                        }
                    } else {
                        warning = Some(format!(
                            "Cleanup could not confirm restoration of the original destination (backup '{backup_display}' was not found)."
                        ));
                    }
                } else if self.stat_optional(LSTAT, &backup_path).await?.is_some() {
                    warning = Some(format!(
                        "The original file backup remains preserved at '{backup_display}'."
                    ));
                }
            }
            if !stage_published {
                let id = self.send(REMOVE, &string_field(&stage.path)?).await?;
                let _ = self.drain_through_packet(id).await?;
            }
            Ok::<Option<String>, RemoteFailure>(warning)
        })
        .await;
        match outcome {
            Ok(Ok(warning)) => warning,
            _ => backup_for_warning.map(|backup| {
                format!(
                    "Cleanup could not confirm restoration of the original destination; the original file may be preserved at '{}'.",
                    String::from_utf8_lossy(&backup)
                )
            }),
        }
    }

    /// Reclaims published non-POSIX overwrite backups mid-session (e.g. between
    /// files of a recursive directory upload) under the transfer's active
    /// cancellation and idle-timeout budget so delayed `REMOVE` replies are
    /// never abandoned on a channel that subsequent files will reuse.
    pub(super) async fn reclaim_published_backups(&mut self) -> Result<(), RemoteFailure> {
        while let Some(backup) = self.published_backups.pop() {
            let backup_display = String::from_utf8_lossy(&backup).into_owned();
            let payload = match string_field(&backup) {
                Ok(payload) => payload,
                Err(error) => {
                    self.warnings.push(format!(
                        "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                        error.message
                    ));
                    continue;
                }
            };
            let req_id = match self.queue_packet(REMOVE, &payload) {
                Ok(id) => id,
                Err(error) => {
                    self.warnings.push(format!(
                        "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                        error.message
                    ));
                    continue;
                }
            };
            self.pending_backup_remove = Some((req_id, backup));
            self.flush_frame().await?;
            let packet = self.await_reply(req_id).await?;
            self.pending_backup_remove = None;
            if let Err(error) = require_ok(&packet) {
                self.warnings.push(format!(
                    "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                    error.message
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn cleanup_published_backups(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        if let Some((req_id, backup)) = self.pending_backup_remove.take() {
            let backup_display = String::from_utf8_lossy(&backup).into_owned();
            let drained = tokio::time::timeout(Duration::from_secs(3), async {
                self.flush_frame().await?;
                let packet = self.drain_through_packet(req_id).await?;
                require_ok(&packet)
            })
            .await;
            match drained {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.warnings.push(format!(
                        "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                        error.message
                    ));
                }
                Err(_) => {
                    self.warnings.push(format!(
                        "Transfer published, but removing the temporary backup '{backup_display}' timed out; it may remain on the remote host."
                    ));
                    for skipped in std::mem::take(&mut self.published_backups) {
                        self.warnings.push(format!(
                            "Transfer published, but cleanup stopped before removing temporary backup '{}'; it may remain on the remote host.",
                            String::from_utf8_lossy(&skipped)
                        ));
                    }
                    return;
                }
            }
        }
        while let Some(backup) = self.published_backups.pop() {
            let backup_display = String::from_utf8_lossy(&backup).into_owned();
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(3));
            if remaining.is_zero() {
                self.warnings.push(format!(
                    "Transfer published, but cleanup timed out before removing temporary backup '{backup_display}'; it may remain on the remote host."
                ));
                continue;
            }
            let payload = match string_field(&backup) {
                Ok(payload) => payload,
                Err(error) => {
                    self.warnings.push(format!(
                        "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                        error.message
                    ));
                    continue;
                }
            };
            let req_id = match self.queue_packet(REMOVE, &payload) {
                Ok(id) => id,
                Err(error) => {
                    self.warnings.push(format!(
                        "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                        error.message
                    ));
                    continue;
                }
            };
            self.pending_backup_remove = Some((req_id, backup));
            let removed = tokio::time::timeout(remaining, async {
                self.flush_frame().await?;
                let packet = self.await_reply(req_id).await?;
                require_ok(&packet)
            })
            .await;
            self.pending_backup_remove = None;
            match removed {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    self.warnings.push(format!(
                        "Transfer published, but the temporary backup '{backup_display}' could not be removed ({}).",
                        error.message
                    ));
                }
                Err(_) => {
                    self.warnings.push(format!(
                        "Transfer published, but removing the temporary backup '{backup_display}' timed out; it may remain on the remote host."
                    ));
                    for skipped in std::mem::take(&mut self.published_backups) {
                        self.warnings.push(format!(
                            "Transfer published, but cleanup stopped before removing temporary backup '{}'; it may remain on the remote host.",
                            String::from_utf8_lossy(&skipped)
                        ));
                    }
                    break;
                }
            }
        }
    }

    async fn drain_through_packet(&mut self, id: u32) -> Result<Vec<u8>, RemoteFailure> {
        loop {
            let packet = self.receive().await?;
            if reply_fields(&packet)?.1 == id {
                return Ok(packet);
            }
        }
    }

    pub(super) async fn read_exact_range(
        &mut self,
        handle: &[u8],
        offset: u64,
        length: usize,
    ) -> Result<Vec<u8>, RemoteFailure> {
        let mut data = Vec::with_capacity(length);
        while data.len() < length {
            let mut request = string_field(handle)?;
            request.extend_from_slice(&(offset + data.len() as u64).to_be_bytes());
            request.extend_from_slice(&((length - data.len()) as u32).to_be_bytes());
            let packet = self.response(READ, &request).await?;
            if packet.first() == Some(&STATUS) && status(&packet)? == FX_EOF {
                return Err(resume_mismatch());
            }
            let mut fields = expect_reply(&packet, DATA)?;
            let block = fields.string()?;
            fields.finish()?;
            if block.is_empty() || block.len() > length - data.len() {
                return Err(malformed());
            }
            data.extend_from_slice(block);
        }
        Ok(data)
    }

    pub(super) async fn attrs(
        &mut self,
        kind: u8,
        value: &[u8],
    ) -> Result<FileAttrs, RemoteFailure> {
        let packet = self.response(kind, &string_field(value)?).await?;
        let mut fields = expect_reply(&packet, ATTRS)?;
        let attrs = parse_attrs(&mut fields)?;
        fields.finish()?;
        Ok(attrs)
    }

    pub(super) async fn expand_path(&mut self, path: &str) -> Result<Vec<u8>, RemoteFailure> {
        let suffix = if path == "~" {
            ""
        } else if let Some(suffix) = path.strip_prefix("~/") {
            suffix
        } else {
            return Ok(path.as_bytes().to_vec());
        };
        let packet = self.response(REALPATH, &string_field(b".")?).await?;
        let mut fields = expect_reply(&packet, NAME)?;
        if fields.u32()? != 1 {
            return Err(malformed());
        }
        let mut home = fields.string()?.to_vec();
        fields.string()?;
        parse_attrs(&mut fields)?;
        fields.finish()?;
        if home.is_empty() || home.contains(&0) {
            return Err(malformed());
        }
        if !suffix.is_empty() {
            if !home.ends_with(b"/") {
                home.push(b'/');
            }
            home.extend_from_slice(suffix.as_bytes());
        }
        Ok(home)
    }

    pub(super) async fn create_parents(&mut self, path: &[u8]) -> Result<(), RemoteFailure> {
        let mut component = 0;
        for (index, byte) in path.iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let name = &path[component..index];
            component = index + 1;
            if matches!(name, b"" | b"." | b"..") {
                continue;
            }
            let prefix = &path[..index];
            if is_windows_drive_prefix(prefix) {
                continue;
            }
            let mut request = string_field(prefix)?;
            push_mode(&mut request, None);
            let packet = self.response(MKDIR, &request).await?;
            let code = status(&packet)?;
            if code == FX_OK {
                continue;
            }
            // A v3 server can report generic failure for an existing directory.
            match self.attrs(STAT, prefix).await {
                Ok(attrs) if attrs.is_directory() => {}
                _ => return Err(status_error(code)),
            }
        }
        Ok(())
    }
}

pub(super) fn is_windows_drive_prefix(path: &[u8]) -> bool {
    path.len() == 3 && path[0] == b'/' && path[1].is_ascii_alphabetic() && path[2] == b':'
}

async fn fill_frame(
    stream: &mut (impl AsyncRead + Unpin),
    frame: &mut [u8],
    offset: &mut usize,
    activity: &watch::Sender<Instant>,
) -> Result<(), RemoteFailure> {
    while *offset < frame.len() {
        let count = stream
            .read(&mut frame[*offset..])
            .await
            .map_err(|_| failed("The SSH channel could not read an SFTP packet."))?;
        if count == 0 {
            return Err(failed(
                "The SSH channel closed while reading an SFTP packet.",
            ));
        }
        *offset += count;
        activity.send_replace(Instant::now());
    }
    Ok(())
}

pub(super) async fn write_packet(
    stream: &mut (impl AsyncWrite + Unpin),
    kind: u8,
    payload: &[u8],
) -> Result<(), RemoteFailure> {
    if payload.len() >= MAX_PACKET_SIZE {
        return Err(failed("The outgoing SFTP packet exceeds 4 MiB."));
    }
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.extend_from_slice(&((1 + payload.len()) as u32).to_be_bytes());
    frame.push(kind);
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .await
        .map_err(|_| failed("The SSH channel could not send an SFTP packet."))
}

pub(super) async fn read_packet(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<Vec<u8>, RemoteFailure> {
    let channel_error = |_| failed("The SSH channel closed while reading an SFTP packet.");
    let len = stream.read_u32().await.map_err(channel_error)? as usize;
    if len == 0 || len > MAX_PACKET_SIZE {
        return Err(failed(
            "The incoming SFTP packet length is outside the allowed range.",
        ));
    }
    let mut packet = vec![0; len];
    stream
        .read_exact(&mut packet)
        .await
        .map_err(channel_error)?;
    Ok(packet)
}

pub(super) struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8], RemoteFailure> {
        let (field, rest) = self.0.split_at_checked(len).ok_or_else(malformed)?;
        self.0 = rest;
        Ok(field)
    }

    pub(super) fn u32(&mut self) -> Result<u32, RemoteFailure> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| malformed())?,
        ))
    }

    pub(super) fn u64(&mut self) -> Result<u64, RemoteFailure> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| malformed())?,
        ))
    }

    pub(super) fn string(&mut self) -> Result<&'a [u8], RemoteFailure> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub(super) fn finish(self) -> Result<(), RemoteFailure> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

fn packet_fields(packet: &[u8]) -> Result<(u8, Fields<'_>), RemoteFailure> {
    let (&kind, payload) = packet.split_first().ok_or_else(malformed)?;
    Ok((kind, Fields(payload)))
}

pub(super) fn reply_fields(packet: &[u8]) -> Result<(u8, u32, Fields<'_>), RemoteFailure> {
    let (kind, mut fields) = packet_fields(packet)?;
    let id = fields.u32()?;
    Ok((kind, id, fields))
}

pub(super) fn status_fields(mut fields: Fields<'_>) -> Result<u32, RemoteFailure> {
    let code = fields.u32()?;
    // The server's free-form message can contain paths or other private data.
    if !fields.0.is_empty() {
        fields.string()?;
        fields.string()?;
    }
    fields.finish()?;
    Ok(code)
}

fn status(packet: &[u8]) -> Result<u32, RemoteFailure> {
    let (kind, _, fields) = reply_fields(packet)?;
    if kind != STATUS {
        return Err(malformed());
    }
    status_fields(fields)
}

pub(super) fn require_ok(packet: &[u8]) -> Result<(), RemoteFailure> {
    match status(packet)? {
        FX_OK => Ok(()),
        code => Err(status_error(code)),
    }
}

pub(super) fn expect_reply(packet: &[u8], expected: u8) -> Result<Fields<'_>, RemoteFailure> {
    let (kind, _, fields) = reply_fields(packet)?;
    if kind == STATUS {
        return Err(status_error(status_fields(fields)?));
    }
    if kind != expected {
        return Err(malformed());
    }
    Ok(fields)
}

pub(super) fn string_field(value: &[u8]) -> Result<Vec<u8>, RemoteFailure> {
    let mut bytes = Vec::new();
    push_string(&mut bytes, value)?;
    Ok(bytes)
}

pub(super) fn push_string(bytes: &mut Vec<u8>, value: &[u8]) -> Result<(), RemoteFailure> {
    if value.len() >= MAX_PACKET_SIZE {
        return Err(failed("An SFTP string exceeds the packet size limit."));
    }
    bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
    bytes.extend_from_slice(value);
    Ok(())
}

fn push_mode(bytes: &mut Vec<u8>, mode: Option<u32>) {
    if let Some(mode) = mode {
        bytes.extend_from_slice(&ATTR_PERMISSIONS.to_be_bytes());
        bytes.extend_from_slice(&(mode & 0o7777).to_be_bytes());
    } else {
        bytes.extend_from_slice(&0u32.to_be_bytes());
    }
}

pub(super) fn status_error(code: u32) -> RemoteFailure {
    match code {
        FX_NO_SUCH_FILE | FX_NO_SUCH_PATH => RemoteFailure::new(
            "SFTP_NOT_FOUND",
            "The remote file or directory was not found.",
        ),
        FX_PERMISSION_DENIED => {
            RemoteFailure::new("SFTP_PERMISSION_DENIED", "The SFTP server denied access.")
        }
        FX_FILE_ALREADY_EXISTS => already_exists(),
        _ => failed("The SFTP server rejected the file operation."),
    }
}

fn parse_handle(packet: &[u8]) -> Result<Vec<u8>, RemoteFailure> {
    let mut fields = expect_reply(packet, HANDLE)?;
    let handle = fields.string()?;
    fields.finish()?;
    if handle.len() > 256 {
        return Err(malformed());
    }
    Ok(handle.to_vec())
}

pub(super) struct RemoteEntry {
    pub(super) name: Vec<u8>,
    pub(super) attrs: FileAttrs,
}

pub(super) struct FileAttrs {
    pub(super) size: Option<u64>,
    pub(super) permissions: Option<u32>,
    pub(super) uid: Option<u32>,
    pub(super) gid: Option<u32>,
    pub(super) atime: Option<u32>,
    pub(super) mtime: Option<u32>,
}

impl FileAttrs {
    pub(super) fn is_directory(&self) -> bool {
        self.kind() == Some(DIRECTORY)
    }

    pub(super) fn kind(&self) -> Option<u32> {
        self.permissions
            .map(|mode| mode & FILE_TYPE_MASK)
            .filter(|kind| *kind != 0)
    }

    pub(super) fn entry_type(&self) -> &'static str {
        match self.kind() {
            Some(REGULAR) => "file",
            Some(DIRECTORY) => "directory",
            Some(SYMLINK) => "symlink",
            _ => "other",
        }
    }

    pub(super) fn permissions_octal(&self) -> Option<String> {
        self.permissions
            .map(|mode| format!("{:04o}", mode & 0o7777))
    }
}

pub(super) fn parse_attrs(fields: &mut Fields<'_>) -> Result<FileAttrs, RemoteFailure> {
    let flags = fields.u32()?;
    let size = (flags & ATTR_SIZE != 0).then(|| fields.u64()).transpose()?;
    let (uid, gid) = if flags & ATTR_UID_GID != 0 {
        (Some(fields.u32()?), Some(fields.u32()?))
    } else {
        (None, None)
    };
    let permissions = (flags & ATTR_PERMISSIONS != 0)
        .then(|| fields.u32())
        .transpose()?;
    let (atime, mtime) = if flags & ATTR_TIMES != 0 {
        (Some(fields.u32()?), Some(fields.u32()?))
    } else {
        (None, None)
    };
    if flags & ATTR_EXTENDED != 0 {
        for _ in 0..fields.u32()? {
            fields.string()?;
            fields.string()?;
        }
    }
    Ok(FileAttrs {
        size,
        permissions,
        uid,
        gid,
        atime,
        mtime,
    })
}
