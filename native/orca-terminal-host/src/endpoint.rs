use crate::protocol::DaemonPidRecord;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug)]
pub enum EndpointError {
    Occupied,
    Io(io::Error),
}

impl From<io::Error> for EndpointError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(unix)]
pub use unix_impl::{DaemonListener, DaemonStream, DaemonStreamCloser, DaemonWriteHalf};
#[cfg(windows)]
pub use win_impl::{DaemonListener, DaemonStream, DaemonStreamCloser, DaemonWriteHalf};

pub fn write_secret_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let nonce = &Uuid::new_v4().simple().to_string()[..8];
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("daemon");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{nonce}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let write_res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp)?;
        #[cfg(windows)]
        win_impl::restrict_path_to_current_user(&tmp)?;
        f.write_all(contents)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub fn write_pid_record(path: &Path, record: &DaemonPidRecord) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    write_secret_file(path, &bytes)
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;

    pub struct DaemonReadHalf(UnixStream);
    pub struct DaemonWriteHalf(UnixStream);
    pub struct DaemonStreamCloser(UnixStream);

    impl DaemonReadHalf {
        pub fn into_unix_stream(self) -> UnixStream {
            self.0
        }
    }

    impl DaemonStreamCloser {
        pub fn close(&self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    impl DaemonWriteHalf {
        pub fn try_clone_closer(&self) -> io::Result<DaemonStreamCloser> {
            Ok(DaemonStreamCloser(self.0.try_clone()?))
        }

        pub fn set_write_timeout(&self, dur: Option<std::time::Duration>) -> io::Result<()> {
            self.0.set_write_timeout(dur)
        }
    }

    impl Read for DaemonReadHalf {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    impl Write for DaemonWriteHalf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }

    pub struct DaemonStream(UnixStream);

    impl DaemonStream {
        pub fn into_split(self) -> io::Result<(DaemonReadHalf, DaemonWriteHalf)> {
            let write_clone = self.0.try_clone()?;
            Ok((DaemonReadHalf(self.0), DaemonWriteHalf(write_clone)))
        }
    }

    pub struct DaemonListener {
        listener: UnixListener,
        _canonical: PathBuf,
    }

    impl DaemonListener {
        /// Atomically claims the canonical Unix socket path without racing an active daemon.
        pub fn bind(socket_path: &str) -> Result<Self, EndpointError> {
            let canonical = PathBuf::from(socket_path);
            let parent = canonical.parent().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent")
            })?;
            let existed = parent.exists();
            fs::create_dir_all(parent)?;
            // Only tighten permissions on directories we newly created; never chmod shared dirs like /tmp.
            if !existed {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }

            let short_id = &Uuid::new_v4().simple().to_string()[..10];
            let private_path = parent.join(format!(".p{short_id}"));
            let listener = UnixListener::bind(&private_path)?;
            let _ = fs::set_permissions(&private_path, fs::Permissions::from_mode(0o600));
            let own_meta = fs::symlink_metadata(&private_path)?;

            for _attempt in 0..3 {
                match fs::hard_link(&private_path, &canonical) {
                    Ok(()) => {
                        let _ = fs::remove_file(&private_path);
                        return Self::verify_ownership(listener, canonical, &own_meta);
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => {
                        let _ = fs::remove_file(&private_path);
                        return Err(EndpointError::Io(err));
                    }
                }

                let Ok(before) = fs::symlink_metadata(&canonical) else {
                    continue;
                };
                match probe_dead_unix_socket(&canonical) {
                    ProbeResult::Alive => {
                        let _ = fs::remove_file(&private_path);
                        return Err(EndpointError::Occupied);
                    }
                    ProbeResult::Error(err) => {
                        let _ = fs::remove_file(&private_path);
                        return Err(EndpointError::Io(err));
                    }
                    ProbeResult::Dead => {}
                }
                let Ok(after) = fs::symlink_metadata(&canonical) else {
                    continue;
                };
                if before.dev() != after.dev() || before.ino() != after.ino() {
                    continue;
                }
                // Re-probe with the same strict error classification to guard against recycled inodes.
                match probe_dead_unix_socket(&canonical) {
                    ProbeResult::Alive => {
                        let _ = fs::remove_file(&private_path);
                        return Err(EndpointError::Occupied);
                    }
                    ProbeResult::Error(err) => {
                        let _ = fs::remove_file(&private_path);
                        return Err(EndpointError::Io(err));
                    }
                    ProbeResult::Dead => {}
                }
                if let Err(rename_err) = fs::rename(&private_path, &canonical) {
                    let _ = fs::remove_file(&private_path);
                    return Err(EndpointError::Io(rename_err));
                }
                return Self::verify_ownership(listener, canonical, &own_meta);
            }

            let _ = fs::remove_file(&private_path);
            Err(EndpointError::Occupied)
        }

        fn verify_ownership(
            listener: UnixListener,
            canonical: PathBuf,
            own_meta: &fs::Metadata,
        ) -> Result<Self, EndpointError> {
            let published = fs::symlink_metadata(&canonical)?;
            if published.dev() != own_meta.dev() || published.ino() != own_meta.ino() {
                return Err(EndpointError::Occupied);
            }
            Ok(Self {
                listener,
                _canonical: canonical,
            })
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            self.listener.set_nonblocking(nonblocking)
        }

        /// Waits up to `timeout_ms` for an incoming connection using poll(2) (zero busy-spin).
        #[allow(dead_code)]
        pub fn wait_readable(&self, timeout_ms: i32) -> io::Result<bool> {
            let mut pfd = libc::pollfd {
                fd: self.listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd is a valid 1-element pollfd for the live listener fd.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(false);
                }
                return Err(err);
            }
            Ok(rc > 0 && (pfd.revents & libc::POLLIN) != 0)
        }

        pub fn accept(&self) -> io::Result<DaemonStream> {
            let (stream, _) = self.listener.accept()?;
            // On macOS/BSD, accepted sockets inherit O_NONBLOCK from the listener.
            stream.set_nonblocking(false)?;
            Ok(DaemonStream(stream))
        }
    }

    enum ProbeResult {
        Alive,
        Dead,
        Error(io::Error),
    }

    fn probe_dead_unix_socket(path: &Path) -> ProbeResult {
        match UnixStream::connect(path) {
            Ok(_) => ProbeResult::Alive,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                ProbeResult::Dead
            }
            Err(err) => ProbeResult::Error(err),
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use core::ffi::c_void;
    use std::collections::VecDeque;
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const PIPE_UNLIMITED_INSTANCES: u32 = 255;

    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_BROKEN_PIPE: i32 = 109;
    const ERROR_PIPE_BUSY: i32 = 231;
    const ERROR_NO_DATA: i32 = 232;
    const ERROR_PIPE_NOT_CONNECTED: i32 = 233;
    const ERROR_PIPE_CONNECTED: i32 = 535;
    const ERROR_OPERATION_ABORTED: i32 = 995;
    const ERROR_IO_PENDING: i32 = 997;

    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: Handle,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buffer_size: u32,
            in_buffer_size: u32,
            default_time_out: u32,
            security_attributes: *const SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(named_pipe: Handle, overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(named_pipe: Handle) -> i32;
        fn CreateEventW(
            event_attributes: *const c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        fn ResetEvent(event: Handle) -> i32;
        fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
        fn GetOverlappedResult(
            file: Handle,
            overlapped: *mut Overlapped,
            bytes_transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: Handle, overlapped: *const Overlapped) -> i32;
        fn ReadFile(
            file: Handle,
            buffer: *mut u8,
            bytes_to_read: u32,
            bytes_read: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut Overlapped,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: Handle, desired_access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(
            token: Handle,
            info_class: u32,
            info: *mut c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            security_descriptor: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    struct OwnedSecurityDescriptor(*mut c_void);

    // SAFETY: The LocalAlloc-backed Win32 SECURITY_DESCRIPTOR buffer is immutable after creation.
    unsafe impl Send for OwnedSecurityDescriptor {}
    // SAFETY: Read-only pointer shared across listener operations under synchronization.
    unsafe impl Sync for OwnedSecurityDescriptor {}

    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 was allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    struct OwnedEvent(Handle);

    // SAFETY: Win32 manual-reset event HANDLEs are safe to move between threads.
    unsafe impl Send for OwnedEvent {}

    impl OwnedEvent {
        fn new_manual_reset() -> io::Result<Self> {
            // SAFETY: Creates an unnamed, non-inheritable manual-reset Win32 event object.
            let h = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
            if h.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(h))
        }

        fn reset(&self) {
            // SAFETY: self.0 is a live event handle owned by OwnedEvent.
            unsafe {
                let _ = ResetEvent(self.0);
            }
        }
    }

    impl Drop for OwnedEvent {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: self.0 is exclusively owned by OwnedEvent.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct RawPipe(Handle);

    // SAFETY: Win32 pipe HANDLEs can be transferred safely across threads.
    unsafe impl Send for RawPipe {}

    impl Drop for RawPipe {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: self.0 is an owned Win32 named pipe handle not yet promoted to SharedPipe.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    impl RawPipe {
        fn into_raw_handle(mut self) -> Handle {
            let h = self.0;
            self.0 = core::ptr::null_mut();
            h
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn current_user_sid_string() -> io::Result<String> {
        // SAFETY: Queries the current process access token into an 8-byte-aligned buffer and frees ConvertSidToStringSidW's buffer via LocalFree.
        unsafe {
            let mut token: Handle = core::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut needed: u32 = 0;
            let _ =
                GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
            if needed == 0 {
                let err = io::Error::last_os_error();
                let _ = CloseHandle(token);
                return Err(err);
            }
            let mut aligned = vec![0u64; (needed as usize).div_ceil(8)];
            if GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                aligned.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ) == 0
            {
                let err = io::Error::last_os_error();
                let _ = CloseHandle(token);
                return Err(err);
            }
            let _ = CloseHandle(token);
            let token_user = &*(aligned.as_ptr().cast::<TokenUser>());
            let mut wide_sid: *mut u16 = core::ptr::null_mut();
            if ConvertSidToStringSidW(token_user.user.sid, &mut wide_sid) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0usize;
            while *wide_sid.add(len) != 0 {
                len += 1;
            }
            let sid = String::from_utf16_lossy(core::slice::from_raw_parts(wide_sid, len));
            let _ = LocalFree(wide_sid.cast());
            Ok(sid)
        }
    }

    fn build_owner_only_sd(sddl: &str) -> io::Result<OwnedSecurityDescriptor> {
        let wide = to_wide_nul(sddl);
        let mut sd: *mut c_void = core::ptr::null_mut();
        // SAFETY: wide is NUL-terminated UTF-16; sd receives a LocalAlloc'd SECURITY_DESCRIPTOR on success.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedSecurityDescriptor(sd))
    }

    pub fn restrict_path_to_current_user(path: &Path) -> io::Result<()> {
        let sid = current_user_sid_string()?;
        let sd = build_owner_only_sd(&format!("D:P(A;;FA;;;{sid})"))?;
        let mut present: i32 = 0;
        let mut dacl: *mut c_void = core::ptr::null_mut();
        let mut defaulted: i32 = 0;
        // SAFETY: sd.0 is a valid SECURITY_DESCRIPTOR built from SDDL above.
        let ok = unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
        if ok == 0 || present == 0 {
            return Err(io::Error::last_os_error());
        }
        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: wide_path is NUL-terminated and dacl lives inside `sd` for the duration of this call.
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                dacl,
                core::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }

    fn normalize_pipe_path(raw: &str) -> String {
        if let Some(rest) = raw.strip_prefix(r"\\?\pipe\") {
            format!(r"\\.\pipe\{rest}")
        } else if raw.starts_with(r"\\.\pipe\") {
            raw.to_string()
        } else {
            format!(r"\\.\pipe\{}", raw.trim_start_matches(['\\', '/']))
        }
    }

    struct SharedPipe {
        handle: Handle,
        write_timeout_ms: AtomicU64,
        closed: AtomicBool,
    }

    // SAFETY: Overlapped Win32 named pipe HANDLE supports concurrent ReadFile/WriteFile/CancelIoEx across threads.
    unsafe impl Send for SharedPipe {}
    // SAFETY: Each overlapped operation uses its own stack OVERLAPPED + thread-owned manual-reset Event.
    unsafe impl Sync for SharedPipe {}

    impl SharedPipe {
        fn new(handle: Handle) -> Self {
            Self {
                handle,
                write_timeout_ms: AtomicU64::new(0),
                closed: AtomicBool::new(false),
            }
        }

        fn disconnect_and_cancel(&self) {
            self.closed.store(true, Ordering::Release);
            // SAFETY: self.handle remains valid until SharedPipe::drop runs after all Arc clones drop.
            unsafe {
                let _ = CancelIoEx(self.handle, core::ptr::null());
                let _ = DisconnectNamedPipe(self.handle);
            }
        }
    }

    impl Drop for SharedPipe {
        fn drop(&mut self) {
            if !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
                // CloseHandle alone preserves unread response bytes in the kernel pipe buffer for
                // the client to drain (whereas DisconnectNamedPipe discards unread bytes immediately).
                // SAFETY: All Arc<SharedPipe> references have been dropped; close handle once.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = core::ptr::null_mut();
            }
        }
    }

    // Overlapped named pipe halves: `handle_connection` can block in `ReadFile` while background
    // `orca-create-pty` or `orca-stream-*` threads concurrently complete `WriteFile` on the same pipe.
    pub struct DaemonReadHalf {
        pipe: Arc<SharedPipe>,
        event: OwnedEvent,
    }

    pub struct DaemonWriteHalf {
        pipe: Arc<SharedPipe>,
        event: OwnedEvent,
    }

    pub struct DaemonStreamCloser(Arc<SharedPipe>);

    impl DaemonStreamCloser {
        pub fn close(&self) {
            self.0.disconnect_and_cancel();
        }
    }

    impl DaemonWriteHalf {
        pub fn try_clone_closer(&self) -> io::Result<DaemonStreamCloser> {
            Ok(DaemonStreamCloser(Arc::clone(&self.pipe)))
        }

        pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
            let ms = dur
                .map(|d| d.as_millis().clamp(1, (INFINITE - 1) as u128) as u64)
                .unwrap_or(0);
            self.pipe.write_timeout_ms.store(ms, Ordering::Release);
            Ok(())
        }
    }

    impl Read for DaemonReadHalf {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() || self.pipe.closed.load(Ordering::Acquire) {
                return Ok(0);
            }
            self.event.reset();
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: self.event.0,
            };
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut transferred: u32 = 0;
            // SAFETY: Overlapped ReadFile uses stack `ov` and waits via GetOverlappedResult before `ov` drops.
            let ok = unsafe {
                ReadFile(
                    self.pipe.handle,
                    buf.as_mut_ptr(),
                    to_read,
                    &mut transferred,
                    &mut ov,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ERROR_IO_PENDING) => {
                        // SAFETY: Waits on `self.event.0` and drains `ov` via CancelIoEx + GetOverlappedResult(TRUE) on failure.
                        unsafe {
                            let wait = WaitForSingleObject(self.event.0, INFINITE);
                            if wait != WAIT_OBJECT_0 {
                                let wait_err = io::Error::last_os_error();
                                let _ = CancelIoEx(self.pipe.handle, &ov);
                                let _ = GetOverlappedResult(
                                    self.pipe.handle,
                                    &mut ov,
                                    &mut transferred,
                                    1,
                                );
                                return Err(wait_err);
                            }
                            if GetOverlappedResult(self.pipe.handle, &mut ov, &mut transferred, 1)
                                == 0
                            {
                                let res_err = io::Error::last_os_error();
                                if matches!(
                                    res_err.raw_os_error(),
                                    Some(
                                        ERROR_BROKEN_PIPE
                                            | ERROR_PIPE_NOT_CONNECTED
                                            | ERROR_NO_DATA
                                            | ERROR_OPERATION_ABORTED
                                    )
                                ) {
                                    return Ok(0);
                                }
                                return Err(res_err);
                            }
                        }
                    }
                    Some(
                        ERROR_BROKEN_PIPE
                        | ERROR_PIPE_NOT_CONNECTED
                        | ERROR_NO_DATA
                        | ERROR_OPERATION_ABORTED,
                    ) => return Ok(0),
                    _ => return Err(err),
                }
            }
            Ok(transferred as usize)
        }
    }

    impl Write for DaemonWriteHalf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if self.pipe.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "pipe closed"));
            }
            self.event.reset();
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: self.event.0,
            };
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut transferred: u32 = 0;
            // SAFETY: Overlapped WriteFile uses stack `ov` and always drains `ov` before returning.
            let ok = unsafe {
                WriteFile(
                    self.pipe.handle,
                    buf.as_ptr(),
                    to_write,
                    &mut transferred,
                    &mut ov,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ERROR_IO_PENDING) => {
                        let timeout_ms = match self.pipe.write_timeout_ms.load(Ordering::Acquire) {
                            0 => INFINITE,
                            ms => ms.min((INFINITE - 1) as u64) as u32,
                        };
                        // SAFETY: Waits up to `timeout_ms` and cancels + drains `ov` via GetOverlappedResult(TRUE) on timeout/error.
                        unsafe {
                            let wait = WaitForSingleObject(self.event.0, timeout_ms);
                            if wait == WAIT_TIMEOUT {
                                let _ = CancelIoEx(self.pipe.handle, &ov);
                                let _ = GetOverlappedResult(
                                    self.pipe.handle,
                                    &mut ov,
                                    &mut transferred,
                                    1,
                                );
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "named pipe write timed out",
                                ));
                            }
                            if wait != WAIT_OBJECT_0 {
                                let wait_err = io::Error::last_os_error();
                                let _ = CancelIoEx(self.pipe.handle, &ov);
                                let _ = GetOverlappedResult(
                                    self.pipe.handle,
                                    &mut ov,
                                    &mut transferred,
                                    1,
                                );
                                return Err(wait_err);
                            }
                            if GetOverlappedResult(self.pipe.handle, &mut ov, &mut transferred, 1)
                                == 0
                            {
                                return Err(io::Error::last_os_error());
                            }
                        }
                    }
                    _ => return Err(err),
                }
            }
            Ok(transferred as usize)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub struct DaemonStream(Arc<SharedPipe>);

    impl DaemonStream {
        pub fn into_split(self) -> io::Result<(DaemonReadHalf, DaemonWriteHalf)> {
            let read_event = OwnedEvent::new_manual_reset()?;
            let write_event = OwnedEvent::new_manual_reset()?;
            Ok((
                DaemonReadHalf {
                    pipe: Arc::clone(&self.0),
                    event: read_event,
                },
                DaemonWriteHalf {
                    pipe: self.0,
                    event: write_event,
                },
            ))
        }
    }

    pub struct DaemonListener {
        pipe_name_wide: Vec<u16>,
        sd: OwnedSecurityDescriptor,
        standby: Mutex<VecDeque<RawPipe>>,
        nonblocking: AtomicBool,
    }

    impl DaemonListener {
        fn create_instance(
            pipe_name_wide: &[u16],
            sd: &OwnedSecurityDescriptor,
            first_instance: bool,
        ) -> Result<RawPipe, EndpointError> {
            let sa = SecurityAttributes {
                n_length: core::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd.0,
                b_inherit_handle: 0,
            };
            let open_mode = PIPE_ACCESS_DUPLEX
                | FILE_FLAG_OVERLAPPED
                | if first_instance {
                    FILE_FLAG_FIRST_PIPE_INSTANCE
                } else {
                    0
                };
            let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS | PIPE_WAIT;
            // SAFETY: pipe_name_wide is NUL-terminated UTF-16 and sa points to a valid owner-only SECURITY_DESCRIPTOR.
            let h = unsafe {
                CreateNamedPipeW(
                    pipe_name_wide.as_ptr(),
                    open_mode,
                    pipe_mode,
                    PIPE_UNLIMITED_INSTANCES,
                    64 * 1024,
                    64 * 1024,
                    0,
                    &sa,
                )
            };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY)) {
                    return Err(EndpointError::Occupied);
                }
                return Err(EndpointError::Io(err));
            }
            Ok(RawPipe(h))
        }

        pub fn bind(socket_path: &str) -> Result<Self, EndpointError> {
            let sid = current_user_sid_string()?;
            // Protected owner-only DACL (strictly current user SID); remote SMB pipe clients are
            // rejected by PIPE_REJECT_REMOTE_CLIENTS in create_instance without breaking local OpenSSH tokens.
            let sd = build_owner_only_sd(&format!("D:P(A;;GA;;;{sid})"))?;
            let pipe_name_wide = to_wide_nul(&normalize_pipe_path(socket_path));
            let first = Self::create_instance(&pipe_name_wide, &sd, true)?;
            let second = Self::create_instance(&pipe_name_wide, &sd, false)?;
            let mut queue = VecDeque::with_capacity(2);
            queue.push_back(first);
            queue.push_back(second);
            Ok(Self {
                pipe_name_wide,
                sd,
                standby: Mutex::new(queue),
                nonblocking: AtomicBool::new(false),
            })
        }

        pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
            self.nonblocking.store(nonblocking, Ordering::Release);
            Ok(())
        }

        #[allow(dead_code)]
        pub fn wait_readable(&self, timeout_ms: i32) -> io::Result<bool> {
            thread::sleep(Duration::from_millis(timeout_ms.clamp(10, 25) as u64));
            Ok(true)
        }

        pub fn accept(&self) -> io::Result<DaemonStream> {
            let candidate = {
                let mut queue = self
                    .standby
                    .lock()
                    .map_err(|_| io::Error::other("pipe listener lock poisoned"))?;
                while queue.len() < 2 {
                    let next = Self::create_instance(&self.pipe_name_wide, &self.sd, false)
                        .map_err(|e| match e {
                            EndpointError::Occupied => {
                                io::Error::new(io::ErrorKind::AddrInUse, "pipe occupied")
                            }
                            EndpointError::Io(io_err) => io_err,
                        })?;
                    queue.push_back(next);
                }
                let pipe = queue
                    .pop_front()
                    .ok_or_else(|| io::Error::other("missing standby pipe"))?;
                // Replenish standby pool BEFORE blocking in ConnectNamedPipe so at least two server
                // pipe instances always exist in the kernel and concurrent clients never see ENOENT.
                if let Ok(replenish) = Self::create_instance(&self.pipe_name_wide, &self.sd, false)
                {
                    queue.push_back(replenish);
                }
                pipe
            };

            let event = OwnedEvent::new_manual_reset()?;
            let mut ov = Overlapped {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: event.0,
            };
            let nonblocking = self.nonblocking.load(Ordering::Acquire);
            // SAFETY: Overlapped ConnectNamedPipe uses stack `ov` and always drains `ov` before returning.
            let rc = unsafe { ConnectNamedPipe(candidate.0, &mut ov) };
            if rc == 0 {
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(ERROR_PIPE_CONNECTED) => {}
                    Some(ERROR_NO_DATA) => {
                        // SAFETY: Client connected and closed early; disconnect before dropping candidate.
                        unsafe {
                            let _ = DisconnectNamedPipe(candidate.0);
                        }
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "client closed early",
                        ));
                    }
                    Some(ERROR_IO_PENDING) => {
                        let mut dummy: u32 = 0;
                        if nonblocking {
                            // SAFETY: Cancels pending ConnectNamedPipe and waits for kernel completion before `ov` drops.
                            unsafe {
                                let _ = CancelIoEx(candidate.0, &ov);
                                let ok = GetOverlappedResult(candidate.0, &mut ov, &mut dummy, 1);
                                if ok == 0 {
                                    let cancel_err = io::Error::last_os_error();
                                    if cancel_err.raw_os_error() != Some(ERROR_PIPE_CONNECTED) {
                                        if let Ok(mut queue) = self.standby.lock() {
                                            if queue.len() < 4 {
                                                queue.push_front(candidate);
                                            }
                                        }
                                        return Err(io::Error::new(
                                            io::ErrorKind::WouldBlock,
                                            "pipe listening",
                                        ));
                                    }
                                }
                            }
                        } else {
                            // SAFETY: Waits on `event.0` and drains `ov` via GetOverlappedResult(TRUE) on error.
                            unsafe {
                                let wait = WaitForSingleObject(event.0, INFINITE);
                                if wait != WAIT_OBJECT_0 {
                                    let wait_err = io::Error::last_os_error();
                                    let _ = CancelIoEx(candidate.0, &ov);
                                    let _ =
                                        GetOverlappedResult(candidate.0, &mut ov, &mut dummy, 1);
                                    return Err(wait_err);
                                }
                                if GetOverlappedResult(candidate.0, &mut ov, &mut dummy, 1) == 0 {
                                    let res_err = io::Error::last_os_error();
                                    if res_err.raw_os_error() != Some(ERROR_PIPE_CONNECTED) {
                                        if res_err.raw_os_error() == Some(ERROR_NO_DATA) {
                                            let _ = DisconnectNamedPipe(candidate.0);
                                            return Err(io::Error::new(
                                                io::ErrorKind::WouldBlock,
                                                "client closed early",
                                            ));
                                        }
                                        return Err(res_err);
                                    }
                                }
                            }
                        }
                    }
                    _ => return Err(err),
                }
            }
            Ok(DaemonStream(Arc::new(SharedPipe::new(
                candidate.into_raw_handle(),
            ))))
        }
    }
}
