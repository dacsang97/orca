#[cfg(unix)]
use std::os::unix::io::RawFd;

const KNOWN_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ash",
    "ksh",
    "tcsh",
    "csh",
    "nu",
    "pwsh",
    "powershell",
    "cmd",
];

pub fn is_known_shell_name(name: &str) -> bool {
    let trimmed = name.trim_start_matches('-').to_ascii_lowercase();
    let filename = trimmed.rsplit(['/', '\\']).next().unwrap_or(&trimmed);
    let base = filename.strip_suffix(".exe").unwrap_or(filename);
    KNOWN_SHELLS.contains(&base)
}

#[cfg(target_os = "macos")]
extern "C" {
    fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    fn proc_listchildpids(
        ppid: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

#[cfg(target_os = "macos")]
pub fn process_name_for_pid(pid: u32) -> Option<String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut buf = [0u8; 256];
    // SAFETY: proc_name writes a NUL-terminated process name into buf up to buffersize bytes.
    let len = unsafe {
        proc_name(
            pid as libc::c_int,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            buf.len() as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let nul = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let name = String::from_utf8_lossy(&slice[..nul]).trim().to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

#[cfg(target_os = "macos")]
pub fn has_child_processes(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let mut child_pids = [0i32; 4];
    // SAFETY: proc_listchildpids writes up to buffersize bytes of pid_t entries and returns the count of PIDs.
    let count = unsafe {
        proc_listchildpids(
            pid as libc::c_int,
            child_pids.as_mut_ptr().cast::<libc::c_void>(),
            std::mem::size_of_val(&child_pids) as libc::c_int,
        )
    };
    count > 0
}

#[cfg(target_os = "linux")]
pub fn process_name_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let trimmed = comm.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(target_os = "linux")]
pub fn has_child_processes(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return false;
    };
    for entry in tasks.flatten() {
        let children_path = entry.path().join("children");
        if let Ok(contents) = std::fs::read_to_string(children_path) {
            if !contents.trim().is_empty() {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
mod win_proc {
    use core::ffi::c_void;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct FileTime {
        low_date_time: u32,
        high_date_time: u32,
    }

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn CloseHandle(object: Handle) -> i32;
        fn GetProcessTimes(
            process: Handle,
            creation_time: *mut FileTime,
            exit_time: *mut FileTime,
            kernel_time: *mut FileTime,
            user_time: *mut FileTime,
        ) -> i32;
        fn QueryFullProcessImageNameW(
            process: Handle,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, th32_process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
    }

    pub fn process_start_identity(pid: u32) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        // SAFETY: OpenProcess/GetProcessTimes/CloseHandle are called with valid stack FileTime structs.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut creation = FileTime::default();
            let mut exit = FileTime::default();
            let mut kernel = FileTime::default();
            let mut user = FileTime::default();
            let ok = GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user);
            let _ = CloseHandle(h);
            if ok == 0 {
                return None;
            }
            Some(((creation.high_date_time as u64) << 32) | (creation.low_date_time as u64))
        }
    }

    pub fn process_name_for_pid(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: QueryFullProcessImageNameW writes at most `len` UTF-16 code units into `buf`.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            let _ = CloseHandle(h);
            if ok == 0 || len == 0 {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
            let base = full.rsplit(['\\', '/']).next().unwrap_or(&full).trim();
            if base.is_empty() {
                None
            } else {
                Some(base.to_string())
            }
        }
    }

    pub fn has_child_processes(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        // SAFETY: Toolhelp snapshot iteration uses a properly sized ProcessEntry32W and closes the handle.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut entry: ProcessEntry32W = core::mem::zeroed();
            entry.dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
            let mut found = false;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32_parent_process_id == pid && entry.th32_process_id != pid {
                        // Exclude ConPTY's internal conhost/OpenConsole helper when checking shell children.
                        let nul = entry
                            .sz_exe_file
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.sz_exe_file.len());
                        let exe =
                            String::from_utf16_lossy(&entry.sz_exe_file[..nul]).to_ascii_lowercase();
                        if exe != "conhost.exe" && exe != "openconsole.exe" {
                            found = true;
                            break;
                        }
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
            found
        }
    }
}

#[cfg(windows)]
pub use win_proc::{has_child_processes, process_name_for_pid, process_start_identity};

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn process_name_for_pid(_pid: u32) -> Option<String> {
    None
}

#[cfg(all(not(windows), not(any(target_os = "macos", target_os = "linux"))))]
pub fn has_child_processes(_pid: u32) -> bool {
    false
}

#[cfg(target_os = "macos")]
pub fn process_start_identity(pid: u32) -> Option<u64> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    // SAFETY: proc_bsdinfo is a plain C struct valid when zero-initialized.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info` for PROC_PIDTBSDINFO.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if rc < size {
        return None;
    }
    Some(
        info.pbi_start_tvsec
            .wrapping_mul(1_000_000)
            .wrapping_add(info.pbi_start_tvusec),
    )
}

#[cfg(target_os = "linux")]
pub fn process_start_identity(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    // Field 22 (starttime) is index 19 (0-based) in the whitespace-separated fields after ')'.
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn process_start_identity(_pid: u32) -> Option<u64> {
    None
}

#[cfg(unix)]
fn normalize_tty_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("/dev/").unwrap_or(trimmed);
    if stripped.is_empty()
        || matches!(stripped, "?" | "??" | "-" | "0" | "console")
        || stripped.len() > 256
    {
        return None;
    }
    Some(stripped.to_string())
}

#[cfg(target_os = "macos")]
pub fn tty_name(master_fd: Option<RawFd>) -> Option<String> {
    let fd = master_fd?;
    let mut buf = [0u8; 128];
    // SAFETY: TIOCPTYGNAME writes a NUL-terminated slave PTY path (at most 128 bytes) into buf.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCPTYGNAME as libc::c_ulong, buf.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    normalize_tty_name(&String::from_utf8_lossy(&buf[..nul]))
}

#[cfg(target_os = "linux")]
pub fn tty_name(master_fd: Option<RawFd>) -> Option<String> {
    let fd = master_fd?;
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: ptsname_r writes a NUL-terminated slave PTY path into buf up to buf.len() bytes.
    let rc = unsafe { libc::ptsname_r(fd, buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    normalize_tty_name(&String::from_utf8_lossy(&bytes))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
pub fn tty_name(_master_fd: Option<RawFd>) -> Option<String> {
    None
}

#[cfg(unix)]
pub fn foreground_pgrp(master_fd: Option<RawFd>) -> Option<i32> {
    let fd = master_fd?;
    // SAFETY: fd is a live PTY master descriptor held under the session's master mutex.
    let pgrp = unsafe { libc::tcgetpgrp(fd) };
    if pgrp > 0 {
        Some(pgrp)
    } else {
        None
    }
}

#[cfg(unix)]
pub fn foreground_process_name_from_pgrp(
    pgrp: Option<i32>,
    shell_pid: Option<u32>,
) -> Option<String> {
    if let Some(pgrp) = pgrp {
        if let Some(name) = process_name_for_pid(pgrp as u32) {
            return Some(name);
        }
        // If a non-shell foreground pgrp owns the terminal (even if its leader exited),
        // never fall back to the shell name or idle detection would misclassify it as idle.
        if shell_pid.is_some_and(|sp| sp as i32 != pgrp) {
            return None;
        }
    }
    shell_pid.and_then(process_name_for_pid)
}

#[cfg(not(unix))]
pub fn foreground_process_name(shell_pid: Option<u32>) -> Option<String> {
    #[cfg(windows)]
    {
        shell_pid.and_then(process_name_for_pid)
    }
    #[cfg(not(windows))]
    {
        let _ = shell_pid;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_login_and_plain_shell_names() {
        assert!(is_known_shell_name("-zsh"));
        assert!(is_known_shell_name("/bin/bash"));
        assert!(is_known_shell_name("pwsh.exe"));
        assert!(!is_known_shell_name("claude"));
        assert!(!is_known_shell_name("vim"));
    }

    #[cfg(unix)]
    #[test]
    fn normalizes_posix_tty_names() {
        assert_eq!(normalize_tty_name("/dev/ttys004").as_deref(), Some("ttys004"));
        assert_eq!(normalize_tty_name("/dev/pts/3").as_deref(), Some("pts/3"));
        assert_eq!(normalize_tty_name("ttys012").as_deref(), Some("ttys012"));
        assert_eq!(normalize_tty_name(""), None);
        assert_eq!(normalize_tty_name("?"), None);
        assert_eq!(normalize_tty_name("??"), None);
        assert_eq!(normalize_tty_name("-"), None);
        assert_eq!(normalize_tty_name("console"), None);
    }

    #[cfg(any(target_os = "macos", target_os = "linux", windows))]
    #[test]
    fn inspects_current_process() {
        let pid = std::process::id();
        assert!(process_name_for_pid(pid).is_some());
        let start = process_start_identity(pid);
        assert!(start.is_some());
        assert_eq!(start, process_start_identity(pid));
    }
}
