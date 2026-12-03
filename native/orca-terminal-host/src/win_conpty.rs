use core::ffi::c_void;
use portable_pty::ChildKiller;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

type Handle = *mut c_void;
type HModule = *mut c_void;
type HPcon = *mut c_void;
type HResult = i32;

#[repr(C)]
struct PipeSecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const CREATE_SUSPENDED: u32 = 0x0000_0004;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const INFINITE: u32 = 0xFFFF_FFFF;
const DUPLICATE_SAME_ACCESS: u32 = 0x0000_0002;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;

#[repr(C)]
#[derive(Copy, Clone)]
struct Coord {
    x: i16,
    y: i16,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: Handle,
    h_std_output: Handle,
    h_std_error: Handle,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
struct ProcessInformation {
    h_process: Handle,
    h_thread: Handle,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

type CreatePseudoConsoleFn =
    unsafe extern "system" fn(Coord, Handle, Handle, u32, *mut HPcon) -> HResult;
type ResizePseudoConsoleFn = unsafe extern "system" fn(HPcon, Coord) -> HResult;
type ClosePseudoConsoleFn = unsafe extern "system" fn(HPcon);
type ReleasePseudoConsoleFn = unsafe extern "system" fn(HPcon) -> HResult;
type ClearPseudoConsoleFn = unsafe extern "system" fn(HPcon) -> HResult;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lib_file_name: *const u16) -> HModule;
    fn GetProcAddress(module: HModule, proc_name: *const core::ffi::c_char) -> *mut c_void;
    fn CreatePipe(
        read_pipe: *mut Handle,
        write_pipe: *mut Handle,
        pipe_attributes: *const PipeSecurityAttributes,
        size: u32,
    ) -> i32;
    fn SetHandleInformation(object: Handle, mask: u32, flags: u32) -> i32;
    fn CloseHandle(object: Handle) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn DuplicateHandle(
        source_process: Handle,
        source_handle: Handle,
        target_process: Handle,
        target_handle: *mut Handle,
        desired_access: u32,
        inherit_handle: i32,
        options: u32,
    ) -> i32;
    fn InitializeProcThreadAttributeList(
        attribute_list: *mut c_void,
        attribute_count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        attribute_list: *mut c_void,
        flags: u32,
        attribute: usize,
        value: *const c_void,
        size: usize,
        previous_value: *mut c_void,
        return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(attribute_list: *mut c_void);
    fn CreateProcessW(
        application_name: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        creation_flags: u32,
        environment: *const c_void,
        current_directory: *const u16,
        startup_info: *const StartupInfoW,
        process_information: *mut ProcessInformation,
    ) -> i32;
    fn ResumeThread(thread: Handle) -> u32;
    fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
    fn WaitForSingleObject(handle: Handle, milliseconds: u32) -> u32;
    fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
    fn CreateJobObjectW(security_attributes: *const c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(
        job: Handle,
        info_class: i32,
        info: *const c_void,
        info_len: u32,
    ) -> i32;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
    fn SearchPathW(
        path: *const u16,
        file_name: *const u16,
        extension: *const u16,
        buffer_length: u32,
        buffer: *mut u16,
        file_part: *mut *mut u16,
    ) -> u32;
}

struct ConPtyApi {
    create: CreatePseudoConsoleFn,
    resize: ResizePseudoConsoleFn,
    close: ClosePseudoConsoleFn,
    release: Option<ReleasePseudoConsoleFn>,
    clear: Option<ClearPseudoConsoleFn>,
}

fn to_wide_nul_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn candidate_bundled_conpty_dlls() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(explicit) = std::env::var_os("ORCA_CONPTY_DLL") {
        if !explicit.is_empty() {
            out.push(PathBuf::from(explicit));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("conpty").join("conpty.dll"));
            out.push(dir.join("conpty.dll"));
            if let Some(parent) = dir.parent() {
                out.push(
                    parent
                        .join("node_modules")
                        .join("node-pty")
                        .join("build")
                        .join("Release")
                        .join("conpty")
                        .join("conpty.dll"),
                );
            }
        }
    }
    if let Some(test_root) = std::env::var_os("GORCA_ORCAD_TEST_ROOT") {
        out.push(
            PathBuf::from(test_root)
                .join("orcad")
                .join("node_modules")
                .join("node-pty")
                .join("build")
                .join("Release")
                .join("conpty")
                .join("conpty.dll"),
        );
    }
    out
}

unsafe fn load_conpty_from_module(module: HModule, bundled: bool) -> Option<ConPtyApi> {
    let (create_sym, resize_sym, close_sym): (
        &core::ffi::CStr,
        &core::ffi::CStr,
        &core::ffi::CStr,
    ) = if bundled {
        (
            c"ConptyCreatePseudoConsole",
            c"ConptyResizePseudoConsole",
            c"ConptyClosePseudoConsole",
        )
    } else {
        (
            c"CreatePseudoConsole",
            c"ResizePseudoConsole",
            c"ClosePseudoConsole",
        )
    };
    let p_create = GetProcAddress(module, create_sym.as_ptr());
    let p_resize = GetProcAddress(module, resize_sym.as_ptr());
    let p_close = GetProcAddress(module, close_sym.as_ptr());
    if p_create.is_null() || p_resize.is_null() || p_close.is_null() {
        return None;
    }
    let p_release = if bundled {
        GetProcAddress(module, c"ConptyReleasePseudoConsole".as_ptr())
    } else {
        core::ptr::null_mut()
    };
    let p_clear = if bundled {
        GetProcAddress(module, c"ConptyClearPseudoConsole".as_ptr())
    } else {
        core::ptr::null_mut()
    };
    Some(ConPtyApi {
        create: core::mem::transmute::<*mut c_void, CreatePseudoConsoleFn>(p_create),
        resize: core::mem::transmute::<*mut c_void, ResizePseudoConsoleFn>(p_resize),
        close: core::mem::transmute::<*mut c_void, ClosePseudoConsoleFn>(p_close),
        release: if p_release.is_null() {
            None
        } else {
            Some(core::mem::transmute::<*mut c_void, ReleasePseudoConsoleFn>(
                p_release,
            ))
        }
        ,
        clear: if p_clear.is_null() {
            None
        } else {
            Some(core::mem::transmute::<*mut c_void, ClearPseudoConsoleFn>(
                p_clear,
            ))
        },
    })
}

fn conpty_api() -> Result<&'static ConPtyApi, String> {
    static API: OnceLock<Result<ConPtyApi, String>> = OnceLock::new();
    API.get_or_init(|| {
        for dll_path in candidate_bundled_conpty_dlls() {
            let open_console = dll_path
                .parent()
                .map(|p| p.join("OpenConsole.exe"))
                .unwrap_or_default();
            if dll_path.is_file() && open_console.is_file() {
                let wide = to_wide_nul_os(dll_path.as_os_str());
                // SAFETY: Loads a verified local conpty.dll path and resolves its exported C ABI functions.
                unsafe {
                    let module = LoadLibraryW(wide.as_ptr());
                    if !module.is_null() {
                        if let Some(api) = load_conpty_from_module(module, true) {
                            return Ok(api);
                        }
                        if let Some(api) = load_conpty_from_module(module, false) {
                            return Ok(api);
                        }
                    }
                }
            }
        }
        let kernel32_wide = to_wide_nul_os(OsStr::new("kernel32.dll"));
        // SAFETY: Loads system kernel32.dll and resolves CreatePseudoConsole/ResizePseudoConsole/ClosePseudoConsole.
        unsafe {
            let module = LoadLibraryW(kernel32_wide.as_ptr());
            if !module.is_null() {
                if let Some(api) = load_conpty_from_module(module, false) {
                    return Ok(api);
                }
            }
        }
        Err("Failed to load ConPTY API from bundled conpty.dll or kernel32.dll".to_string())
    })
    .as_ref()
    .map_err(Clone::clone)
}

pub struct WinConPtyMaster {
    hpc: HPcon,
    api: &'static ConPtyApi,
}

// SAFETY: HPCON handles are thread-safe under external Mutex synchronization in PtySession.
unsafe impl Send for WinConPtyMaster {}

impl WinConPtyMaster {
    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let size = Coord {
            x: cols.min(i16::MAX as u16) as i16,
            y: rows.min(i16::MAX as u16) as i16,
        };
        // SAFETY: self.hpc is a live pseudo-console handle owned by WinConPtyMaster.
        let hr = unsafe { (self.api.resize)(self.hpc, size) };
        if hr < 0 {
            return Err(format!("ResizePseudoConsole failed: HRESULT 0x{:08X}", hr as u32));
        }
        Ok(())
    }

    pub fn clear(&self) {
        if let Some(clear_fn) = self.api.clear {
            // SAFETY: self.hpc is a live bundled ConPTY handle supporting ConptyClearPseudoConsole.
            unsafe {
                let _ = clear_fn(self.hpc);
            }
        }
    }
}

impl Drop for WinConPtyMaster {
    fn drop(&mut self) {
        if !self.hpc.is_null() {
            // SAFETY: self.hpc is closed exactly once when WinConPtyMaster is dropped.
            unsafe {
                (self.api.close)(self.hpc);
            }
            self.hpc = core::ptr::null_mut();
        }
    }
}

pub struct WinConPtyChild {
    proc_handle: Handle,
}

// SAFETY: Exclusive Win32 process HANDLE waited on by a dedicated thread.
unsafe impl Send for WinConPtyChild {}

impl WinConPtyChild {
    pub fn wait_exit_code(&mut self) -> i32 {
        if self.proc_handle.is_null() {
            return 0;
        }
        // SAFETY: Waits for child process exit and reads its exit code before Drop closes proc_handle.
        unsafe {
            let _ = WaitForSingleObject(self.proc_handle, INFINITE);
            let mut code: u32 = 0;
            if GetExitCodeProcess(self.proc_handle, &mut code) == 0 {
                return 0;
            }
            code as i32
        }
    }
}

impl Drop for WinConPtyChild {
    fn drop(&mut self) {
        if !self.proc_handle.is_null() {
            // SAFETY: proc_handle is exclusively owned by WinConPtyChild.
            unsafe {
                let _ = CloseHandle(self.proc_handle);
            }
            self.proc_handle = core::ptr::null_mut();
        }
    }
}

struct SharedKillHandles {
    job_handle: Handle,
    proc_dup_handle: Handle,
}

// SAFETY: Synchronized via Arc<Mutex<SharedKillHandles>>.
unsafe impl Send for SharedKillHandles {}

impl Drop for SharedKillHandles {
    fn drop(&mut self) {
        // SAFETY: Closes owned job and duplicated process handles without killing children that outlived a clean exit.
        unsafe {
            if !self.job_handle.is_null() {
                let _ = CloseHandle(self.job_handle);
                self.job_handle = core::ptr::null_mut();
            }
            if !self.proc_dup_handle.is_null() {
                let _ = CloseHandle(self.proc_dup_handle);
                self.proc_dup_handle = core::ptr::null_mut();
            }
        }
    }
}

#[derive(Clone)]
pub struct WinConPtyKiller {
    shared: Arc<Mutex<SharedKillHandles>>,
}

impl std::fmt::Debug for WinConPtyKiller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WinConPtyKiller")
    }
}

impl ChildKiller for WinConPtyKiller {
    fn kill(&mut self) -> io::Result<()> {
        if let Ok(guard) = self.shared.lock() {
            // SAFETY: Terminates the PTY's Job Object tree and root process handle on explicit kill().
            unsafe {
                if !guard.job_handle.is_null() {
                    let _ = TerminateJobObject(guard.job_handle, 1);
                }
                if !guard.proc_dup_handle.is_null() {
                    let _ = TerminateProcess(guard.proc_dup_handle, 1);
                }
            }
        }
        Ok(())
    }

    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        Box::new(self.clone())
    }
}

fn is_absolute_windows_dir(dir: &str) -> bool {
    let bytes = dir.as_bytes();
    (bytes.len() >= 3 && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
        || dir.starts_with("\\\\")
}

fn build_safe_search_path(
    env_to_delete: Option<&[String]>,
    extra_env: Option<&std::collections::HashMap<String, String>>,
) -> String {
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let root_trimmed = sys_root.trim_end_matches(['\\', '/']);
    let mut dirs = vec![
        format!(r"{root_trimmed}\System32"),
        root_trimmed.to_string(),
        format!(r"{root_trimmed}\System32\Wbem"),
        format!(r"{root_trimmed}\System32\WindowsPowerShell\v1.0"),
    ];

    let path_deleted = env_to_delete
        .is_some_and(|keys| keys.iter().any(|k| k.eq_ignore_ascii_case("PATH")));
    let explicit_path = extra_env.and_then(|env| {
        env.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.clone())
    });
    let raw_path = explicit_path.or_else(|| {
        if path_deleted {
            None
        } else {
            std::env::var("PATH").ok()
        }
    });
    if let Some(path_val) = raw_path {
        for entry in path_val.split(';') {
            let cleaned = entry.trim().trim_matches('"');
            // Skip empty/relative entries (preventing CWD/repo-local shell hijacking) and WindowsApps Store stubs.
            if is_absolute_windows_dir(cleaned)
                && !cleaned
                    .to_ascii_lowercase()
                    .replace('/', "\\")
                    .contains("\\microsoft\\windowsapps")
            {
                dirs.push(cleaned.to_string());
            }
        }
    }
    dirs.join(";")
}

fn resolve_executable_path(
    program: &str,
    env_to_delete: Option<&[String]>,
    extra_env: Option<&std::collections::HashMap<String, String>>,
) -> String {
    let p = Path::new(program);
    if p.components().count() > 1 {
        return program.to_string();
    }
    let search_path = build_safe_search_path(env_to_delete, extra_env);
    let wide_search_path = to_wide_nul_os(OsStr::new(&search_path));
    let wide_name = to_wide_nul_os(OsStr::new(program));
    let wide_ext = to_wide_nul_os(OsStr::new(".exe"));
    let lower = program.to_ascii_lowercase();
    let ext_ptr = if lower.ends_with(".exe")
        || lower.ends_with(".cmd")
        || lower.ends_with(".bat")
        || lower.ends_with(".com")
    {
        core::ptr::null()
    } else {
        wide_ext.as_ptr()
    };
    let mut buf = vec![0u16; 1024];
    // SAFETY: Passing explicit `wide_search_path` avoids SearchPathW(NULL, ...) CWD hijacking; writes <= buf.len() UTF-16 units.
    let len = unsafe {
        SearchPathW(
            wide_search_path.as_ptr(),
            wide_name.as_ptr(),
            ext_ptr,
            buf.len() as u32,
            buf.as_mut_ptr(),
            core::ptr::null_mut(),
        )
    };
    if len > 0 && (len as usize) < buf.len() {
        return String::from_utf16_lossy(&buf[..len as usize]);
    }
    program.to_string()
}

fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_windows_command_line(
    program: &str,
    args: &[String],
    env_to_delete: Option<&[String]>,
    extra_env: Option<&std::collections::HashMap<String, String>>,
) -> String {
    let resolved = resolve_executable_path(program, env_to_delete, extra_env);
    let mut cmdline = quote_windows_arg(&resolved);
    for arg in args {
        cmdline.push(' ');
        cmdline.push_str(&quote_windows_arg(arg));
    }
    cmdline
}

fn build_unicode_env_block(
    env_to_delete: Option<&[String]>,
    extra_env: Option<&std::collections::HashMap<String, String>>,
) -> Vec<u16> {
    // Windows environment blocks must be sorted case-insensitively by variable name.
    let mut map: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        let key_upper = k.to_string_lossy().to_uppercase();
        if !key_upper.is_empty() {
            map.insert(key_upper, (k, v));
        }
    }
    if let Some(deletions) = env_to_delete {
        for key in deletions {
            map.remove(&key.to_uppercase());
        }
    }
    map.insert(
        "TERM".to_string(),
        (OsString::from("TERM"), OsString::from("xterm-256color")),
    );
    map.insert(
        "COLORTERM".to_string(),
        (OsString::from("COLORTERM"), OsString::from("truecolor")),
    );
    if let Some(extra) = extra_env {
        for (k, v) in extra {
            if !k.is_empty() && !k.contains('=') && !k.contains('\0') && !v.contains('\0') {
                map.insert(k.to_uppercase(), (OsString::from(k), OsString::from(v)));
            }
        }
    }
    let mut block: Vec<u16> = Vec::with_capacity(2048);
    for (_, (k, v)) in map {
        block.extend(k.encode_wide());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

pub struct SpawnedWinConPty {
    pub master: WinConPtyMaster,
    pub reader: Box<dyn Read + Send>,
    pub writer: Box<dyn Write + Send>,
    pub child: WinConPtyChild,
    pub killer: Box<dyn ChildKiller + Send + Sync>,
    pub pid: u32,
}

pub fn spawn_win_conpty(
    cols: u16,
    rows: u16,
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    env_to_delete: Option<&[String]>,
    extra_env: Option<&std::collections::HashMap<String, String>>,
) -> Result<SpawnedWinConPty, String> {
    let api = conpty_api()?;
    let mut in_read: Handle = core::ptr::null_mut();
    let mut in_write: Handle = core::ptr::null_mut();
    let mut out_read: Handle = core::ptr::null_mut();
    let mut out_write: Handle = core::ptr::null_mut();

    let pipe_sa = PipeSecurityAttributes {
        n_length: core::mem::size_of::<PipeSecurityAttributes>() as u32,
        lp_security_descriptor: core::ptr::null_mut(),
        b_inherit_handle: 1,
    };

    // Bundled conpty.dll spawns OpenConsole.exe with inherited in_read/out_write handles,
    // while host-owned in_write/out_read handles must clear HANDLE_FLAG_INHERIT.
    // SAFETY: Creates pipe pairs and strips HANDLE_FLAG_INHERIT from host-side endpoints.
    unsafe {
        if CreatePipe(&mut in_read, &mut in_write, &pipe_sa, 0) == 0 {
            return Err(format!("CreatePipe(in) failed: {}", io::Error::last_os_error()));
        }
        let _ = SetHandleInformation(in_write, HANDLE_FLAG_INHERIT, 0);
        if CreatePipe(&mut out_read, &mut out_write, &pipe_sa, 0) == 0 {
            let err = io::Error::last_os_error();
            let _ = CloseHandle(in_read);
            let _ = CloseHandle(in_write);
            return Err(format!("CreatePipe(out) failed: {err}"));
        }
        let _ = SetHandleInformation(out_read, HANDLE_FLAG_INHERIT, 0);
    }

    let size = Coord {
        x: cols.min(i16::MAX as u16) as i16,
        y: rows.min(i16::MAX as u16) as i16,
    };
    let mut hpc: HPcon = core::ptr::null_mut();
    // Pass dwFlags = 0 (matching Node's node-pty oracle: no INHERIT_CURSOR, no RESIZE_QUIRK).
    // SAFETY: Passes valid pipe handles to CreatePseudoConsole / ConptyCreatePseudoConsole.
    let hr = unsafe { (api.create)(size, in_read, out_write, 0, &mut hpc) };
    if hr < 0 || hpc.is_null() {
        // SAFETY: Cleans up pipe handles when pseudo-console creation fails.
        unsafe {
            let _ = CloseHandle(in_read);
            let _ = CloseHandle(in_write);
            let _ = CloseHandle(out_read);
            let _ = CloseHandle(out_write);
        }
        return Err(format!(
            "CreatePseudoConsole failed: HRESULT 0x{:08X}",
            hr as u32
        ));
    }
    let master = WinConPtyMaster { hpc, api };

    let mut attr_size: usize = 0;
    // SAFETY: Queries required byte size for a 1-attribute PROC_THREAD_ATTRIBUTE_LIST.
    unsafe {
        let _ = InitializeProcThreadAttributeList(core::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_aligned = vec![0u64; attr_size.max(64).div_ceil(8)];
    // SAFETY: Initializes 8-byte-aligned PROC_THREAD_ATTRIBUTE_LIST with HPCON attribute and cleans up before drop.
    let init_ok = unsafe {
        InitializeProcThreadAttributeList(attr_aligned.as_mut_ptr().cast(), 1, 0, &mut attr_size)
            != 0
            && UpdateProcThreadAttribute(
                attr_aligned.as_mut_ptr().cast(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                master.hpc,
                core::mem::size_of::<HPcon>(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ) != 0
    };
    if !init_ok {
        let err = io::Error::last_os_error();
        // SAFETY: Closes unowned pipe handles on early error.
        unsafe {
            let _ = CloseHandle(in_read);
            let _ = CloseHandle(in_write);
            let _ = CloseHandle(out_read);
            let _ = CloseHandle(out_write);
        }
        return Err(format!("UpdateProcThreadAttribute(PSEUDOCONSOLE) failed: {err}"));
    }

    let cmdline_str = build_windows_command_line(program, args, env_to_delete, extra_env);
    let mut cmdline_wide = to_wide_nul_os(OsStr::new(&cmdline_str));
    let env_block = build_unicode_env_block(env_to_delete, extra_env);
    let cwd_wide = cwd
        .filter(|s| !s.is_empty())
        .map(|s| to_wide_nul_os(OsStr::new(s)));

    // SAFETY: Zero-initialized StartupInfoExW with STARTF_USESTDHANDLES + null std handles (per conpty.cc:497-500).
    let mut si_ex: StartupInfoExW = unsafe { core::mem::zeroed() };
    si_ex.startup_info.cb = core::mem::size_of::<StartupInfoExW>() as u32;
    si_ex.startup_info.dw_flags = STARTF_USESTDHANDLES;
    si_ex.lp_attribute_list = attr_aligned.as_mut_ptr().cast();

    let mut pi = ProcessInformation {
        h_process: core::ptr::null_mut(),
        h_thread: core::ptr::null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };

    // SAFETY: Spawns child suspended inside the pseudo-console with bInheritHandles = FALSE.
    let created = unsafe {
        CreateProcessW(
            core::ptr::null(),
            cmdline_wide.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            env_block.as_ptr().cast(),
            cwd_wide.as_ref().map_or(core::ptr::null(), |v| v.as_ptr()),
            &si_ex.startup_info,
            &mut pi,
        )
    };
    // SAFETY: Attribute list is no longer needed once CreateProcessW returns.
    unsafe {
        DeleteProcThreadAttributeList(attr_aligned.as_mut_ptr().cast());
        let _ = CloseHandle(in_read);
        let _ = CloseHandle(out_write);
    }

    if created == 0 {
        let err = io::Error::last_os_error();
        // SAFETY: Closes host-side pipe ends on spawn failure.
        unsafe {
            let _ = CloseHandle(in_write);
            let _ = CloseHandle(out_read);
        }
        return Err(format!("CreateProcessW({program}) failed: {err}"));
    }

    let prog_base = program
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    // Omit BREAKAWAY_OK for MSYS/Cygwin shells (`bash.exe`/`sh.exe`) whose runtime auto-breaks children out of the Job Object.
    let allow_breakaway = !matches!(prog_base.as_str(), "bash.exe" | "bash" | "sh.exe" | "sh");

    // Assign suspended child to a Job Object (without KILL_ON_JOB_CLOSE so clean shell exit
    // preserves intentional background processes, while explicit kill() terminates the full tree).
    // SAFETY: Creates Job Object, assigns pi.hProcess, duplicates process handle for killer, and resumes thread.
    let (job_handle, proc_dup) = unsafe {
        let mut h_job = CreateJobObjectW(core::ptr::null(), core::ptr::null());
        if !h_job.is_null() {
            let mut limits = JobObjectExtendedLimitInformation::default();
            if allow_breakaway {
                limits.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
            }
            if SetInformationJobObject(
                h_job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                core::ptr::from_ref(&limits).cast(),
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            ) == 0
                || AssignProcessToJobObject(h_job, pi.h_process) == 0
            {
                let _ = CloseHandle(h_job);
                h_job = core::ptr::null_mut();
            }
        }
        let mut dup: Handle = core::ptr::null_mut();
        let _ = DuplicateHandle(
            GetCurrentProcess(),
            pi.h_process,
            GetCurrentProcess(),
            &mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        );
        if ResumeThread(pi.h_thread) == u32::MAX {
            let err = io::Error::last_os_error();
            if !h_job.is_null() {
                let _ = CloseHandle(h_job);
            }
            if !dup.is_null() {
                let _ = CloseHandle(dup);
            }
            let _ = TerminateProcess(pi.h_process, 1);
            let _ = CloseHandle(pi.h_process);
            let _ = CloseHandle(pi.h_thread);
            let _ = CloseHandle(in_write);
            let _ = CloseHandle(out_read);
            return Err(format!("ResumeThread failed: {err}"));
        }
        let _ = CloseHandle(pi.h_thread);
        if let Some(release_fn) = api.release {
            let _ = release_fn(master.hpc);
        }
        (h_job, dup)
    };

    // SAFETY: Transfers exclusive ownership of host-side pipe HANDLEs to std::fs::File.
    let (reader_file, writer_file) = unsafe {
        (
            File::from_raw_handle(out_read.cast()),
            File::from_raw_handle(in_write.cast()),
        )
    };

    let killer = WinConPtyKiller {
        shared: Arc::new(Mutex::new(SharedKillHandles {
            job_handle,
            proc_dup_handle: proc_dup,
        })),
    };

    Ok(SpawnedWinConPty {
        master,
        reader: Box::new(reader_file),
        writer: Box::new(writer_file),
        child: WinConPtyChild {
            proc_handle: pi.h_process,
        },
        killer: Box::new(killer),
        pid: pi.dw_process_id,
    })
}
