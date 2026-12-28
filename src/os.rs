//! What differs between Windows and the other systems. The rest of AVT only calls these functions.
use std::io::Result as Io;
use std::path::{Component, Path, PathBuf};

pub use imp::{NAME_REQUIRED, cpu, disk_usage, file_id, hide_typing, is_admin, owner_only, private_dir, threads};
pub const WIN: bool = cfg!(windows);
pub const MAC: bool = cfg!(target_os = "macos");
/// The error number for a connection that nobody answers
pub const REFUSED: i32 = if WIN { 10061 } else { imp::REFUSED };

pub fn hostname() -> String {
    sysinfo::System::host_name().unwrap_or_default()
}
/// The real path. Windows adds \\?\ in front, which does not belong in messages or settings.
pub fn real(p: &Path) -> Io<PathBuf> {
    let r = p.canonicalize()?;
    Ok(match r.to_str().and_then(|s| s.strip_prefix(r"\\?\")).filter(|s| WIN && s.as_bytes().get(1) == Some(&b':')) {
        Some(s) => s.into(),
        None => r,
    })
}
/// A relative path with / between the parts on every system, so that saved lists and backups can move between systems
pub fn slashes(p: &Path) -> String {
    let parts = p.components().filter(|c| !matches!(c, Component::CurDir));
    parts.map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/")
}
/// Windows opens a device, not a file, for names like con.txt.
pub fn is_device(name: &str) -> bool {
    WIN && crate::rx!(i r"\A(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³])\s*([.:]|\z)").is_match(name)
}
/// What a program printed, as text
pub fn printed(b: &[u8]) -> String {
    if WIN { imp::decode(b).replace("\r\n", "\n") } else { imp::decode(b) }
}
pub fn open_in_browser(url: &str) {
    let cmd: &[&str] = if WIN { &["rundll32", "url.dll,FileProtocolHandler"] } else if MAC { &["open"] } else { &["xdg-open"] };
    let _ = std::process::Command::new(cmd[0]).args(&cmd[1..]).arg(url).status();
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    pub const NAME_REQUIRED: i32 = libc::NI_NAMEREQD;
    pub const REFUSED: i32 = libc::ECONNREFUSED;

    pub fn is_admin() -> bool {
        unsafe { libc::geteuid() == 0 }
    }
    /// chmod 600
    pub fn owner_only(p: &Path) {
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    pub fn private_dir(p: &Path) -> Io<()> {
        std::fs::DirBuilder::new().mode(0o700).create(p)
    }
    /// Stays the same when a file is renamed, so that AVT notices when a log file is replaced by a new one
    pub fn file_id(p: &Path) -> Io<String> {
        std::fs::metadata(p).map(|m| format!("{}:{}", m.dev(), m.ino()))
    }
    /// total, used and free bytes of the disk a path is on (shutil.disk_usage)
    pub fn disk_usage(p: &Path) -> Io<(u64, u64, u64)> {
        let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap_or_default();
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let u = s.f_frsize as u64;
        Ok((s.f_blocks as u64 * u, (s.f_blocks as u64 - s.f_bfree as u64) * u, s.f_bavail as u64 * u))
    }
    /// Percent of the processor in use since the last call
    pub fn cpu(sys: &mut sysinfo::System) -> f64 {
        sys.refresh_cpu_usage();
        sys.global_cpu_usage() as f64
    }
    pub fn decode(b: &[u8]) -> String {
        String::from_utf8_lossy(b).into_owned()
    }
    /// Runs f while the terminal does not show what is typed. The bool says whether that worked.
    pub fn hide_typing<X>(f: impl FnOnce() -> X) -> (X, bool) {
        // SAFETY: plain termios calls on standard input; the old settings are put back below
        let old = unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            (libc::tcgetattr(0, &mut t) == 0).then(|| {
                let mut quiet = t;
                quiet.c_lflag &= !libc::ECHO;
                libc::tcsetattr(0, libc::TCSAFLUSH, &quiet);
                t
            })
        };
        let r = f();
        if let Some(t) = old {
            unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &t) };
        }
        (r, old.is_some())
    }
    pub fn threads() -> i64 {
        #[cfg(target_os = "macos")]
        unsafe {
            let mut t: libc::proc_taskinfo = std::mem::zeroed();
            let n = size_of::<libc::proc_taskinfo>() as i32;
            if libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDTASKINFO, 0, &mut t as *mut _ as *mut libc::c_void, n) == n {
                return t.pti_threadnum as i64;
            }
        }
        let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        st.lines().find_map(|l| l.strip_prefix("Threads:")).and_then(|v| v.trim().parse().ok()).unwrap_or(1)
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Globalization::{CP_OEMCP, MultiByteToWideChar};
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetDiskFreeSpaceExW, GetFileInformationByHandle};
    use windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
    use windows_sys::Win32::System::Threading::GetSystemTimes;
    use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

    pub const NAME_REQUIRED: i32 = 4; // NI_NAMEREQD
    pub const REFUSED: i32 = 10061; // WSAECONNREFUSED

    fn done(good: i32) -> Io<()> {
        if good != 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }
    pub fn is_admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }
    /// Only this user, administrators and Windows itself may read the file, wherever AVT's folder is.
    pub fn owner_only(p: &Path) {
        let var = |k| std::env::var(k).unwrap_or_default();
        let me = format!("{}\\{}:F", var("USERDOMAIN"), var("USERNAME"));
        crate::plus::run(&["icacls", &p.to_string_lossy(), "/inheritance:r", "/grant:r", &me, "*S-1-5-18:F", "*S-1-5-32-544:F"], 10.0);
    }
    /// The temporary folder already belongs to this user only.
    pub fn private_dir(p: &Path) -> Io<()> {
        std::fs::create_dir(p)
    }
    pub fn file_id(p: &Path) -> Io<String> {
        let (f, mut i) = (std::fs::File::open(p)?, BY_HANDLE_FILE_INFORMATION::default());
        done(unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut i) })?;
        Ok(format!("{}:{}", i.dwVolumeSerialNumber, (i.nFileIndexHigh as u64) << 32 | i.nFileIndexLow as u64))
    }
    pub fn disk_usage(p: &Path) -> Io<(u64, u64, u64)> {
        let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
        let (mut mine, mut total, mut free) = (0, 0, 0);
        done(unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut mine, &mut total, &mut free) })?;
        Ok((total, total - free, mine))
    }
    /// Percent of the processor in use since the last call. sysinfo needs the performance counters, which can be damaged or off.
    pub fn cpu(_: &mut sysinfo::System) -> f64 {
        static LAST: std::sync::Mutex<(u64, u64)> = std::sync::Mutex::new((0, 0));
        let (mut idle, mut kernel, mut user) = Default::default();
        if unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) } == 0 {
            return 0.0;
        }
        let n = |t: FILETIME| (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64;
        let (idle, all) = (n(idle), n(kernel) + n(user)); // Windows counts idle time as kernel time too
        let (idle0, all0) = std::mem::replace(&mut *LAST.lock().unwrap(), (idle, all));
        let part = idle.saturating_sub(idle0) as f64 / all.saturating_sub(all0).max(1) as f64;
        (100.0 * (1.0 - part)).clamp(0.0, 100.0)
    }
    /// Windows' own programs print in the old code page of the console, not in UTF-8.
    pub fn decode(b: &[u8]) -> String {
        if let Ok(s) = std::str::from_utf8(b) {
            return s.into();
        }
        let mut w = vec![0u16; b.len()]; // never more characters than bytes
        let n = unsafe { MultiByteToWideChar(CP_OEMCP, 0, b.as_ptr(), b.len() as i32, w.as_mut_ptr(), w.len() as i32) };
        if n > 0 { String::from_utf16_lossy(&w[..n as usize]) } else { String::from_utf8_lossy(b).into_owned() }
    }
    pub fn hide_typing<X>(f: impl FnOnce() -> X) -> (X, bool) {
        let (h, mut old) = (unsafe { GetStdHandle(STD_INPUT_HANDLE) }, 0);
        let hidden = unsafe { GetConsoleMode(h, &mut old) != 0 && SetConsoleMode(h, old & !ENABLE_ECHO_INPUT) != 0 };
        let r = f();
        if hidden {
            unsafe { SetConsoleMode(h, old) };
        }
        (r, hidden)
    }
    pub fn threads() -> i64 {
        let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        // SAFETY: the list of processes is closed again below
        unsafe {
            let list = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if list == INVALID_HANDLE_VALUE {
                return 1;
            }
            let mut more = Process32FirstW(list, &mut e) != 0;
            while more && e.th32ProcessID != std::process::id() {
                more = Process32NextW(list, &mut e) != 0;
            }
            CloseHandle(list);
            if more { e.cntThreads as i64 } else { 1 }
        }
    }
}
