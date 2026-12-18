use anyhow::{anyhow, Result};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const EMBEDDED_WINDIVERT_DLL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_windivert_dll.bin"));
const EMBEDDED_WINDIVERT_SYS: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_windivert_sys.bin"));

const WINDIVERT_ZIP_URLS: &[&str] = &[
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
    "https://www.reqrypt.org/download/WinDivert-2.2.2-A.zip",
];

pub const WINDIVERT_LAYER_NETWORK: i32 = 0;
pub const WINDIVERT_LAYER_FLOW: i32 = 2;

pub const WINDIVERT_EVENT_FLOW_ESTABLISHED: u8 = 1;
pub const WINDIVERT_EVENT_FLOW_DELETED: u8 = 2;

pub const WINDIVERT_FLAG_SNIFF: u64 = 1;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 4;

pub const WINDIVERT_SHUTDOWN_BOTH: i32 = 3;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct WinDivertDataNetwork {
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct WinDivertDataFlow {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union WinDivertAddressData {
    pub network: WinDivertDataNetwork,
    pub flow: WinDivertDataFlow,
    pub reserved: [u8; 64],
}

impl Default for WinDivertAddressData {
    fn default() -> Self {
        Self { reserved: [0u8; 64] }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub data: WinDivertAddressData,
}

impl WinDivertAddress {
    #[inline]
    pub fn event(&self) -> u8 {
        ((self.flags >> 8) & 0xFF) as u8
    }

    #[inline]
    #[allow(dead_code)]
    pub fn outbound(&self) -> bool {
        (self.flags & (1 << 17)) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.flags |= 1 << 17;
        } else {
            self.flags &= !(1 << 17);
        }
    }

    #[inline]
    pub fn set_impostor(&mut self, impostor: bool) {
        if impostor {
            self.flags |= 1 << 19;
        } else {
            self.flags &= !(1 << 19);
        }
    }

    #[inline]
    pub fn network(&self) -> WinDivertDataNetwork {
        unsafe { self.data.network }
    }

    #[inline]
    pub fn set_network(&mut self, if_idx: u32, sub_if_idx: u32) {
        self.data.network = WinDivertDataNetwork {
            if_idx,
            sub_if_idx,
        };
    }

    #[inline]
    pub fn flow(&self) -> WinDivertDataFlow {
        unsafe { self.data.flow }
    }
}

fn expected_windivert_arch() -> (u16, &'static str, &'static str) {
    if cfg!(target_arch = "x86") {
        (0x014c, "x86", "WinDivert32.sys")
    } else if cfg!(target_arch = "aarch64") {
        (0xAA64, "arm64", "WinDivert64.sys")
    } else {
        (0x8664, "x64", "WinDivert64.sys")
    }
}

fn validate_windivert_pe_bytes(bytes: &[u8], min_size: usize) -> Result<()> {
    if bytes.len() < min_size {
        return Err(anyhow!(
            "file too small ({} bytes; expected >= {} bytes)",
            bytes.len(),
            min_size
        ));
    }
    if &bytes[0..2] != b"MZ" {
        return Err(anyhow!("invalid PE header (missing MZ signature)"));
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 6 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(anyhow!("invalid PE signature"));
    }
    let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
    let (expected_machine, arch_label, _) = expected_windivert_arch();
    if machine != expected_machine {
        return Err(anyhow!(
            "CPU architecture mismatch (machine=0x{machine:04X}, expected {arch_label} 0x{expected_machine:04X})"
        ));
    }
    Ok(())
}

fn validate_windivert_pair(dll_path: &Path, sys_path: &Path) -> Result<()> {
    let dll_b =
        std::fs::read(dll_path).map_err(|e| anyhow!("cannot read {}: {e}", dll_path.display()))?;
    validate_windivert_pe_bytes(&dll_b, 16_384)?;
    let sys_b =
        std::fs::read(sys_path).map_err(|e| anyhow!("cannot read {}: {e}", sys_path.display()))?;
    validate_windivert_pe_bytes(&sys_b, 8_192)?;
    Ok(())
}

fn normalize_win_path(path: &Path) -> PathBuf {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else if let Ok(cwd) = std::env::current_dir() {
            cwd.join(path)
        } else {
            path.to_path_buf()
        }
    });
    let s = abs.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        abs
    }
}

fn collect_windivert_dirs() -> (Vec<PathBuf>, Vec<PathBuf>) {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));

    let local_appdata_dir = std::env::var_os("LOCALAPPDATA")
        .map(|v| PathBuf::from(v).join("Vortex-RS").join("windivert"))
        .or_else(|| {
            directories::ProjectDirs::from("io", "vortex-rs", "VortexRS")
                .map(|p| p.data_local_dir().join("windivert"))
        })
        .unwrap_or_else(|| exe_dir.join("windivert"));

    let temp_dir = std::env::temp_dir().join("Vortex-RS").join("windivert");

    let mut search_dirs = Vec::new();
    let push_unique = |list: &mut Vec<PathBuf>, p: PathBuf| {
        if !list.iter().any(|x| x == &p) {
            list.push(p);
        }
    };

    push_unique(&mut search_dirs, exe_dir.clone());
    push_unique(&mut search_dirs, exe_dir.join("windivert"));
    push_unique(&mut search_dirs, exe_dir.join("bin"));
    if let Ok(cwd) = std::env::current_dir() {
        push_unique(&mut search_dirs, cwd.clone());
        push_unique(&mut search_dirs, cwd.join("windivert"));
    }
    push_unique(&mut search_dirs, local_appdata_dir.clone());
    push_unique(&mut search_dirs, temp_dir.clone());

    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    push_unique(&mut search_dirs, sys_root.join("System32"));

    let writable_dirs = vec![exe_dir, local_appdata_dir, temp_dir];
    (search_dirs, writable_dirs)
}

fn write_windivert_pair_to_best_dir(
    writable_dirs: &[PathBuf],
    dll_bytes: &[u8],
    sys_bytes: &[u8],
    sys_name: &str,
) -> Result<PathBuf> {
    let mut last_err = anyhow!("No writable directory found for WinDivert");
    for dir in writable_dirs {
        let _ = std::fs::create_dir_all(dir);
        let dll_p = dir.join("WinDivert.dll");
        let sys_p = dir.join(sys_name);
        match (
            std::fs::write(&dll_p, dll_bytes),
            std::fs::write(&sys_p, sys_bytes),
        ) {
            (Ok(()), Ok(())) => return Ok(normalize_win_path(&dll_p)),
            (Err(e), _) | (_, Err(e)) => {
                last_err = anyhow!("cannot write to {}: {e}", dir.display());
            }
        }
    }
    Err(last_err)
}

/// Ensures paired `WinDivert.dll` and `WinDivert64.sys` (`WinDivert32.sys` on x86) are available
/// beside `vortex-rs.exe`, in `%LOCALAPPDATA%\Vortex-RS\windivert`, or in `%TEMP%\Vortex-RS\windivert`.
/// Automatically extracts embedded portable bytes or downloads the official signed WinDivert 2.2.2 release.
pub async fn ensure_windivert_files() -> Result<PathBuf> {
    let (_, arch_sub, sys_name) = expected_windivert_arch();
    let (search_dirs, writable_dirs) = collect_windivert_dirs();
    let mut rejected = Vec::new();

    for dir in &search_dirs {
        let dll_p = dir.join("WinDivert.dll");
        let sys_p = dir.join(sys_name);
        if dll_p.is_file() && sys_p.is_file() {
            match validate_windivert_pair(&dll_p, &sys_p) {
                Ok(()) => return Ok(normalize_win_path(&dll_p)),
                Err(e) => rejected.push(format!("{} ({e})", dir.display())),
            }
        }
    }

    if !EMBEDDED_WINDIVERT_DLL.is_empty()
        && !EMBEDDED_WINDIVERT_SYS.is_empty()
        && validate_windivert_pe_bytes(EMBEDDED_WINDIVERT_DLL, 16_384).is_ok()
        && validate_windivert_pe_bytes(EMBEDDED_WINDIVERT_SYS, 8_192).is_ok()
    {
        if let Ok(path) = write_windivert_pair_to_best_dir(
            &writable_dirs,
            EMBEDDED_WINDIVERT_DLL,
            EMBEDDED_WINDIVERT_SYS,
            sys_name,
        ) {
            return Ok(path);
        }
    }

    let download_res: Result<(Vec<u8>, Vec<u8>)> = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(22))
            .user_agent("Vortex-RS/1.0")
            .build()?;

        let mut last_dl_err = anyhow!("WinDivert archive download failed");
        let mut archive_bytes_opt = None;
        for url in WINDIVERT_ZIP_URLS {
            match client.get(*url).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok_resp) => match ok_resp.bytes().await {
                        Ok(b) if !b.is_empty() => {
                            archive_bytes_opt = Some(b.to_vec());
                            break;
                        }
                        Ok(_) => last_dl_err = anyhow!("Empty WinDivert zip from {url}"),
                        Err(e) => last_dl_err = anyhow!("{e}"),
                    },
                    Err(e) => last_dl_err = anyhow!("{e}"),
                },
                Err(e) => last_dl_err = anyhow!("{e}"),
            }
        }
        let archive_bytes = archive_bytes_opt.ok_or(last_dl_err)?;

        let cursor = std::io::Cursor::new(archive_bytes);
        let mut archive = zip::ZipArchive::new(cursor)?;
        let dll_suffix = format!("/{arch_sub}/windivert.dll");
        let sys_suffix = format!("/{arch_sub}/{}", sys_name.to_ascii_lowercase());
        let mut dll_idx = None;
        let mut sys_idx = None;

        for i in 0..archive.len() {
            if let Ok(entry) = archive.by_index(i) {
                let name = entry.name().replace('\\', "/").to_ascii_lowercase();
                if name.ends_with(&dll_suffix) || name == format!("{arch_sub}/windivert.dll") {
                    dll_idx = Some(i);
                } else if name.ends_with(&sys_suffix)
                    || name == format!("{arch_sub}/{}", sys_name.to_ascii_lowercase())
                {
                    sys_idx = Some(i);
                }
            }
        }

        let d_i = dll_idx.ok_or_else(|| anyhow!("WinDivert.dll ({arch_sub}) missing in zip"))?;
        let s_i = sys_idx.ok_or_else(|| anyhow!("{sys_name} ({arch_sub}) missing in zip"))?;

        let mut dll_bytes = Vec::new();
        {
            let mut f = archive.by_index(d_i)?;
            f.read_to_end(&mut dll_bytes)?;
        }
        let mut sys_bytes = Vec::new();
        {
            let mut f = archive.by_index(s_i)?;
            f.read_to_end(&mut sys_bytes)?;
        }

        validate_windivert_pe_bytes(&dll_bytes, 16_384)?;
        validate_windivert_pe_bytes(&sys_bytes, 8_192)?;
        Ok((dll_bytes, sys_bytes))
    }
    .await;

    match download_res {
        Ok((dll_b, sys_b)) => {
            write_windivert_pair_to_best_dir(&writable_dirs, &dll_b, &sys_b, sys_name)
        }
        Err(dl_err) => {
            let searched: String = search_dirs
                .iter()
                .take(5)
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join("; ");
            let rejected_note = if rejected.is_empty() {
                String::new()
            } else {
                format!(" | Rejected: {}", rejected.join("; "))
            };
            Err(anyhow!(
                "WinDivert.dll + {sys_name} ({arch_sub}) not found in [{searched}]{rejected_note} and auto-download failed ({dl_err}). Copy WinDivert.dll and {sys_name} beside vortex-rs.exe or switch to Local Proxy Only (127.0.0.1:10808)."
            ))
        }
    }
}

#[cfg(target_os = "windows")]
fn describe_windivert_win32_error(code: u32) -> &'static str {
    match code {
        2 => "ERROR_FILE_NOT_FOUND (WinDivert64.sys is missing next to WinDivert.dll or was quarantined by Antivirus)",
        5 => "ERROR_ACCESS_DENIED (Run Vortex-RS as Administrator or allow WinDivert64.sys in Antivirus/Defender)",
        87 => "ERROR_INVALID_PARAMETER (Invalid WinDivert filter or handle parameters)",
        126 => "ERROR_MOD_NOT_FOUND (WinDivert.dll or a dependency is missing)",
        193 => "ERROR_BAD_EXE_FORMAT (WinDivert 32-bit vs 64-bit architecture mismatch)",
        577 => "ERROR_INVALID_IMAGE_HASH (Driver signature/HVCI blocked WinDivert64.sys)",
        1058 => "ERROR_SERVICE_DISABLED (WinDivert driver service is disabled in Windows)",
        1060 => "ERROR_SERVICE_DOES_NOT_EXIST (WinDivert service could not register)",
        1275 => "ERROR_DRIVER_BLOCKED (Windows Kernel Security/HVCI or Antivirus blocked WinDivert64.sys)",
        _ => "WinDivert driver / Win32 error",
    }
}

#[cfg(target_os = "windows")]
pub struct WinDivertLibrary {
    hmod: *mut std::ffi::c_void,
    fn_open: unsafe extern "system" fn(*const i8, i32, i16, u64) -> *mut std::ffi::c_void,
    fn_recv: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *mut std::ffi::c_void,
        u32,
        *mut u32,
        *mut WinDivertAddress,
    ) -> i32,
    fn_send: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        *const std::ffi::c_void,
        u32,
        *mut u32,
        *const WinDivertAddress,
    ) -> i32,
    fn_shutdown: unsafe extern "system" fn(*mut std::ffi::c_void, i32) -> i32,
    fn_close: unsafe extern "system" fn(*mut std::ffi::c_void) -> i32,
    fn_calc_checksums: unsafe extern "system" fn(
        *mut std::ffi::c_void,
        u32,
        *mut WinDivertAddress,
        u64,
    ) -> i32,
}

#[cfg(target_os = "windows")]
unsafe impl Send for WinDivertLibrary {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WinDivertLibrary {}

#[cfg(target_os = "windows")]
impl Drop for WinDivertLibrary {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        unsafe {
            if !self.hmod.is_null() {
                FreeLibrary(self.hmod);
            }
        }
    }
}

#[cfg(target_os = "windows")]
impl WinDivertLibrary {
    pub fn load(dll_path: &Path) -> Result<Arc<Self>> {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError};
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        if !crate::wintun_drv::is_running_as_admin() {
            return Err(anyhow!(
                "Administrator privileges are required for WinDivert Per-App Split Tunnel — run Vortex-RS as Administrator or switch to Local Proxy Only (127.0.0.1:10808)"
            ));
        }

        let (_, _, sys_name) = expected_windivert_arch();
        let abs_dll = normalize_win_path(dll_path);
        let sys_path = abs_dll
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(sys_name);
        validate_windivert_pair(&abs_dll, &sys_path)?;

        type FnOpen = unsafe extern "system" fn(*const i8, i32, i16, u64) -> *mut c_void;
        type FnRecv = unsafe extern "system" fn(
            *mut c_void,
            *mut c_void,
            u32,
            *mut u32,
            *mut WinDivertAddress,
        ) -> i32;
        type FnSend = unsafe extern "system" fn(
            *mut c_void,
            *const c_void,
            u32,
            *mut u32,
            *const WinDivertAddress,
        ) -> i32;
        type FnShutdown = unsafe extern "system" fn(*mut c_void, i32) -> i32;
        type FnClose = unsafe extern "system" fn(*mut c_void) -> i32;
        type FnCalcChecksums =
            unsafe extern "system" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

        let wide: Vec<u16> = abs_dll
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let hmod = LoadLibraryW(wide.as_ptr());
            if hmod.is_null() {
                let code = GetLastError();
                return Err(anyhow!(
                    "Failed to load WinDivert.dll from {} (Win32 error {code}: {})",
                    abs_dll.display(),
                    describe_windivert_win32_error(code)
                ));
            }

            macro_rules! load_sym {
                ($name:literal, $ty:ty) => {{
                    match GetProcAddress(hmod, concat!($name, "\0").as_ptr()) {
                        Some(p) => std::mem::transmute::<_, $ty>(p),
                        None => {
                            FreeLibrary(hmod);
                            return Err(anyhow!(
                                "Missing export '{}' in {} (WinDivert 2.2+ required)",
                                $name,
                                abs_dll.display()
                            ));
                        }
                    }
                }};
            }

            let fn_open = load_sym!("WinDivertOpen", FnOpen);
            let fn_recv = load_sym!("WinDivertRecv", FnRecv);
            let fn_send = load_sym!("WinDivertSend", FnSend);
            let fn_shutdown = load_sym!("WinDivertShutdown", FnShutdown);
            let fn_close = load_sym!("WinDivertClose", FnClose);
            let fn_calc_checksums = load_sym!("WinDivertHelperCalcChecksums", FnCalcChecksums);

            Ok(Arc::new(Self {
                hmod,
                fn_open,
                fn_recv,
                fn_send,
                fn_shutdown,
                fn_close,
                fn_calc_checksums,
            }))
        }
    }
}

#[cfg(target_os = "windows")]
pub struct WinDivertHandle {
    lib: Arc<WinDivertLibrary>,
    handle: *mut std::ffi::c_void,
}

#[cfg(target_os = "windows")]
unsafe impl Send for WinDivertHandle {}
#[cfg(target_os = "windows")]
unsafe impl Sync for WinDivertHandle {}

#[cfg(target_os = "windows")]
impl WinDivertHandle {
    pub fn open(
        lib: &Arc<WinDivertLibrary>,
        filter: &str,
        layer: i32,
        priority: i16,
        flags: u64,
    ) -> Result<Arc<Self>> {
        use std::ffi::CString;
        use windows_sys::Win32::Foundation::GetLastError;

        let c_filter = CString::new(filter).map_err(|_| anyhow!("Invalid WinDivert filter"))?;
        let invalid = (-1isize) as *mut std::ffi::c_void;
        unsafe {
            let handle = (lib.fn_open)(c_filter.as_ptr(), layer, priority, flags);
            if handle.is_null() || handle == invalid {
                let code = GetLastError();
                return Err(anyhow!(
                    "WinDivertOpen failed (layer={layer}, Win32 error {code}: {})",
                    describe_windivert_win32_error(code)
                ));
            }
            Ok(Arc::new(Self {
                lib: lib.clone(),
                handle,
            }))
        }
    }

    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, WinDivertAddress)> {
        use windows_sys::Win32::Foundation::GetLastError;
        let mut recv_len: u32 = 0;
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            (self.lib.fn_recv)(
                self.handle,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(anyhow!("WinDivertRecv ended (Win32 error {code})"));
        }
        Ok((recv_len as usize, addr))
    }

    pub fn recv_event(&self) -> Result<WinDivertAddress> {
        use windows_sys::Win32::Foundation::GetLastError;
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            (self.lib.fn_recv)(
                self.handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut addr,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(anyhow!("WinDivertRecv(event) ended (Win32 error {code})"));
        }
        Ok(addr)
    }

    pub fn send(&self, pkt: &[u8], addr: &WinDivertAddress) -> Result<usize> {
        use windows_sys::Win32::Foundation::GetLastError;
        let mut sent_len: u32 = 0;
        let ok = unsafe {
            (self.lib.fn_send)(
                self.handle,
                pkt.as_ptr() as *const std::ffi::c_void,
                pkt.len() as u32,
                &mut sent_len,
                addr,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(anyhow!("WinDivertSend failed (Win32 error {code})"));
        }
        Ok(sent_len as usize)
    }

    pub fn calc_checksums(&self, pkt: &mut [u8], addr: &mut WinDivertAddress) {
        unsafe {
            let _ = (self.lib.fn_calc_checksums)(
                pkt.as_mut_ptr() as *mut std::ffi::c_void,
                pkt.len() as u32,
                addr,
                0,
            );
        }
    }

    pub fn shutdown(&self) {
        unsafe {
            let _ = (self.lib.fn_shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        let invalid = (-1isize) as *mut std::ffi::c_void;
        if !self.handle.is_null() && self.handle != invalid {
            unsafe {
                let _ = (self.lib.fn_shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
                let _ = (self.lib.fn_close)(self.handle);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub struct WinDivertLibrary;

#[cfg(not(target_os = "windows"))]
impl WinDivertLibrary {
    pub fn load(_dll_path: &Path) -> Result<Arc<Self>> {
        Err(anyhow!("WinDivert is only available on Windows"))
    }
}

#[cfg(not(target_os = "windows"))]
pub struct WinDivertHandle;

#[cfg(not(target_os = "windows"))]
impl WinDivertHandle {
    pub fn open(
        _lib: &Arc<WinDivertLibrary>,
        _filter: &str,
        _layer: i32,
        _priority: i16,
        _flags: u64,
    ) -> Result<Arc<Self>> {
        Err(anyhow!("WinDivert is only available on Windows"))
    }
    pub fn recv(&self, _buf: &mut [u8]) -> Result<(usize, WinDivertAddress)> {
        Err(anyhow!("WinDivert is only available on Windows"))
    }
    pub fn recv_event(&self) -> Result<WinDivertAddress> {
        Err(anyhow!("WinDivert is only available on Windows"))
    }
    pub fn send(&self, _pkt: &[u8], _addr: &WinDivertAddress) -> Result<usize> {
        Err(anyhow!("WinDivert is only available on Windows"))
    }
    #[allow(dead_code)]
    pub fn calc_checksums(&self, _pkt: &mut [u8], _addr: &mut WinDivertAddress) {}
    pub fn shutdown(&self) {}
}
