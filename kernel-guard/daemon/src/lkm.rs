use std::ffi::{c_int, c_ulong};
use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::AsRawFd;

pub const AEGIS_DEV_PATH: &str = "/dev/aegis";
pub const AEGIS_MAX_FINDINGS: usize = 32;
pub const AEGIS_PATH_MAX: usize = 256;

pub const AEGIS_VMA_FLAG_RWX: u32 = 1 << 0;
pub const AEGIS_VMA_FLAG_ANON_EXEC: u32 = 1 << 1;
pub const AEGIS_VMA_FLAG_UNTRUSTED_PATH: u32 = 1 << 2;
pub const AEGIS_VMA_FLAG_MEMFD: u32 = 1 << 3;
pub const AEGIS_VMA_FLAG_DELETED: u32 = 1 << 4;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AegisVmaFinding {
    pub vm_start: u64,
    pub vm_end: u64,
    pub vm_flags: u32,
    pub anomaly_flags: u32,
    pub path: [u8; AEGIS_PATH_MAX],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AegisVmaScanReq {
    pub pid: u32,
    pub status: u32,
    pub total_vmas: u32,
    pub exec_vmas: u32,
    pub rwx_count: u32,
    pub anon_exec_count: u32,
    pub untrusted_count: u32,
    pub memfd_count: u32,
    pub deleted_count: u32,
    pub finding_count: u32,
    pub comm: [u8; 16],
    pub findings: [AegisVmaFinding; AEGIS_MAX_FINDINGS],
}

const _: () = assert!(std::mem::size_of::<AegisVmaFinding>() == 280);
const _: () = assert!(std::mem::size_of::<AegisVmaScanReq>() == 9016);

const IOC_READ: c_ulong = 2;
const IOC_WRITE: c_ulong = 1;
const AEGIS_IOCTL_MAGIC: c_ulong = b'A' as c_ulong;

const fn ioc(dir: c_ulong, magic: c_ulong, nr: c_ulong, size: usize) -> c_ulong {
    assert!(size <= 0x3FFF, "ioctl payload exceeds 14-bit Linux _IOC_SIZEBITS limit");
    (dir << 30) | ((size as c_ulong) << 16) | (magic << 8) | nr
}

const AEGIS_IOC_SCAN_VMA: c_ulong = ioc(
    IOC_READ | IOC_WRITE,
    AEGIS_IOCTL_MAGIC,
    1,
    std::mem::size_of::<AegisVmaScanReq>(),
);
const AEGIS_IOC_VERSION: c_ulong = ioc(
    IOC_READ,
    AEGIS_IOCTL_MAGIC,
    2,
    std::mem::size_of::<u32>(),
);

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

impl Default for AegisVmaFinding {
    fn default() -> Self {
        Self {
            vm_start: 0,
            vm_end: 0,
            vm_flags: 0,
            anomaly_flags: 0,
            path: [0u8; AEGIS_PATH_MAX],
        }
    }
}

impl Default for AegisVmaScanReq {
    fn default() -> Self {
        Self {
            pid: 0,
            status: 0,
            total_vmas: 0,
            exec_vmas: 0,
            rwx_count: 0,
            anon_exec_count: 0,
            untrusted_count: 0,
            memfd_count: 0,
            deleted_count: 0,
            finding_count: 0,
            comm: [0u8; 16],
            findings: [AegisVmaFinding::default(); AEGIS_MAX_FINDINGS],
        }
    }
}

pub fn cstr_slice(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

pub fn format_anomaly_flags(flags: u32) -> String {
    let mut parts = Vec::new();
    if flags & AEGIS_VMA_FLAG_RWX != 0 {
        parts.push("RWX");
    }
    if flags & AEGIS_VMA_FLAG_ANON_EXEC != 0 {
        parts.push("ANON_EXEC");
    }
    if flags & AEGIS_VMA_FLAG_MEMFD != 0 {
        parts.push("MEMFD");
    }
    if flags & AEGIS_VMA_FLAG_DELETED != 0 {
        parts.push("DELETED");
    }
    if flags & AEGIS_VMA_FLAG_UNTRUSTED_PATH != 0 {
        parts.push("UNTRUSTED_PATH");
    }
    if parts.is_empty() {
        "NONE".to_string()
    } else {
        parts.join("|")
    }
}

pub fn query_lkm_version() -> io::Result<u32> {
    let file = OpenOptions::new().read(true).open(AEGIS_DEV_PATH)?;
    let mut ver: u32 = 0;
    let rc = unsafe { ioctl(file.as_raw_fd(), AEGIS_IOC_VERSION, &mut ver as *mut u32) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ver)
}

pub fn scan_pid_vmas(pid: u32) -> io::Result<Box<AegisVmaScanReq>> {
    let file = OpenOptions::new().read(true).write(true).open(AEGIS_DEV_PATH)?;
    let mut req = Box::new(AegisVmaScanReq::default());
    req.pid = pid;
    let rc = unsafe {
        ioctl(
            file.as_raw_fd(),
            AEGIS_IOC_SCAN_VMA,
            req.as_mut() as *mut AegisVmaScanReq,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(req)
}

pub enum AttestLkmResult {
    Unloaded,
    Scanned(Box<AegisVmaScanReq>),
    ScanError(io::Error),
}

/// Atomically open /dev/aegis once, confirm the LKM ABI version, and scan the
/// target PID's Maple Tree VMAs on the same file descriptor (avoids TOCTOU).
pub fn attest_scan_pid_vmas(pid: u32) -> AttestLkmResult {
    let file = match OpenOptions::new().read(true).write(true).open(AEGIS_DEV_PATH) {
        Ok(f) => f,
        Err(_) => return AttestLkmResult::Unloaded,
    };

    let mut ver: u32 = 0;
    let ver_rc = unsafe { ioctl(file.as_raw_fd(), AEGIS_IOC_VERSION, &mut ver as *mut u32) };
    if ver_rc < 0 {
        return AttestLkmResult::Unloaded;
    }

    let mut req = Box::new(AegisVmaScanReq::default());
    req.pid = pid;
    let scan_rc = unsafe {
        ioctl(
            file.as_raw_fd(),
            AEGIS_IOC_SCAN_VMA,
            req.as_mut() as *mut AegisVmaScanReq,
        )
    };
    if scan_rc < 0 {
        return AttestLkmResult::ScanError(io::Error::last_os_error());
    }
    AttestLkmResult::Scanned(req)
}
