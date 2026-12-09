//! Native macOS host telemetry via `sysctlbyname`, `getloadavg`, and Mach
//! `host_statistics64`.
//!
//! Replaces short-lived `sysctl` and `vm_stat` subprocess calls in
//! `SystemScanner` with sub-millisecond in-process kernel queries.

/// Point-in-time swap usage (`vm.swapusage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapUsage {
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

/// Point-in-time VM page counts (`HOST_VM_INFO64`), matching `vm_stat`'s
/// counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmStats {
    pub page_size: u64,
    pub active: u64,
    pub inactive: u64,
    pub speculative: u64,
    pub wired: u64,
    pub compressed: u64,
}

/// 1 / 5 / 15-minute load averages via `libc::getloadavg`.
pub fn loadavg() -> Option<[f64; 3]> {
    let mut vals = [0.0f64; 3];
    let n = unsafe { libc::getloadavg(vals.as_mut_ptr(), 3) };
    (n == 3).then_some(vals)
}

#[cfg(target_os = "macos")]
fn sysctl_u64(name: &std::ffi::CStr) -> Option<u64> {
    let mut val = 0u64;
    let mut size = std::mem::size_of::<u64>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut val as *mut u64).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    if size == 4 {
        // Some sysctls (like `hw.ncpu`) return a 32-bit int.
        Some(u64::from(val as u32))
    } else if size == 8 {
        Some(val)
    } else {
        None
    }
}

/// Logical CPU count (`hw.ncpu`).
#[cfg(target_os = "macos")]
pub fn ncpu() -> Option<u64> {
    sysctl_u64(c"hw.ncpu")
}

#[cfg(not(target_os = "macos"))]
pub fn ncpu() -> Option<u64> {
    None
}

/// Total physical RAM in bytes (`hw.memsize`).
#[cfg(target_os = "macos")]
pub fn memsize() -> Option<u64> {
    sysctl_u64(c"hw.memsize")
}

#[cfg(not(target_os = "macos"))]
pub fn memsize() -> Option<u64> {
    None
}

/// Swap total / used / free in bytes (`vm.swapusage`).
#[cfg(target_os = "macos")]
pub fn swapusage() -> Option<SwapUsage> {
    let mut raw: libc::xsw_usage = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::xsw_usage>();
    let rc = unsafe {
        libc::sysctlbyname(
            c"vm.swapusage".as_ptr(),
            (&mut raw as *mut libc::xsw_usage).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size < std::mem::size_of::<libc::xsw_usage>() {
        return None;
    }
    Some(SwapUsage {
        total: raw.xsu_total,
        used: raw.xsu_used,
        free: raw.xsu_avail,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn swapusage() -> Option<SwapUsage> {
    None
}

/// VM page statistics via Mach `host_statistics64(HOST_VM_INFO64)`.
#[cfg(target_os = "macos")]
pub fn vm_stats() -> Option<VmStats> {
    // From `<mach/host_info.h>` and `<mach/vm_statistics.h>`.
    const HOST_VM_INFO64: libc::c_int = 4;
    const KERN_SUCCESS: libc::c_int = 0;

    #[repr(C)]
    #[derive(Default)]
    struct VmStatistics64 {
        free_count: u32,
        active_count: u32,
        inactive_count: u32,
        wire_count: u32,
        zero_fill_count: u64,
        reactivations: u64,
        pageins: u64,
        pageouts: u64,
        faults: u64,
        cow_faults: u64,
        lookups: u64,
        hits: u64,
        purges: u64,
        purgeable_count: u32,
        speculative_count: u32,
        decompressions: u64,
        compressions: u64,
        swapins: u64,
        swapouts: u64,
        compressor_page_count: u32,
        throttled_count: u32,
        external_page_count: u32,
        internal_page_count: u32,
        total_uncompressed_pages_in_compressor: u64,
    }

    extern "C" {
        fn mach_host_self() -> u32;
        fn host_statistics64(
            host_priv: u32,
            flavor: libc::c_int,
            host_info_out: *mut libc::c_int,
            host_info_out_cnt: *mut u32,
        ) -> libc::c_int;
    }

    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }

    let mut info = VmStatistics64::default();
    let mut count = (std::mem::size_of::<VmStatistics64>() / std::mem::size_of::<u32>()) as u32;
    let kr = unsafe {
        host_statistics64(
            mach_host_self(),
            HOST_VM_INFO64,
            (&mut info as *mut VmStatistics64).cast(),
            &mut count,
        )
    };
    if kr != KERN_SUCCESS {
        return None;
    }
    Some(VmStats {
        page_size: page_size as u64,
        active: u64::from(info.active_count),
        inactive: u64::from(info.inactive_count),
        speculative: u64::from(info.speculative_count),
        wired: u64::from(info.wire_count),
        compressed: u64::from(info.compressor_page_count),
    })
}

#[cfg(not(target_os = "macos"))]
pub fn vm_stats() -> Option<VmStats> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn host_telemetry_queries_return_sane_values() {
        let load = loadavg().expect("getloadavg");
        assert!(load.iter().all(|v| v.is_finite() && *v >= 0.0));
        let cores = ncpu().expect("hw.ncpu");
        assert!(cores >= 1);
        let mem = memsize().expect("hw.memsize");
        assert!(mem >= 1024 * 1024 * 1024);
        let swap = swapusage().expect("vm.swapusage");
        assert!(swap.used <= swap.total);
        let vm = vm_stats().expect("host_statistics64");
        assert!(vm.page_size >= 4096);
        assert!(vm.active > 0 || vm.wired > 0);
    }
}
