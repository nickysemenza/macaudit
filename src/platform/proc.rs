//! Native process inspection via macOS `libproc`.
//!
//! Replaces repeated `lsof` / `ps` subprocess calls for process CWD, command
//! name, and executable path queries.

use std::collections::HashMap;
use std::path::PathBuf;

/// Point-in-time snapshot of a running process owned by the current user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCwd {
    pub pid: u32,
    pub command: String,
    pub cwd: PathBuf,
}

/// List PIDs accessible to the current user (`PROC_UID_ONLY` on macOS).
#[cfg(target_os = "macos")]
pub fn list_user_pids() -> Vec<u32> {
    // From `<sys/proc_info.h>`: `#define PROC_UID_ONLY 4`.
    const PROC_UID_ONLY: u32 = 4;
    let uid = unsafe { libc::geteuid() };
    let estimated = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    if estimated <= 0 {
        return Vec::new();
    }
    // Leave slack for processes spawned between the size query and the read.
    let capacity = (estimated as usize / std::mem::size_of::<libc::pid_t>()).saturating_add(64);
    let mut pids: Vec<libc::pid_t> = vec![0; capacity];
    let bytes = unsafe {
        libc::proc_listpids(
            PROC_UID_ONLY,
            uid,
            pids.as_mut_ptr().cast(),
            (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if bytes <= 0 {
        return Vec::new();
    }
    let count = (bytes as usize) / std::mem::size_of::<libc::pid_t>();
    pids.truncate(count);
    pids.into_iter()
        .filter(|&pid| pid > 0)
        .map(|pid| pid as u32)
        .collect()
}

#[cfg(not(target_os = "macos"))]
pub fn list_user_pids() -> Vec<u32> {
    Vec::new()
}

/// Resolve a process's full executable path via `proc_pidpath`, returning
/// `None` if the process exited or is inaccessible.
#[cfg(target_os = "macos")]
pub fn executable_path(pid: u32) -> Option<String> {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let len = unsafe {
        libc::proc_pidpath(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if len <= 0 {
        return None;
    }
    let len = (len as usize).min(buf.len());
    let s = String::from_utf8_lossy(&buf[..len]);
    let trimmed = s.trim_end_matches('\0');
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

#[cfg(not(target_os = "macos"))]
pub fn executable_path(_pid: u32) -> Option<String> {
    None
}

/// Resolve a process's short command name via `proc_name`, falling back to the
/// basename of its executable path.
#[cfg(target_os = "macos")]
pub fn process_name(pid: u32) -> Option<String> {
    let mut buf = [0u8; 256];
    let len = unsafe {
        libc::proc_name(
            pid as libc::c_int,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
        )
    };
    if len > 0 {
        let len = (len as usize).min(buf.len());
        let s = String::from_utf8_lossy(&buf[..len]);
        let trimmed = s.trim_end_matches('\0');
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    executable_path(pid).and_then(|p| {
        std::path::Path::new(&p)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
    })
}

#[cfg(not(target_os = "macos"))]
pub fn process_name(_pid: u32) -> Option<String> {
    None
}

/// Resolve a single process's current working directory via `PROC_PIDVNODEPATHINFO`.
#[cfg(target_os = "macos")]
pub fn process_cwd(pid: u32) -> Option<PathBuf> {
    let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&mut info as *mut libc::proc_vnodepathinfo).cast(),
            size,
        )
    };
    if written != size {
        return None;
    }
    let bytes: &[u8] = unsafe {
        std::slice::from_raw_parts(
            info.pvi_cdir.vip_path.as_ptr().cast::<u8>(),
            std::mem::size_of_val(&info.pvi_cdir.vip_path),
        )
    };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if end == 0 {
        return None;
    }
    use std::os::unix::ffi::OsStrExt;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end])))
}

#[cfg(not(target_os = "macos"))]
pub fn process_cwd(_pid: u32) -> Option<PathBuf> {
    None
}

/// Snapshot current working directory and command name for every process owned
/// by the current user in a single in-process pass (zero subprocesses).
pub fn user_process_cwds() -> Vec<ProcessCwd> {
    let mut out = Vec::new();
    for pid in list_user_pids() {
        let Some(cwd) = process_cwd(pid) else {
            continue;
        };
        let command = process_name(pid).unwrap_or_default();
        out.push(ProcessCwd { pid, command, cwd });
    }
    out
}

/// Snapshot `(pid -> executable path)` for all processes owned by the current
/// user without shelling out to `ps`.
pub fn user_executable_paths() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for pid in list_user_pids() {
        if let Some(path) = executable_path(pid) {
            map.insert(pid, path);
        }
    }
    map
}

/// Enumerate open vnode file paths for a specific set of PIDs using macOS
/// `libproc` (`PROC_PIDLISTFDS` + `PROC_PIDFDVNODEPATHINFO`).
///
/// Scoped to only the PIDs of interest (e.g., running `.app` processes), this
/// completes in a few milliseconds instead of running a global `lsof` pass
/// across every process on the system.
#[cfg(target_os = "macos")]
pub fn open_vnode_paths_for_pids(pids: &[u32]) -> Vec<(u32, PathBuf)> {
    use std::os::unix::ffi::OsStrExt;

    // From `<sys/proc_info.h>`.
    const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
    const MAX_FDS_PER_PID: usize = 4096;
    const MAX_TOTAL_PATHS: usize = 65_536;

    #[repr(C)]
    struct ProcFileInfo {
        fi_openflags: u32,
        fi_status: u32,
        fi_offset: libc::off_t,
        fi_type: i32,
        fi_guardflags: u32,
    }

    #[repr(C)]
    struct VnodeFdInfoWithPath {
        pfi: ProcFileInfo,
        pvip: libc::vnode_info_path,
    }

    let mut out = Vec::new();
    let fd_entry_size = std::mem::size_of::<libc::proc_fdinfo>();
    let vnode_size = std::mem::size_of::<VnodeFdInfoWithPath>() as libc::c_int;

    for &pid in pids {
        if out.len() >= MAX_TOTAL_PATHS {
            break;
        }
        let needed = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDLISTFDS,
                0,
                std::ptr::null_mut(),
                0,
            )
        };
        if needed <= 0 {
            continue;
        }
        let count = ((needed as usize) / fd_entry_size)
            .saturating_add(16)
            .min(MAX_FDS_PER_PID);
        let mut fds: Vec<libc::proc_fdinfo> = vec![unsafe { std::mem::zeroed() }; count];
        let written = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (fds.len() * fd_entry_size) as libc::c_int,
            )
        };
        if written <= 0 {
            continue;
        }
        let actual = ((written as usize) / fd_entry_size).min(fds.len());
        let mut vnode_info: VnodeFdInfoWithPath = unsafe { std::mem::zeroed() };
        for fd in &fds[..actual] {
            if fd.proc_fdtype != libc::PROX_FDTYPE_VNODE as u32 {
                continue;
            }
            let got = unsafe {
                libc::proc_pidfdinfo(
                    pid as libc::c_int,
                    fd.proc_fd,
                    PROC_PIDFDVNODEPATHINFO,
                    (&mut vnode_info as *mut VnodeFdInfoWithPath).cast(),
                    vnode_size,
                )
            };
            if got != vnode_size {
                continue;
            }
            let bytes: &[u8] = unsafe {
                std::slice::from_raw_parts(
                    vnode_info.pvip.vip_path.as_ptr().cast::<u8>(),
                    std::mem::size_of_val(&vnode_info.pvip.vip_path),
                )
            };
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            if end == 0 {
                continue;
            }
            out.push((
                pid,
                PathBuf::from(std::ffi::OsStr::from_bytes(&bytes[..end])),
            ));
            if out.len() >= MAX_TOTAL_PATHS {
                break;
            }
        }
    }
    out
}

#[cfg(not(target_os = "macos"))]
pub fn open_vnode_paths_for_pids(_pids: &[u32]) -> Vec<(u32, PathBuf)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn current_process_cwd_and_executable_resolve() {
        let pid = std::process::id();
        let cwd = process_cwd(pid).expect("current process has cwd");
        let expected_cwd = std::env::current_dir().unwrap();
        assert_eq!(
            std::fs::canonicalize(&cwd).unwrap(),
            std::fs::canonicalize(&expected_cwd).unwrap()
        );
        let exe = executable_path(pid).expect("current process has executable path");
        assert!(!exe.is_empty());
        let name = process_name(pid).expect("current process has name");
        assert!(!name.is_empty());
        let cwds = user_process_cwds();
        assert!(cwds.iter().any(|p| p.pid == pid));

        let tmp = tempfile::NamedTempFile::new().unwrap();
        let canonical = std::fs::canonicalize(tmp.path()).unwrap();
        let opened = open_vnode_paths_for_pids(&[pid]);
        assert!(
            opened.iter().any(|(p, path)| *p == pid
                && std::fs::canonicalize(path).ok().as_ref() == Some(&canonical)),
            "expected open temp file {} in open_vnode_paths_for_pids",
            canonical.display()
        );
    }
}
