//! Thread QoS and macOS dataless-file materialization policy.
//!
//! Centralizes:
//! - `QOS_CLASS_UTILITY` scheduling for background scan worker threads so
//!   macOS prefers efficiency cores and avoids aggressive turbo/fan ramp-up;
//! - Reentrant thread-local `MaterializationGuard` (`IOPOL_MATERIALIZE_DATALESS_FILES_OFF`),
//!   eliminating millions of redundant `getiopolicy_np`/`setiopolicy_np` syscalls
//!   when directory listings nest inside a guarded walk.

/// Mark the calling thread as macOS `QOS_CLASS_UTILITY` so background scanning
/// avoids spinning fans up on P-core turbo spikes. No-op on non-macOS.
pub fn set_utility_qos() {
    #[cfg(target_os = "macos")]
    unsafe {
        // From `<sys/qos.h>`: `QOS_CLASS_UTILITY = 0x11`.
        const QOS_CLASS_UTILITY: libc::c_uint = 0x11;
        extern "C" {
            fn pthread_set_qos_class_self_np(
                qos_class: libc::c_uint,
                relative_priority: libc::c_int,
            ) -> libc::c_int;
        }
        let _ = pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0);
    }
}

#[cfg(target_os = "macos")]
mod inner {
    use std::cell::Cell;
    use std::io;
    use std::marker::PhantomData;
    use std::rc::Rc;

    pub(super) const POLICY_TYPE: libc::c_int = 3; // IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES
    pub(super) const THREAD_SCOPE: libc::c_int = 1; // IOPOL_SCOPE_THREAD
    pub(super) const POLICY_OFF: libc::c_int = 1; // IOPOL_MATERIALIZE_DATALESS_FILES_OFF

    extern "C" {
        pub(super) fn getiopolicy_np(policy_type: libc::c_int, scope: libc::c_int) -> libc::c_int;
        pub(super) fn setiopolicy_np(
            policy_type: libc::c_int,
            scope: libc::c_int,
            policy: libc::c_int,
        ) -> libc::c_int;
    }

    thread_local! {
        static DEPTH: Cell<u32> = const { Cell::new(0) };
        static SAVED_POLICY: Cell<libc::c_int> = const { Cell::new(0) };
        static PERMANENT: Cell<bool> = const { Cell::new(false) };
    }

    /// Permanently disable dataless-file materialization on a dedicated worker
    /// thread (such as a Rayon filesystem walker thread) so every subsequent
    /// `MaterializationGuard::enter()` on that thread is a 1-instruction no-op.
    pub fn pin_no_materialization_for_thread() -> io::Result<()> {
        if PERMANENT.with(Cell::get) {
            return Ok(());
        }
        let previous = unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) };
        if previous < 0 || unsafe { setiopolicy_np(POLICY_TYPE, THREAD_SCOPE, POLICY_OFF) } < 0 {
            return Err(io::Error::last_os_error());
        }
        PERMANENT.with(|p| p.set(true));
        Ok(())
    }

    pub struct MaterializationGuard {
        active: bool,
        _thread: PhantomData<Rc<()>>,
    }

    impl MaterializationGuard {
        pub fn enter() -> io::Result<Self> {
            if PERMANENT.with(Cell::get) {
                return Ok(Self {
                    active: false,
                    _thread: PhantomData,
                });
            }
            let depth = DEPTH.with(Cell::get);
            if depth > 0 {
                DEPTH.with(|d| d.set(depth + 1));
                return Ok(Self {
                    active: true,
                    _thread: PhantomData,
                });
            }
            let previous = unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) };
            if previous < 0 || unsafe { setiopolicy_np(POLICY_TYPE, THREAD_SCOPE, POLICY_OFF) } < 0
            {
                return Err(io::Error::last_os_error());
            }
            SAVED_POLICY.with(|p| p.set(previous));
            DEPTH.with(|d| d.set(1));
            Ok(Self {
                active: true,
                _thread: PhantomData,
            })
        }
    }

    impl Drop for MaterializationGuard {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            let depth = DEPTH.with(Cell::get);
            if depth <= 1 {
                DEPTH.with(|d| d.set(0));
                let previous = SAVED_POLICY.with(Cell::get);
                unsafe { setiopolicy_np(POLICY_TYPE, THREAD_SCOPE, previous) };
            } else {
                DEPTH.with(|d| d.set(depth - 1));
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn thread_policy_is_disabled_and_restored_across_nested_guards() {
            let previous = unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) };
            assert!(previous >= 0);
            {
                let _outer = MaterializationGuard::enter().unwrap();
                assert_eq!(
                    unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) },
                    POLICY_OFF
                );
                {
                    let _inner = MaterializationGuard::enter().unwrap();
                    assert_eq!(
                        unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) },
                        POLICY_OFF
                    );
                }
                assert_eq!(
                    unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) },
                    POLICY_OFF
                );
            }
            assert_eq!(
                unsafe { getiopolicy_np(POLICY_TYPE, THREAD_SCOPE) },
                previous
            );
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod inner {
    use std::io;
    use std::marker::PhantomData;
    use std::rc::Rc;

    pub fn pin_no_materialization_for_thread() -> io::Result<()> {
        Ok(())
    }

    pub struct MaterializationGuard {
        _thread: PhantomData<Rc<()>>,
    }

    impl MaterializationGuard {
        pub fn enter() -> io::Result<Self> {
            Ok(Self {
                _thread: PhantomData,
            })
        }
    }
}

pub use inner::{pin_no_materialization_for_thread, MaterializationGuard};
