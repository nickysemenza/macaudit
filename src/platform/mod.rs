//! macOS host-inspection primitives.
//!
//! Centralizes direct OS queries (`libproc`, Mach/sysctl host metrics, Mach-O
//! code-signature reading, and thread QoS / materialization policy) behind small
//! safe Rust facades so scanners avoid spawning redundant short-lived
//! subprocesses.

pub mod codesign;
pub mod host;
pub mod proc;
pub mod qos;
