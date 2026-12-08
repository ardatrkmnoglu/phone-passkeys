//! Library part of the Phone Passkeys native host. The binary (`main.rs`) is
//! the native messaging loop; the modules live here so that tests and the
//! fuzz targets in `fuzz/` exercise exactly the code the host runs.

pub mod ceremony;
pub mod config;
pub mod messaging;
pub mod qr;
pub mod sandbox;
pub mod seccomp;
pub mod suffix_list;
pub mod syscall_names;
