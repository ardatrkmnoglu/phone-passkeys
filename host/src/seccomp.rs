//! seccomp-bpf system call allowlist for the native host (x86_64).
//!
//! Applied right after Landlock, still before any thread exists, so every
//! thread the host ever runs is covered. Landlock decides *which files and
//! ports* the host may use; this filter decides *which kernel interfaces* it
//! may call at all, shrinking the kernel attack surface if the host is ever
//! compromised.
//!
//! Two modes (`~/.config/phone-passkeys/seccomp`):
//! - log (default): calls outside the allowlist are allowed but recorded in
//!   the kernel audit log (`journalctl -k`, type=1326). Use it to find calls
//!   the list is missing on your system, with `--seccomp-report`.
//! - enforce: calls outside the allowlist fail with EPERM.
//!
//! Independent of the mode:
//! - `clone3` always fails with ENOSYS. Its flags live in memory the filter
//!   cannot inspect, so glibc is made to fall back to `clone`, whose flags
//!   are checked: only thread creation (CLONE_THREAD) is allowed, no new
//!   processes or namespaces.
//! - `socket` is limited to AF_UNIX (D-Bus), AF_INET/AF_INET6 (tunnel, DNS)
//!   and AF_NETLINK (getaddrinfo); `ioctl` and `prctl` to a few harmless
//!   requests; `tgkill` to the host's own threads.

use std::collections::BTreeMap;

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op, SeccompCondition as Cond,
    SeccompFilter, SeccompRule, TargetArch,
};

use crate::config::SeccompMode;

/// Calls allowed without argument checks.
const ALWAYS: &[i64] = &[
    // files and descriptors (paths are policed by Landlock/AppArmor)
    libc::SYS_read, libc::SYS_write, libc::SYS_readv, libc::SYS_writev,
    libc::SYS_pread64, libc::SYS_pwrite64, libc::SYS_openat, libc::SYS_close,
    libc::SYS_fstat, libc::SYS_newfstatat, libc::SYS_statx, libc::SYS_lseek,
    libc::SYS_getdents64, libc::SYS_readlinkat, libc::SYS_readlink, libc::SYS_access,
    libc::SYS_faccessat, libc::SYS_faccessat2, libc::SYS_fcntl, libc::SYS_dup,
    libc::SYS_dup3, libc::SYS_pipe2, libc::SYS_statfs, libc::SYS_fstatfs, libc::SYS_getcwd,
    // memory
    libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mprotect, libc::SYS_mremap,
    libc::SYS_madvise, libc::SYS_brk, libc::SYS_membarrier,
    // threads, signals, time
    libc::SYS_futex, libc::SYS_set_robust_list, libc::SYS_rseq, libc::SYS_set_tid_address,
    libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack, libc::SYS_restart_syscall, libc::SYS_nanosleep,
    libc::SYS_clock_nanosleep, libc::SYS_clock_gettime, libc::SYS_clock_getres,
    libc::SYS_gettimeofday, libc::SYS_sched_yield, libc::SYS_sched_getaffinity,
    libc::SYS_exit, libc::SYS_exit_group, libc::SYS_arch_prctl,
    // identity and limits (read-only)
    libc::SYS_getpid, libc::SYS_gettid, libc::SYS_getppid, libc::SYS_getuid,
    libc::SYS_geteuid, libc::SYS_getgid, libc::SYS_getegid, libc::SYS_getresuid,
    libc::SYS_getresgid, libc::SYS_uname, libc::SYS_sysinfo, libc::SYS_prlimit64,
    libc::SYS_getrandom,
    // event loop
    libc::SYS_poll, libc::SYS_ppoll, libc::SYS_pselect6, libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl, libc::SYS_epoll_wait, libc::SYS_epoll_pwait, libc::SYS_epoll_pwait2,
    libc::SYS_eventfd2,
    // sockets (which families may be created is checked on socket())
    libc::SYS_connect, libc::SYS_bind, libc::SYS_sendto, libc::SYS_recvfrom,
    libc::SYS_sendmsg, libc::SYS_recvmsg, libc::SYS_sendmmsg, libc::SYS_recvmmsg,
    libc::SYS_getsockopt, libc::SYS_setsockopt, libc::SYS_getsockname,
    libc::SYS_getpeername, libc::SYS_shutdown, libc::SYS_socketpair,
];

const SOCKET_FAMILIES: &[u64] = &[
    libc::AF_UNIX as u64,
    libc::AF_INET as u64,
    libc::AF_INET6 as u64,
    libc::AF_NETLINK as u64,
];

const IOCTL_REQUESTS: &[u64] = &[
    libc::FIONBIO,
    libc::FIONREAD,
    libc::FIOCLEX,
    libc::FIONCLEX,
    libc::TCGETS,
    libc::TIOCGWINSZ,
];

const PRCTL_OPTIONS: &[u64] = &[
    libc::PR_SET_NAME as u64,
    libc::PR_GET_NAME as u64,
    libc::PR_CAPBSET_READ as u64,
    libc::PR_GET_DUMPABLE as u64,
    // glibc names anonymous mappings (thread stacks, malloc arenas)
    0x5356_4d41, // PR_SET_VMA
];

/// Result of applying the filter, for the status line.
#[derive(Clone, Debug)]
pub struct Status {
    pub summary: String,
    pub active: bool,
}

fn any_of(arg: u8, len: Len, values: &[u64]) -> Vec<SeccompRule> {
    values
        .iter()
        .map(|v| SeccompRule::new(vec![Cond::new(arg, len.clone(), Op::Eq, *v).expect("valid condition")]).expect("valid rule"))
        .collect()
}

/// The allowlist as BPF. `mismatch` is what happens to everything else.
pub fn allowlist_program(mismatch: SeccompAction) -> Result<BpfProgram, seccompiler::BackendError> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = ALWAYS.iter().map(|nr| (*nr, vec![])).collect();
    rules.insert(libc::SYS_socket, any_of(0, Len::Dword, SOCKET_FAMILIES));
    rules.insert(libc::SYS_ioctl, any_of(1, Len::Dword, IOCTL_REQUESTS));
    rules.insert(libc::SYS_prctl, any_of(0, Len::Dword, PRCTL_OPTIONS));
    // Threads only: CLONE_THREAD must be set.
    rules.insert(
        libc::SYS_clone,
        vec![SeccompRule::new(vec![Cond::new(
            0,
            Len::Qword,
            Op::MaskedEq(libc::CLONE_THREAD as u64),
            libc::CLONE_THREAD as u64,
        )?])?],
    );
    // Signals only to threads of this process (abort() uses tgkill).
    rules.insert(
        libc::SYS_tgkill,
        vec![SeccompRule::new(vec![Cond::new(0, Len::Dword, Op::Eq, std::process::id() as u64)?])?],
    );
    // clone3 is answered by the ENOSYS filter; let it through this one.
    rules.insert(libc::SYS_clone3, vec![]);
    SeccompFilter::new(rules, mismatch, SeccompAction::Allow, TargetArch::x86_64)?.try_into()
}

/// clone3 -> ENOSYS, everything else allowed (the allowlist filter decides).
pub fn clone3_program() -> Result<BpfProgram, seccompiler::BackendError> {
    let rules: BTreeMap<i64, Vec<SeccompRule>> = [(libc::SYS_clone3, vec![])].into_iter().collect();
    SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        TargetArch::x86_64,
    )?
    .try_into()
}

pub fn apply(mode: SeccompMode) -> Status {
    if !cfg!(target_arch = "x86_64") {
        return Status { summary: "seccomp: not available on this CPU architecture".into(), active: false };
    }
    let mismatch = match mode {
        SeccompMode::Log => SeccompAction::Log,
        SeccompMode::Enforce => SeccompAction::Errno(libc::EPERM as u32),
    };
    let programs = clone3_program().and_then(|c| allowlist_program(mismatch).map(|a| (c, a)));
    let (clone3, allowlist) = match programs {
        Ok(p) => p,
        Err(e) => return Status { summary: format!("seccomp: could not build the filter ({e})"), active: false },
    };
    // The ENOSYS filter goes on first: once the allowlist is in place, the
    // seccomp() call needed to add another filter is itself not allowed.
    for program in [&clone3, &allowlist] {
        if let Err(e) = seccompiler::apply_filter_all_threads(program) {
            return Status { summary: format!("seccomp: could not apply the filter ({e})"), active: false };
        }
    }
    let summary = match mode {
        SeccompMode::Log => "seccomp: log mode (unlisted calls are only logged)".to_string(),
        SeccompMode::Enforce => "seccomp: enforced (unlisted calls fail with EPERM)".to_string(),
    };
    Status { summary, active: true }
}

/// `--seccomp-report`: reads kernel log lines on stdin (journalctl -k) and
/// prints the system calls the filter logged for this host, most frequent
/// first. These are the calls to look at before switching to enforce mode.
pub fn report() -> i32 {
    use std::collections::HashMap;
    use std::io::BufRead;

    let mut counts: HashMap<u64, usize> = HashMap::new();
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        if !line.contains("type=1326") || !line.contains("phone-passkeys-host") {
            continue;
        }
        let nr = line
            .split_whitespace()
            .find_map(|f| f.strip_prefix("syscall="))
            .and_then(|n| n.parse::<u64>().ok());
        if let Some(nr) = nr {
            *counts.entry(nr).or_default() += 1;
        }
    }
    if counts.is_empty() {
        println!("No seccomp log entries for phone-passkeys-host: nothing outside the allowlist was called.");
        return 0;
    }
    let mut sorted: Vec<_> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    println!("System calls outside the allowlist (count, number, name):");
    for (nr, count) in sorted {
        println!("{count:>6}  {nr:>3}  {}", crate::syscall_names::name(nr).unwrap_or("?"));
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_compile() {
        assert!(clone3_program().is_ok());
        assert!(allowlist_program(SeccompAction::Log).is_ok());
        assert!(allowlist_program(SeccompAction::Errno(libc::EPERM as u32)).is_ok());
    }

    #[test]
    fn dangerous_calls_are_not_on_the_list() {
        for nr in [
            libc::SYS_execve, libc::SYS_execveat, libc::SYS_ptrace, libc::SYS_mount,
            libc::SYS_unshare, libc::SYS_setns, libc::SYS_bpf, libc::SYS_perf_event_open,
            libc::SYS_process_vm_readv, libc::SYS_process_vm_writev, libc::SYS_kill,
            libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_userfaultfd, libc::SYS_io_uring_setup,
            libc::SYS_seccomp, libc::SYS_fork, libc::SYS_vfork, libc::SYS_personality,
        ] {
            assert!(!ALWAYS.contains(&nr), "syscall {nr} must not be allowed unconditionally");
        }
    }

    #[test]
    fn syscall_names_resolve() {
        assert_eq!(crate::syscall_names::name(libc::SYS_openat as u64), Some("openat"));
        assert_eq!(crate::syscall_names::name(libc::SYS_clone3 as u64), Some("clone3"));
        assert_eq!(crate::syscall_names::name(100_000), None);
    }
}
