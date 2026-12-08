//! Landlock self-sandbox for the native host.
//!
//! Applied once, on the main thread, before the tokio runtime or any other
//! thread exists (Landlock restricts the calling thread and the threads and
//! processes it creates afterwards). From then on the host can:
//!
//! - read (not write) the system files it needs: shared libraries and data in
//!   /usr, TLS roots in /etc/ssl, the resolver and NSS configuration, a few
//!   /proc and /sys files the runtime probes;
//! - connect to the D-Bus system bus (BlueZ) and the local resolver sockets;
//! - open TCP connections to ports 443 (tunnel server, /.well-known/webauthn)
//!   and 53 (DNS over TCP fallback) only, and bind no TCP port;
//! - not execute programs, not signal processes outside the sandbox, not use
//!   abstract UNIX sockets created outside it.
//!
//! Everything else, in particular the user's home directory (~/.ssh, browser
//! profiles, documents), is out of reach. File descriptors opened before the
//! sandbox (stdin/stdout, the optional debug log) keep working.
//!
//! The rules are best-effort: on a kernel with an older Landlock ABI the newer
//! restrictions are skipped and the status says "partially enforced".

use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use landlock::{
    Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort,
    PathBeneath, PathFd, RestrictionStatus, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetStatus, Scope, ABI,
};
use tracing::{info, warn};

/// Newest ABI the rules are written for; older kernels get the subset they support.
const TARGET_ABI: ABI = ABI::V10;

/// TCP ports the host may connect to.
const TCP_CONNECT_PORTS: &[u16] = &[443, 53];

/// Directories readable recursively.
const READ_DIRS: &[&str] = &[
    "/usr",                   // libraries (incl. NSS modules), /usr/share/publicsuffix, CA bundle targets
    "/etc/ssl",               // TLS roots (rustls-native-certs)
    "/etc/ca-certificates",
    "/etc/pki",               // CA roots on non-Debian distros
    "/run/systemd/resolve",   // target of the /etc/resolv.conf symlink on Ubuntu
    "/proc/self",             // runtime probes (cgroup, mountinfo)
    "/sys/fs/cgroup",         // available_parallelism() cgroup quota
    "/sys/devices/system/cpu",
];

/// Single files readable.
const READ_FILES: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/services",
    "/etc/protocols",
    "/etc/localtime",
    "/etc/ld.so.cache",
    "/etc/machine-id",          // libdbus
    "/var/lib/dbus/machine-id", // libdbus (older systems)
    "/dev/urandom",
];

/// Directories holding UNIX sockets the host may connect to.
const SOCKET_DIRS: &[&str] = &[
    "/run/dbus",            // system_bus_socket -> BlueZ
    "/run/systemd/resolve", // io.systemd.Resolve (nss-resolve)
    "/run/avahi-daemon",    // nss-mdns (.local names)
];

/// Result of applying the sandbox, reported to the extension in "pong".
#[derive(Clone, Debug)]
pub struct Status {
    pub summary: String,
    pub enforced: bool,
}

/// Landlock, then seccomp (unless the user turned the sandbox off). The
/// status line covers both; `enforced` is about Landlock, the layer that keeps
/// the home directory out of reach.
pub fn apply_all(mode: crate::config::SeccompMode) -> Status {
    let landlock = apply();
    if crate::config::sandbox_disabled() {
        return landlock;
    }
    let seccomp = crate::seccomp::apply(mode);
    if seccomp.active { info!(summary = %seccomp.summary, "seccomp filter applied") } else { warn!(summary = %seccomp.summary, "seccomp filter not applied") }
    Status { summary: format!("{} · {}", landlock.summary, seccomp.summary), enforced: landlock.enforced }
}

pub fn apply() -> Status {
    // `~/.config/phone-passkeys/no-sandbox` turns the sandbox off, for
    // troubleshooting only. Writing that file already requires the same access
    // an attacker would need to replace the host, so it adds no new hole.
    if crate::config::sandbox_disabled() {
        warn!("sandbox disabled by ~/.config/phone-passkeys/no-sandbox");
        return Status { summary: "disabled (no-sandbox file)".into(), enforced: false };
    }
    match build_and_restrict() {
        Ok(status) => {
            let abi = match status.landlock {
                LandlockStatus::Available { effective_abi, .. } => format!(", kernel ABI v{}", effective_abi as i32),
                _ => String::new(),
            };
            let summary = match status.ruleset {
                RulesetStatus::FullyEnforced => format!("Landlock: fully enforced{abi}"),
                RulesetStatus::PartiallyEnforced => format!("Landlock: partially enforced{abi} (older kernel)"),
                RulesetStatus::NotEnforced => "Landlock: not available on this kernel".to_string(),
            };
            let enforced = !matches!(status.ruleset, RulesetStatus::NotEnforced);
            if enforced { info!(%summary, "sandbox applied") } else { warn!(%summary, "sandbox not applied") }
            Status { summary, enforced }
        }
        Err(e) => {
            warn!(%e, "could not apply the sandbox");
            Status { summary: format!("error: {e}"), enforced: false }
        }
    }
}

/// Read access without Execute: the host never needs to run a program, and
/// shared libraries are mapped with mmap(), which Landlock does not treat as
/// execution.
fn read_access() -> BitFlags<AccessFs> {
    AccessFs::ReadFile | AccessFs::ReadDir
}

/// A rule for `path` if it exists, with the access trimmed to what the kind
/// of file allows (directory rights are invalid on regular files).
fn rule(path: &str, access: BitFlags<AccessFs>) -> Option<PathBeneath<PathFd>> {
    let meta = std::fs::metadata(Path::new(path)).ok()?;
    let fd = PathFd::new(path).ok()?;
    let access = if meta.is_dir() {
        access
    } else if meta.file_type().is_socket() || meta.is_file() || meta.file_type().is_char_device() {
        access & AccessFs::from_file(TARGET_ABI)
    } else {
        return None;
    };
    Some(PathBeneath::new(fd, access))
}

fn build_and_restrict() -> Result<RestrictionStatus, landlock::RulesetError> {
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(TARGET_ABI))?
        .handle_access(AccessNet::from_all(TARGET_ABI))?
        .scope(Scope::AbstractUnixSocket | Scope::Signal)?
        .create()?;

    for dir in READ_DIRS {
        if let Some(r) = rule(dir, read_access()) {
            ruleset = ruleset.add_rule(r)?;
        }
    }
    for file in READ_FILES {
        if let Some(r) = rule(file, read_access()) {
            ruleset = ruleset.add_rule(r)?;
        }
    }
    // /dev/null is opened read-write by some libraries.
    if let Some(r) = rule("/dev/null", AccessFs::ReadFile | AccessFs::WriteFile) {
        ruleset = ruleset.add_rule(r)?;
    }
    for dir in SOCKET_DIRS {
        if let Some(r) = rule(dir, AccessFs::ResolveUnix | AccessFs::ReadDir) {
            ruleset = ruleset.add_rule(r)?;
        }
    }
    for port in TCP_CONNECT_PORTS {
        ruleset = ruleset.add_rule(NetPort::new(*port, AccessNet::ConnectTcp))?;
    }

    ruleset.restrict_self()
}

/// `phone-passkeys-host --sandbox-selftest`: applies the sandbox and checks
/// that allowed things work and forbidden things fail. Exit code 0 = all as
/// expected. Run it from a terminal after installing.
pub fn selftest() -> i32 {
    use std::io::Read;
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let mode = crate::config::seccomp_mode();
    let status = apply_all(mode);
    println!("sandbox: {}", status.summary);
    if !status.enforced {
        println!("FAIL the sandbox is not active");
        return 1;
    }

    let mut failures = 0;
    let mut check = |name: &str, ok: bool| {
        println!("{} {name}", if ok { "ok  " } else { "FAIL" });
        if !ok { failures += 1; }
    };

    // Allowed.
    let certs = std::fs::read_dir("/etc/ssl/certs").map(|d| d.count()).unwrap_or(0);
    check("can read TLS roots in /etc/ssl/certs", certs > 0);
    check("can read /etc/resolv.conf", std::fs::read_to_string("/etc/resolv.conf").is_ok());
    let bus = Path::new("/run/dbus/system_bus_socket");
    if bus.exists() {
        check("can connect to the D-Bus system bus", std::os::unix::net::UnixStream::connect(bus).is_ok());
        // The real path the host uses: btleplug -> libdbus -> BlueZ.
        let bluetooth = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map(|rt| rt.block_on(libwebauthn::transport::hybrid::is_available()))
            .unwrap_or(false);
        check("BlueZ reports a Bluetooth adapter (needs Bluetooth on)", bluetooth);
    } else {
        println!("skip D-Bus system bus socket not found");
    }
    // DNS through NSS + the resolver, then TCP 443 to Google's caBLE tunnel server.
    use std::net::ToSocketAddrs;
    let tunnel = ("cable.ua5v.com", 443).to_socket_addrs().ok().and_then(|mut a| a.next());
    check("can resolve cable.ua5v.com (DNS)", tunnel.is_some());
    if let Some(addr) = tunnel {
        check("can connect to cable.ua5v.com:443", TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok());
    }

    // Forbidden.
    if let Some(home) = &home {
        check("cannot list the home directory", std::fs::read_dir(home).is_err());
        let mut buf = Vec::new();
        let bashrc = home.join(".bashrc");
        if bashrc.exists() {
            check("cannot read ~/.bashrc", std::fs::File::open(&bashrc).and_then(|mut f| f.read_to_end(&mut buf)).is_err());
        }
    }
    check("cannot write to /tmp", std::fs::write("/tmp/phone-passkeys-selftest", b"x").is_err());
    // Threads still start (glibc falls back from clone3 to clone).
    check("can start a thread", std::thread::spawn(|| 7).join().map(|v| v == 7).unwrap_or(false));
    if mode == crate::config::SeccompMode::Enforce {
        // personality() is not on the allowlist; querying it is harmless.
        // SAFETY: 0xffffffff only queries the current persona.
        let rc = unsafe { libc::personality(0xffff_ffff) };
        let err = std::io::Error::last_os_error().raw_os_error();
        check("seccomp blocks calls outside the allowlist (EPERM)", rc == -1 && err == Some(libc::EPERM));
    } else {
        println!("note seccomp is in log mode: unlisted calls are allowed and logged; see --seccomp-report");
    }
    check("cannot execute programs", std::process::Command::new("/usr/bin/true").status().is_err());
    // A TCP connect to a forbidden port fails locally with EACCES before any
    // packet is sent; a closed port on localhost would give ECONNREFUSED.
    let denied = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], 22)), Duration::from_secs(2))
        .map_err(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        .err()
        .unwrap_or(false);
    check("cannot connect to TCP port 22", denied);

    if failures == 0 { println!("all checks passed"); 0 } else { 1 }
}
