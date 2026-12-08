//! User switches in `~/.config/phone-passkeys/`, read once at start-up,
//! before the sandbox makes the home directory unreachable:
//!
//! - `debug`: write a detailed log to `~/.cache/phone-passkeys/host.log`.
//!   The switch expires: if the file is older than [`DEBUG_MAX_AGE`], the
//!   host deletes it and the log instead of logging, so a forgotten switch
//!   cannot keep recording ceremonies.
//! - `no-sandbox`: skip Landlock and seccomp (troubleshooting only).
//! - `seccomp`: `enforce` makes the seccomp filter return EPERM for
//!   system calls outside the allowlist; anything else (or no file) keeps it
//!   in log mode, where such calls are only reported to the kernel log.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How long `touch ~/.config/phone-passkeys/debug` keeps debug logging on.
pub const DEBUG_MAX_AGE: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompMode {
    Log,
    Enforce,
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

pub fn config_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".config")))?;
    Some(base.join("phone-passkeys"))
}

pub fn cache_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| home().map(|h| h.join(".cache")))?;
    Some(base.join("phone-passkeys"))
}

/// What happened with the debug switch at start-up.
#[derive(Debug)]
pub enum DebugLog {
    Off,
    /// The switch was older than [`DEBUG_MAX_AGE`]; it and the log were removed.
    Expired,
    On(File),
}

/// Opens the debug log if the switch exists and is fresh. `now` is a
/// parameter for the tests.
pub fn open_debug_log(config: &Path, cache: &Path, now: SystemTime) -> DebugLog {
    let marker = config.join("debug");
    let Ok(meta) = std::fs::metadata(&marker) else { return DebugLog::Off };
    // A modification time in the future (clock changes) counts as fresh.
    let age = meta.modified().ok().and_then(|m| now.duration_since(m).ok()).unwrap_or_default();
    if age > DEBUG_MAX_AGE {
        let _ = std::fs::remove_file(&marker);
        let _ = std::fs::remove_file(cache.join("host.log"));
        return DebugLog::Expired;
    }
    if std::fs::create_dir_all(cache).is_err() {
        return DebugLog::Off;
    }
    match std::fs::OpenOptions::new().create(true).append(true).open(cache.join("host.log")) {
        Ok(f) => DebugLog::On(f),
        Err(_) => DebugLog::Off,
    }
}

pub fn debug_log() -> DebugLog {
    match (config_dir(), cache_dir()) {
        (Some(config), Some(cache)) => open_debug_log(&config, &cache, SystemTime::now()),
        _ => DebugLog::Off,
    }
}

pub fn seccomp_mode() -> SeccompMode {
    let value = config_dir()
        .and_then(|d| std::fs::read_to_string(d.join("seccomp")).ok())
        .unwrap_or_default();
    if value.trim().eq_ignore_ascii_case("enforce") { SeccompMode::Enforce } else { SeccompMode::Log }
}

pub fn sandbox_disabled() -> bool {
    config_dir().map(|d| d.join("no-sandbox").exists()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs(name: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("pp-config-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (config, cache) = (root.join("config"), root.join("cache"));
        std::fs::create_dir_all(&config).unwrap();
        (config, cache)
    }

    #[test]
    fn no_switch_means_no_log() {
        let (config, cache) = dirs("off");
        assert!(matches!(open_debug_log(&config, &cache, SystemTime::now()), DebugLog::Off));
        assert!(!cache.join("host.log").exists());
    }

    #[test]
    fn fresh_switch_opens_the_log() {
        let (config, cache) = dirs("fresh");
        File::create(config.join("debug")).unwrap();
        assert!(matches!(open_debug_log(&config, &cache, SystemTime::now()), DebugLog::On(_)));
        assert!(cache.join("host.log").exists());
    }

    #[test]
    fn stale_switch_is_removed_with_the_log() {
        let (config, cache) = dirs("stale");
        File::create(config.join("debug")).unwrap();
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("host.log"), b"old secrets").unwrap();
        let later = SystemTime::now() + DEBUG_MAX_AGE + Duration::from_secs(5);
        assert!(matches!(open_debug_log(&config, &cache, later), DebugLog::Expired));
        assert!(!config.join("debug").exists());
        assert!(!cache.join("host.log").exists());
    }

    #[test]
    fn switch_just_under_the_limit_still_works() {
        let (config, cache) = dirs("edge");
        File::create(config.join("debug")).unwrap();
        let later = SystemTime::now() + DEBUG_MAX_AGE - Duration::from_secs(30);
        assert!(matches!(open_debug_log(&config, &cache, later), DebugLog::On(_)));
    }
}
