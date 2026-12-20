//! Per-profile password lock with session-scoped unlock tokens.
//!
//! Two protection levels:
//!
//! - **Password-locked profile** (`Profile.lock_verifier = Some(_)`): credential
//!   operations require a prior `awzars unlock <profile>` that took a password.
//! - **Unlocked profile under AI**: even without a password, an AI agent
//!   (detected via env markers like `CLAUDECODE`) cannot use the profile in a
//!   terminal session until the user consents via
//!   `awzars unlock <profile> --allow-ai`, or enables persistent `Profile.allow_ai`.
//!   Persistent consent never replaces a password-derived session token.
//!
//! Session boundary is the controlling-terminal session (see `session_scope`):
//! the session id of the nearest ancestor still holding a tty, so it survives
//! the per-command `setsid` that Claude Code's Bash tool applies in agent mode
//! while staying distinct per terminal / zellij pane. `AWZARS_SESSION_ID`
//! overrides it for detached/headless contexts.
//!
//! The unlock token is a short JSON blob written under
//! `$XDG_RUNTIME_DIR/awzars/sessions/` (mode 0o600), so it is automatically
//! reaped on logout (tmpfs). A token is bound to the profile's current lock
//! verifier and to the current boot (`current_boot_id`); where the boot cannot
//! be identified, session unlock is unavailable rather than unbound.
//!
//! AI marker check is best-effort — an agent that strips its env defeats it.
//! The strong AI defense lives in the AI tool's own permission system
//! (e.g. Claude Code `permissions`/`hooks` in `settings.json`).

use crate::config::Profile;
use crate::error::{AwzarsError, Result};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// Default unlock token lifetime, used when neither the CLI flag nor the
/// profile config supply one.
pub const DEFAULT_TTL_HOURS: u64 = 8;

/// Default AI environment markers checked against `std::env`. Profiles that
/// keep this list also run the `is-ai-agent` detector (see
/// [`detect_ai_context`]). `Profile.lock_ai_markers` replaces both; an empty
/// list disables AI detection for that profile.
pub const DEFAULT_AI_MARKERS: &[&str] = &["CLAUDECODE", "AI_AGENT"];

// --- Argon2id password hashing ---

/// Argon2id parameters pinned in source so the policy survives upstream
/// crate-default changes. m = 64 MiB, t = 3, p = 4 — meets OWASP's
/// "second-recommended" preset and is well clear of the crate's m=19 MiB,
/// t=2, p=1 default.
const ARGON2_M_COST_KIB: u32 = 64 * 1024;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;

fn argon2_instance() -> argon2::Argon2<'static> {
    let params = argon2::Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None)
        .expect("static argon2 params must validate");
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
}

/// Hash `plain` with the pinned Argon2id parameters and return a PHC string
/// suitable for `Profile.lock_verifier`.
pub fn hash_password(plain: &str) -> Result<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};

    let salt = SaltString::generate(&mut OsRng);
    let argon2 = argon2_instance();
    let phc = argon2
        .hash_password(plain.as_bytes(), &salt)
        .map_err(|e| AwzarsError::Config(format!("password hashing failed: {}", e)))?
        .to_string();
    Ok(phc)
}

/// Verify `plain` against a stored Argon2id PHC string. Returns `false` for any
/// mismatch (wrong password OR malformed PHC) without distinguishing — both are
/// "this password is not valid for this profile".
///
/// Verification uses the parameters embedded in the stored PHC string, not
/// the local pinned ones, so old hashes keep working after a parameter bump.
pub fn verify_password(plain: &str, phc: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    match PasswordHash::new(phc) {
        Ok(parsed) => Argon2::default()
            .verify_password(plain.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

// --- Failed-attempt backoff ---

/// Per-(session, profile) state for rate-limiting failed unlock attempts.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FailureCounter {
    count: u32,
    /// UNIX seconds of the most recent failure; used to age the counter so
    /// that a long-quiet session doesn't carry forward yesterday's typos.
    last_failure: u64,
}

const FAILURE_RESET_SECS: u64 = 3600;
const FAILURE_BACKOFF_CAP_SECS: u64 = 60;

fn failure_path(profile: &str) -> Result<PathBuf> {
    let scope = session_scope()?;
    Ok(unlock_dir()?.join(format!("{}-{}.fails", scope.key(), profile)))
}

fn read_failure_counter(profile: &str) -> FailureCounter {
    let Ok(path) = failure_path(profile) else {
        return FailureCounter::default();
    };
    let Ok(bytes) = std::fs::read(&path) else {
        return FailureCounter::default();
    };
    let mut fc: FailureCounter = serde_json::from_slice(&bytes).unwrap_or_default();
    // Age out a stale counter so a session that typed wrong once last week
    // doesn't start its next attempt at a 60 s wait.
    if now_unix().saturating_sub(fc.last_failure) > FAILURE_RESET_SECS {
        fc = FailureCounter::default();
    }
    fc
}

fn write_failure_counter(profile: &str, fc: &FailureCounter) {
    let Ok(path) = failure_path(profile) else {
        return;
    };
    let Ok(bytes) = serde_json::to_vec(fc) else {
        return;
    };
    let _ = crate::util::atomic_write(&path, &bytes, 0o600);
}

fn clear_failure_counter(profile: &str) {
    if let Ok(path) = failure_path(profile) {
        let _ = std::fs::remove_file(&path);
    }
}

fn backoff_secs(count: u32) -> u64 {
    // Doubles per failure, capped: 2, 4, 8, 16, 32, 60, 60, …
    let raw = 2u64.saturating_pow(count.min(8));
    raw.min(FAILURE_BACKOFF_CAP_SECS)
}

/// Sleep proportionally to the current per-session failure count, then bump
/// it on disk. Call this on every failed password verify so a brute-force
/// loop pays escalating wall-clock cost — not just the original fixed 2 s.
pub fn record_failed_unlock(profile: &str) {
    let mut fc = read_failure_counter(profile);
    fc.count = fc.count.saturating_add(1);
    fc.last_failure = now_unix();
    write_failure_counter(profile, &fc);
    std::thread::sleep(Duration::from_secs(backoff_secs(fc.count)));
}

/// Clear the per-session failure counter on a successful verify or any
/// path that should reset escalation.
pub fn clear_failed_unlocks(profile: &str) {
    clear_failure_counter(profile);
}

/// Verify `plain` against `phc` for `profile_name`. On success, clears the
/// per-session failure counter and returns `Ok(())`. On failure, records
/// the attempt (which sleeps for the current backoff) and returns
/// `LockVerificationFailed`.
pub fn verify_password_or_fail(plain: &str, phc: &str, profile_name: &str) -> Result<()> {
    if verify_password(plain, phc) {
        clear_failed_unlocks(profile_name);
        Ok(())
    } else {
        record_failed_unlock(profile_name);
        Err(AwzarsError::LockVerificationFailed)
    }
}

/// Type alias for an Argon2 password input that zeros its heap on drop.
/// `dialoguer::Password::interact()` returns a plain `String` whose `Drop`
/// does **not** scrub memory, so we wrap it as soon as we own it.
pub type PasswordInput = Zeroizing<String>;

/// Whether the controlling terminal is reachable.
///
/// dialoguer reads from the *stderr* file descriptor (via `console::Term::stderr`),
/// which AWS CLI captures with `subprocess.PIPE` when invoking us as a
/// `credential_process` subprocess — so `stdin().is_terminal()` returning `true`
/// does not predict whether dialoguer will succeed. `/dev/tty` is the controlling
/// terminal, and is reachable from any subprocess that has one regardless of
/// stdio redirections.
pub fn tty_available() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

/// Prompt for a password directly on `/dev/tty`, with terminal echo disabled.
///
/// Bypasses dialoguer entirely so the prompt works even when the parent process
/// has captured stderr (AWS CLI's `credential_process` invocation, build tools,
/// any pipeline-style invocation). Echo is restored even if the read errors.
pub fn read_password_via_tty(prompt: &str) -> Result<PasswordInput> {
    super::password_prompt::read(prompt)
}

// --- Session scope ---

/// Raw `getsid(0)` for the current process. Token storage uses `session_scope`
/// so detached subprocesses can share their controlling terminal's scope.
pub fn current_sid() -> Result<u32> {
    use nix::unistd::{getsid, Pid};
    let sid = getsid(Some(Pid::from_raw(0)))
        .map_err(|e| AwzarsError::Config(format!("getsid failed: {}", e)))?;
    Ok(sid.as_raw() as u32)
}

/// Best-effort: is the session leader for `sid` still alive? (`sid` doubles as
/// the leader's PID.) Only meaningful for `SessionScope::Sid`.
fn sid_alive(sid: u32) -> bool {
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    kill(Pid::from_raw(sid as i32), None).is_ok()
}

/// The `/proc/<pid>/stat` fields the lock needs. Parsed once, past the
/// parenthesised `comm` (which may itself contain spaces or `)`), so the
/// remaining fields sit at stable offsets: zero-indexed from `state` (the 3rd
/// stat field) they are 0=state, 1=ppid, 2=pgrp, 3=session, 4=tty_nr, …,
/// 19=starttime (the 22nd stat field).
#[cfg(target_os = "linux")]
struct ProcStat {
    ppid: u32,
    session: u32,
    tty_nr: i32,
    start_time: u64,
}

#[cfg(target_os = "linux")]
impl ProcStat {
    fn read(pid: u32) -> Option<ProcStat> {
        let raw = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
        let close = raw.rfind(')')?;
        let tail = raw.get(close + 1..)?.trim_start();
        let fields: Vec<&str> = tail.split_ascii_whitespace().collect();
        Some(ProcStat {
            ppid: fields.get(1)?.parse().ok()?,
            session: fields.get(3)?.parse().ok()?,
            tty_nr: fields.get(4)?.parse().ok()?,
            start_time: fields.get(19)?.parse().ok()?,
        })
    }
}

/// Linux: session-leader start time (jiffies since boot, `/proc/<sid>/stat`
/// field 22). Binds an unlock token to a specific process incarnation so a
/// stale token can't be honoured after PID reuse hands the same SID to an
/// unrelated process. `None` on non-Linux or any IO/parse error — callers
/// treat `None` as "no extra check performed", not "process is dead".
#[cfg(target_os = "linux")]
pub fn process_start_time(pid: u32) -> Option<u64> {
    ProcStat::read(pid).map(|stat| stat.start_time)
}

/// The `proc_bsdinfo` fields the lock needs, read via
/// `proc_pidinfo(PROC_PIDTBSDINFO)` — macOS has no `/proc`, but this one call
/// yields the same ppid / controlling-tty / start-time triple.
#[cfg(target_os = "macos")]
struct ProcStat {
    ppid: u32,
    /// Controlling tty device; `NODEV` (`(dev_t)-1`) when there is none.
    tty_dev: u32,
    /// Start time in microseconds since the epoch.
    start_time: u64,
}

#[cfg(target_os = "macos")]
impl ProcStat {
    const NODEV: u32 = u32::MAX;

    fn read(pid: u32) -> Option<ProcStat> {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: `info` is a correctly sized, writable buffer for the
        // PROC_PIDTBSDINFO flavour; the return value is checked below before
        // the struct is read.
        let n = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if n != size {
            return None;
        }
        // SAFETY: proc_pidinfo filled all `size` bytes.
        let info = unsafe { info.assume_init() };
        Some(ProcStat {
            ppid: info.pbi_ppid,
            tty_dev: info.e_tdev,
            start_time: info
                .pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        })
    }

    fn has_tty(&self) -> bool {
        self.tty_dev != Self::NODEV && self.tty_dev != 0
    }
}

/// macOS: session-leader start time (µs since the epoch) — same PID-reuse
/// defence as the Linux variant, just a different clock. Tokens are only ever
/// compared against values from the same host, so the unit never mixes.
///
/// Best-effort: `proc_pidinfo` refuses processes owned by another user, and a
/// Terminal/Ghostty session leader is usually root-owned `login`, so this is
/// often `None` (no extra check — the pre-macOS-support behaviour).
#[cfg(target_os = "macos")]
pub fn process_start_time(pid: u32) -> Option<u64> {
    ProcStat::read(pid).map(|stat| stat.start_time)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn process_start_time(_pid: u32) -> Option<u64> {
    None
}

/// Maximum ancestry hops when locating the controlling terminal — a guard so
/// the walk always terminates even on a pathological `/proc`.
const SESSION_WALK_MAX_HOPS: usize = 32;

/// The session id of the nearest ancestor (starting from this process) that
/// still holds a controlling terminal — the terminal / zellij pane this
/// process tree descends from.
///
/// In agent mode Claude Code's Bash tool spawns each command in its own
/// `setsid` session with no controlling terminal, so `getsid(0)` yields a
/// fresh throwaway id per command and an unlock written by one command is
/// invisible to the next. Walking up to the first tty-owning ancestor recovers
/// the stable, per-pane session every command in that pane shares. Falls back
/// to `getsid(0)` when no ancestor owns a tty (a fully detached / headless
/// process) — i.e. the pre-fix behaviour.
#[cfg(target_os = "linux")]
pub fn terminal_session_sid() -> Result<u32> {
    let mut pid = std::process::id();
    for hop in 0..SESSION_WALK_MAX_HOPS {
        let Some(stat) = ProcStat::read(pid) else {
            tracing::debug!(
                pid,
                hop,
                "terminal_session_sid: /proc read failed; falling back to getsid(0)"
            );
            break;
        };
        if stat.tty_nr != 0 {
            tracing::debug!(
                pid,
                hop,
                sid = stat.session,
                tty_nr = stat.tty_nr,
                "terminal_session_sid: resolved via TTY-owning ancestor"
            );
            return Ok(stat.session);
        }
        if stat.ppid <= 1 {
            tracing::debug!(
                pid,
                hop,
                "terminal_session_sid: reached init with no TTY ancestor; \
                 falling back to getsid(0)"
            );
            break;
        }
        pid = stat.ppid;
    }
    let sid = current_sid()?;
    tracing::debug!(sid, "terminal_session_sid: using raw getsid(0)");
    Ok(sid)
}

/// macOS variant of the ancestry walk. `proc_bsdinfo` carries no session id,
/// so the tty-owning ancestor's session comes from `getsid(pid)`.
#[cfg(target_os = "macos")]
pub fn terminal_session_sid() -> Result<u32> {
    use nix::unistd::{getsid, Pid};
    let mut pid = std::process::id();
    for hop in 0..SESSION_WALK_MAX_HOPS {
        let Some(stat) = ProcStat::read(pid) else {
            tracing::debug!(
                pid,
                hop,
                "terminal_session_sid: proc_pidinfo failed; falling back to getsid(0)"
            );
            break;
        };
        if stat.has_tty() {
            match getsid(Some(Pid::from_raw(pid as i32))) {
                Ok(sid) => {
                    let sid = sid.as_raw() as u32;
                    tracing::debug!(
                        pid,
                        hop,
                        sid,
                        tty_dev = stat.tty_dev,
                        "terminal_session_sid: resolved via TTY-owning ancestor"
                    );
                    return Ok(sid);
                }
                Err(e) => {
                    tracing::debug!(
                        pid,
                        hop,
                        error = %e,
                        "terminal_session_sid: getsid failed; falling back to getsid(0)"
                    );
                    break;
                }
            }
        }
        if stat.ppid <= 1 {
            tracing::debug!(
                pid,
                hop,
                "terminal_session_sid: reached launchd with no TTY ancestor; \
                 falling back to getsid(0)"
            );
            break;
        }
        pid = stat.ppid;
    }
    let sid = current_sid()?;
    tracing::debug!(sid, "terminal_session_sid: using raw getsid(0)");
    Ok(sid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn terminal_session_sid() -> Result<u32> {
    let sid = current_sid()?;
    tracing::debug!(sid, "terminal_session_sid: using raw getsid(0)");
    Ok(sid)
}

/// Upper bound on an `AWZARS_SESSION_ID` override so it stays a sane filename
/// component.
const SCOPE_KEY_MAX_LEN: usize = 64;

/// A validated explicit scope key from `AWZARS_SESSION_ID`. Constrained to
/// `[A-Za-z0-9_]{1,64}`: a safe single path component (no separators, no
/// `.`/`..`), and `-`-free so the `<scope_key>-<profile>` filename always
/// splits unambiguously.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ScopeKey(String);

impl TryFrom<String> for ScopeKey {
    type Error = ();

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        let valid = (1..=SCOPE_KEY_MAX_LEN).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        valid.then_some(ScopeKey(value)).ok_or(())
    }
}

/// What an unlock/consent token is scoped to. The variant carries both the
/// on-disk filename key and the liveness strategy, so a non-PID key is never
/// fed to `kill(2)` / `/proc`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SessionScope {
    /// Controlling-terminal session id (or `getsid(0)` fallback). Liveness =
    /// `kill(sid, 0)` plus the `/proc` start-time PID-reuse binding.
    Sid(u32),
    /// Claude Code conversation id (`CLAUDE_CODE_SESSION_ID`). The stable
    /// per-agent anchor inherited by every command Claude spawns, used when no
    /// `AWZARS_SESSION_ID` override is set. Liveness = TTL + tmpfs reap only.
    Claude(ScopeKey),
    /// Explicit `AWZARS_SESSION_ID` override. Liveness = TTL + tmpfs reap only.
    Explicit(ScopeKey),
}

impl SessionScope {
    /// On-disk filename component, type-tagged so `Explicit("413124")` can
    /// never collide with `Sid(413124)`.
    fn key(&self) -> String {
        match self {
            SessionScope::Sid(sid) => format!("sid-{}", sid),
            SessionScope::Claude(key) => format!("claude-{}", key.0),
            SessionScope::Explicit(key) => format!("env-{}", key.0),
        }
    }

    /// Session-leader start time to bind into a token — `Sid` only.
    fn start_time(&self) -> Option<u64> {
        match self {
            SessionScope::Sid(sid) => process_start_time(*sid),
            SessionScope::Claude(_) | SessionScope::Explicit(_) => None,
        }
    }

    /// Best-effort GC liveness. `Explicit` has no process to probe, so TTL
    /// age-out and the tmpfs logout reap are its only reapers.
    fn is_live(&self) -> bool {
        match self {
            SessionScope::Sid(sid) => sid_alive(*sid),
            SessionScope::Claude(_) | SessionScope::Explicit(_) => true,
        }
    }

    /// Inverse of `key()` for GC over files other invocations wrote. `None`
    /// for an unrecognised tag (leave such files alone).
    fn from_key(key: &str) -> Option<SessionScope> {
        if let Some(sid) = key.strip_prefix("sid-") {
            return sid.parse().ok().map(SessionScope::Sid);
        }
        if let Some(rest) = key.strip_prefix("claude-") {
            return ScopeKey::try_from(rest.to_string())
                .ok()
                .map(SessionScope::Claude);
        }
        if let Some(rest) = key.strip_prefix("env-") {
            return ScopeKey::try_from(rest.to_string())
                .ok()
                .map(SessionScope::Explicit);
        }
        None
    }
}

/// Claude Code exports a per-conversation id into every command it spawns.
/// Used as the default unlock scope under Claude so an `awzars unlock` run from
/// the Claude prompt and the agent's later AWS calls share one scope regardless
/// of how the harness isolates each command (per-command `setsid`, per-command
/// PTY, or fully headless — none of which preserve a common controlling
/// terminal for the `/proc` walk to anchor on).
const CLAUDE_SESSION_ENV: &str = "CLAUDE_CODE_SESSION_ID";

/// Reduce an arbitrary identifier (e.g. the UUID-shaped `CLAUDE_CODE_SESSION_ID`)
/// to a valid `ScopeKey` by keeping alphanumerics and capping the length — a
/// dashed UUID collapses to its hex digits. `None` if nothing usable remains.
fn sanitize_scope_key(raw: &str) -> Option<ScopeKey> {
    let cleaned: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(SCOPE_KEY_MAX_LEN)
        .collect();
    ScopeKey::try_from(cleaned).ok()
}

/// Resolve the session scope for token storage. Priority:
///
/// 1. `AWZARS_SESSION_ID` — explicit operator override (any agent / platform).
///    A set-but-invalid value is ignored (with a warning), degrading to (2).
/// 2. `CLAUDE_CODE_SESSION_ID` — the Claude conversation, when present. The
///    stable per-agent anchor that survives per-command setsid/PTY isolation.
/// 3. Otherwise the controlling-terminal session (`terminal_session_sid`), which
///    itself falls back to `getsid(0)` when no ancestor owns a tty.
fn session_scope() -> Result<SessionScope> {
    if let Some(raw) = std::env::var_os("AWZARS_SESSION_ID") {
        match raw
            .into_string()
            .map_err(|_| ())
            .and_then(ScopeKey::try_from)
        {
            Ok(key) => return Ok(SessionScope::Explicit(key)),
            Err(()) => {
                tracing::warn!("AWZARS_SESSION_ID is set but not [A-Za-z0-9_]{{1,64}}; ignoring it")
            }
        }
    }
    if let Some(key) = std::env::var_os(CLAUDE_SESSION_ENV)
        .and_then(|raw| raw.into_string().ok())
        .and_then(|raw| sanitize_scope_key(&raw))
    {
        return Ok(SessionScope::Claude(key));
    }
    Ok(SessionScope::Sid(terminal_session_sid()?))
}

/// The kind of session an unlock would be scoped to, for user-facing text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    /// The terminal session (`sid-`).
    Terminal,
    /// The Claude Code session (`claude-`).
    ClaudeCode,
    /// The `AWZARS_SESSION_ID` session (`env-`).
    Explicit,
}

impl ScopeKind {
    /// The session an unlock in this process applies to.
    pub fn label(self) -> &'static str {
        match self {
            ScopeKind::Terminal => "this terminal session",
            ScopeKind::ClaudeCode => "this Claude Code session",
            ScopeKind::Explicit => "this AWZARS_SESSION_ID session",
        }
    }
}

/// The kind of scope [`session_scope`] resolves to here. Falls back to
/// `Terminal` when the scope cannot be resolved.
pub fn current_scope_kind() -> ScopeKind {
    match session_scope() {
        Ok(SessionScope::Claude(_)) => ScopeKind::ClaudeCode,
        Ok(SessionScope::Explicit(_)) => ScopeKind::Explicit,
        _ => ScopeKind::Terminal,
    }
}

/// How to unlock `profile` so that a token counts in a `kind` scope.
/// `allow_ai` adds `--allow-ai`; `password` means the unlock asks for the
/// profile's password, which needs a terminal.
fn unlock_hint(profile: &str, kind: ScopeKind, allow_ai: bool, password: bool) -> String {
    let command = format!(
        "awzars --profile {}{}",
        profile,
        if allow_ai {
            " unlock --allow-ai"
        } else {
            " unlock"
        }
    );
    match kind {
        ScopeKind::ClaudeCode if password => format!(
            "{}A command run from Claude Code cannot prompt for the password. Run \
             `! echo $CLAUDE_CODE_SESSION_ID` in this Claude Code session to get its id, \
             then in a terminal run `CLAUDE_CODE_SESSION_ID=<id> {}`.",
            if allow_ai {
                "The profile is password-locked. "
            } else {
                ""
            },
            command
        ),
        ScopeKind::ClaudeCode => format!(
            "Run `{}` inside this Claude Code session (for example with the `!` prefix) \
             to grant AI access for this conversation. An unlock run in another terminal \
             does not apply here.",
            command
        ),
        ScopeKind::Explicit if allow_ai => format!(
            "Run `{}` with the same AWZARS_SESSION_ID set to grant AI access for that session.",
            command
        ),
        ScopeKind::Explicit => format!(
            "Run `{}` interactively with the same AWZARS_SESSION_ID set to unlock for that \
             session.",
            command
        ),
        ScopeKind::Terminal if allow_ai => format!(
            "Run `{}` to grant AI access for this terminal session.",
            command
        ),
        ScopeKind::Terminal => format!(
            "Run `{}` interactively to unlock for this terminal session.",
            command
        ),
    }
}

// --- Boot binding ---

/// A boot id is a dashed UUID: 36 characters of hex digits and `-`.
const BOOT_ID_LEN: usize = 36;

fn is_well_formed_boot_id(id: &str) -> bool {
    id.len() == BOOT_ID_LEN && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Linux: the kernel's per-boot random UUID.
#[cfg(target_os = "linux")]
fn read_boot_id() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|raw| raw.trim().to_string())
}

/// macOS: `kern.bootsessionuuid`, a UUID generated at each boot.
#[cfg(target_os = "macos")]
fn read_boot_id() -> Option<String> {
    const NAME: &[u8] = b"kern.bootsessionuuid\0";
    let mut buf = [0u8; 64];
    let mut len: libc::size_t = buf.len();
    // SAFETY: `NAME` is NUL-terminated; `buf` is writable for `len` bytes and
    // the kernel writes at most `len` bytes, storing the written size back in
    // `len` (checked against the buffer below). No new value is set.
    let rc = unsafe {
        libc::sysctlbyname(
            NAME.as_ptr().cast(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len > buf.len() {
        return None;
    }
    let raw = buf[..len].split(|&b| b == 0).next()?;
    std::str::from_utf8(raw)
        .ok()
        .map(|id| id.trim().to_string())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_boot_id() -> Option<String> {
    None
}

/// Identifier of the current boot, read once per process. `None` when the
/// platform offers none or the value is not a well-formed UUID; session
/// unlock is then unavailable (see `require_boot_id`).
pub fn current_boot_id() -> Option<&'static str> {
    static BOOT_ID: OnceLock<Option<String>> = OnceLock::new();
    BOOT_ID
        .get_or_init(|| read_boot_id().filter(|id| is_well_formed_boot_id(id)))
        .as_deref()
}

/// Unwrap a boot id, failing closed: without one, no token is minted or
/// honoured.
fn require_boot_id(boot: Option<&str>) -> Result<&str> {
    boot.ok_or(AwzarsError::SessionUnlockUnavailable)
}

/// `Ok` if session unlock tokens can be used on this host. Lets `unlock`
/// refuse before prompting for anything.
pub fn ensure_session_unlock_available() -> Result<()> {
    require_boot_id(current_boot_id()).map(|_| ())
}

// --- Unlock token storage ---

/// Where session unlock tokens live. Prefers `$XDG_RUNTIME_DIR/awzars/sessions/`
/// (tmpfs, auto-reaped on logout). Falls back to `~/.cache/awzars/sessions/`.
pub fn unlock_dir() -> Result<PathBuf> {
    let base = if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(xdg)
    } else {
        directories::ProjectDirs::from("com", "awzars", "awzars")
            .ok_or_else(|| {
                AwzarsError::Config("could not determine cache directory for unlock tokens".into())
            })?
            .cache_dir()
            .to_path_buf()
    };
    let dir = base.join("awzars").join("sessions");
    // Idempotent: create_dir_all returns Ok if the target already exists,
    // closing the TOCTOU race between the existence check and the mkdir
    // when several processes (or parallel tests) hit this in lockstep.
    std::fs::create_dir_all(&dir)?;
    // Symlink-safe chmod: refuse to follow a symlink at the leaf so a
    // same-UID actor can't redirect the 0o700 onto something outside the
    // session-token directory. Best-effort — a permissions error here is
    // not fatal, the writes that follow are mode-pinned via atomic_write.
    let _ = crate::util::enforce_perms_no_symlink(&dir, 0o700);
    Ok(dir)
}

fn token_path(scope: &SessionScope, profile: &str) -> Result<PathBuf> {
    Ok(unlock_dir()?.join(format!("{}-{}.json", scope.key(), profile)))
}

/// Token format version written by this build. Tokens with a lower version
/// predate the lock-verifier binding and are never honoured.
const UNLOCK_TOKEN_VERSION: u8 = 2;

/// Domain-separation prefix for `verifier_fingerprint`.
const VERIFIER_FP_DOMAIN: &[u8] = b"awzars-unlock-verifier-v1\0";

/// Fingerprint of a profile's lock verifier (PHC string), stored in a token so
/// it only counts while the profile still holds the verifier it was minted
/// under. Truncated SHA-256 (128 bits) in hex: an equality tag, not a secret.
fn verifier_fingerprint(phc: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(VERIFIER_FP_DOMAIN);
    hasher.update(phc.as_bytes());
    hasher
        .finalize()
        .iter()
        .take(16)
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// In-session approval record. Existence (under the current SID) means the
/// terminal session has cleared the gate for this profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockToken {
    /// Token format version (`UNLOCK_TOKEN_VERSION`). Absent (`0`) in tokens
    /// written by older builds, which are rejected on read.
    #[serde(default)]
    pub v: u8,
    pub profile: String,
    /// Type-tagged session-scope key (`sid-<n>` or `env-<key>`) this token is
    /// bound to. Compared verbatim against the current scope on read.
    pub scope_key: String,
    /// Seconds since UNIX_EPOCH.
    pub created_at: u64,
    pub ttl_secs: u64,
    /// `true` if the user explicitly opted this session into AI use.
    pub allow_ai: bool,
    /// `true` if the token was issued after a password verification (locked
    /// profile). `false` for consent-only tokens on unlocked profiles.
    pub password_unlocked: bool,
    /// Session-leader process start time (jiffies since boot, from
    /// `/proc/<sid>/stat` field 22), recorded ONLY for `sid-` scoped tokens.
    /// When present and the current session-leader's start time differs, the
    /// token is rejected — this defeats stale tokens being honoured after PID
    /// reuse. `None` for `env-` scoped tokens and on non-Linux; the check then
    /// degrades to scope-key + TTL, matching pre-fix behaviour.
    #[serde(default)]
    pub start_time: Option<u64>,
    /// `verifier_fingerprint` of the profile's lock verifier when the token
    /// was minted; `None` if the profile had no password lock. `enforce`
    /// requires it to match the profile's current verifier, so a token stops
    /// counting once the lock is set, changed or removed.
    #[serde(default)]
    pub verifier_fp: Option<String>,
    /// `current_boot_id` when the token was minted. A token is only honoured
    /// within the same boot; GC removes tokens from other boots.
    #[serde(default)]
    pub boot_id: Option<String>,
}

impl UnlockToken {
    fn is_expired(&self, now: u64) -> bool {
        // `ttl_secs == 0` is the "never expires" sentinel set by
        // `awzars unlock --no-expire`. The token still dies with the session
        // (tmpfs reap on logout + SID liveness check in `gc_stale_unlocks`).
        if self.ttl_secs == 0 {
            return false;
        }
        now >= self.created_at.saturating_add(self.ttl_secs)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Persist an unlock/consent token for the current session. `verifier` is the
/// profile's current `lock_verifier` (`None` for an unlocked profile); the
/// token is bound to it and to the current boot. Fails with
/// `SessionUnlockUnavailable` when the boot cannot be identified.
pub fn write_unlock(
    profile: &str,
    ttl_secs: u64,
    allow_ai: bool,
    password_unlocked: bool,
    verifier: Option<&str>,
) -> Result<UnlockToken> {
    write_unlock_in_boot(
        profile,
        ttl_secs,
        allow_ai,
        password_unlocked,
        verifier,
        current_boot_id(),
    )
}

fn write_unlock_in_boot(
    profile: &str,
    ttl_secs: u64,
    allow_ai: bool,
    password_unlocked: bool,
    verifier: Option<&str>,
    boot: Option<&str>,
) -> Result<UnlockToken> {
    let boot = require_boot_id(boot)?;
    let scope = session_scope()?;
    let token = UnlockToken {
        v: UNLOCK_TOKEN_VERSION,
        profile: profile.to_string(),
        scope_key: scope.key(),
        created_at: now_unix(),
        ttl_secs,
        allow_ai,
        password_unlocked,
        start_time: scope.start_time(),
        verifier_fp: verifier.map(verifier_fingerprint),
        boot_id: Some(boot.to_string()),
    };
    let path = token_path(&scope, profile)?;
    let bytes = serde_json::to_vec(&token)?;
    crate::util::atomic_write(&path, &bytes, 0o600)?;
    Ok(token)
}

/// Load the current session's unlock token for `profile`, if it exists, the
/// SID matches, it was minted in the current boot, and it has not expired.
pub fn read_valid_unlock(profile: &str) -> Option<UnlockToken> {
    read_valid_unlock_in_boot(profile, current_boot_id())
}

fn read_valid_unlock_in_boot(profile: &str, boot: Option<&str>) -> Option<UnlockToken> {
    // No boot id: nothing can be checked, so nothing is honoured.
    let boot = boot?;
    let scope = session_scope().ok()?;
    let path = token_path(&scope, profile).ok()?;
    let bytes = std::fs::read(&path).ok()?;
    let token: UnlockToken = serde_json::from_slice(&bytes).ok()?;
    if token.scope_key != scope.key() || token.profile != profile {
        return None;
    }
    // Tokens from an older format carry no lock binding; never honour them.
    if token.v < UNLOCK_TOKEN_VERSION {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    // Minted in another boot (or without a boot id): never honoured.
    if token.boot_id.as_deref() != Some(boot) {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    // PID-reuse defence (sid- scope only): if the token recorded a
    // session-leader start time, the current leader must match it. Mismatch =
    // the original process is gone and the kernel handed its SID to something
    // new. For env- scope both sides are `None` and this is a no-op.
    if let Some(recorded) = token.start_time {
        match scope.start_time() {
            Some(now_start) if now_start != recorded => {
                let _ = std::fs::remove_file(&path);
                return None;
            }
            _ => {}
        }
    }
    if token.is_expired(now_unix()) {
        let _ = std::fs::remove_file(&path);
        return None;
    }
    Some(token)
}

/// Remove the current session's unlock token for `profile`, if any.
pub fn remove_unlock(profile: &str) -> Result<()> {
    let scope = session_scope()?;
    let path = token_path(&scope, profile)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The profile a `<scope_key>-<profile>` file stem belongs to, or `None` when
/// the stem does not start with a well-formed scope key. Scope values are
/// `-`-free, so the split is unambiguous: `env-x-a-b` is profile `a-b`, never
/// `b`.
fn profile_from_stem(stem: &str) -> Option<&str> {
    let key = scope_key_from_stem(stem)?;
    SessionScope::from_key(&key)?;
    stem.get(key.len() + 1..)
        .filter(|profile| !profile.is_empty())
}

/// Remove every session token (unlock and AI consent) and failed-attempt
/// counter for `profile`, across all session scopes. Called when the
/// profile's lock is set, changed or removed and when the profile is deleted,
/// so no session keeps access granted under the previous state.
///
/// Only regular files named exactly `<scope_key>-<profile>.json` / `.fails`
/// are removed; symlinks, directories and unrecognised names are left alone.
/// Attempts every match and returns the first removal error, if any.
pub fn revoke_all_unlocks(profile: &str) -> Result<()> {
    let dir = unlock_dir()?;
    let mut first_err = None;
    for entry in std::fs::read_dir(&dir)?.flatten() {
        // `DirEntry::file_type` does not follow symlinks.
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(stem) = name
            .strip_suffix(".json")
            .or_else(|| name.strip_suffix(".fails"))
        else {
            continue;
        };
        if profile_from_stem(stem) != Some(profile) {
            continue;
        }
        match std::fs::remove_file(entry.path()) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    match first_err {
        Some(e) => Err(e.into()),
        None => Ok(()),
    }
}

/// Read at most `max` bytes from `path`. Returns `Err` on any IO error or
/// if the file exceeds the cap. Used by `gc_stale_unlocks` to keep a
/// hostile / corrupt file in the session dir from blowing up the GC pass.
fn read_capped(path: &std::path::Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    let read = (&mut file).take(max + 1).read_to_end(&mut buf)?;
    if read as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds gc read cap",
        ));
    }
    Ok(buf)
}

/// Recover the `<tag>-<value>` scope key from a `<scope_key>-<profile>` file
/// stem. The value (sid digits or an `AWZARS_SESSION_ID`) is `-`-free, so the
/// first `-` after the tag ends it and the remainder is the profile name.
fn scope_key_from_stem(stem: &str) -> Option<String> {
    ["sid", "claude", "env"].into_iter().find_map(|tag| {
        let value = stem.strip_prefix(&format!("{}-", tag))?.split('-').next()?;
        (!value.is_empty()).then(|| format!("{}-{}", tag, value))
    })
}

/// Best-effort: drop tokens whose session is no longer alive. Called from
/// interactive `unlock` / `lock` commands so stale entries don't pile up
/// across reboots when XDG_RUNTIME_DIR is missing.
///
/// Two file shapes live in this directory:
///
/// - `<scope_key>-<profile>.json`  — an `UnlockToken`
/// - `<scope_key>-<profile>.fails` — a `FailureCounter` (per-session backoff)
///
/// where `<scope_key>` is `sid-<n>` or `env-<key>`. A `sid-` scope is reaped
/// when its session leader dies; an `env-` scope only ages out. Tokens are
/// also reaped on TTL expiry or when minted in another boot (or without a
/// boot id); failure counters on age-out only.
pub fn gc_stale_unlocks() {
    gc_stale_unlocks_in_boot(current_boot_id());
}

fn gc_stale_unlocks_in_boot(boot: Option<&str>) {
    /// Hard cap on bytes read from any session-dir file during GC. Real
    /// tokens and failure counters are tens of bytes; an unbounded read
    /// would let a same-UID actor plant a multi-GB file and OOM the gc
    /// pass. 8 KiB leaves comfortable headroom.
    const MAX_GC_FILE_BYTES: u64 = 8 * 1024;

    let Ok(dir) = unlock_dir() else { return };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(bytes) = read_capped(&path, MAX_GC_FILE_BYTES) else {
            continue;
        };

        // Dispatch on extension so unrelated future files don't get touched.
        match path.extension().and_then(|s| s.to_str()) {
            Some("json") => {
                let Ok(token) = serde_json::from_slice::<UnlockToken>(&bytes) else {
                    // Parse failure: leave alone rather than silently deleting.
                    continue;
                };
                // Reap if the recorded scope's session leader is gone, or the
                // token has expired. An unparseable scope key (e.g. a legacy
                // untagged file) is left to age out via the TTL check.
                let scope_dead =
                    SessionScope::from_key(&token.scope_key).is_some_and(|scope| !scope.is_live());
                // Only judged when the current boot is known.
                let other_boot = boot.is_some_and(|cur| token.boot_id.as_deref() != Some(cur));
                if scope_dead || other_boot || token.is_expired(now_unix()) {
                    let _ = std::fs::remove_file(&path);
                }
            }
            Some("fails") => {
                let Ok(fc) = serde_json::from_slice::<FailureCounter>(&bytes) else {
                    continue;
                };
                // Filename shape `<scope_key>-<profile>.fails`; recover the
                // tagged scope key to liveness-check it. Unparseable shape →
                // rely on age-out alone.
                let scope_dead = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(scope_key_from_stem)
                    .and_then(|key| SessionScope::from_key(&key))
                    .is_some_and(|scope| !scope.is_live());
                let aged_out = now_unix().saturating_sub(fc.last_failure) > FAILURE_RESET_SECS;
                if scope_dead || aged_out {
                    let _ = std::fs::remove_file(&path);
                }
            }
            _ => {
                // Unknown extension: leave alone.
            }
        }
    }
}

// --- AI context detection ---

/// Return the first AI marker name found in the environment, or `None`.
pub fn is_ai_context(markers: &[String]) -> Option<String> {
    for m in markers {
        if std::env::var_os(m).is_some() {
            return Some(m.clone());
        }
    }
    None
}

/// Resolve effective markers for `profile`. An explicit empty `Some(vec![])`
/// disables AI detection for that profile.
pub fn effective_markers(profile: &Profile) -> Vec<String> {
    match &profile.lock_ai_markers {
        Some(v) => v.clone(),
        None => DEFAULT_AI_MARKERS.iter().map(|s| s.to_string()).collect(),
    }
}

/// Return the environment variable that marks `profile`'s caller as an AI
/// agent, or `None`.
///
/// The profile's markers ([`effective_markers`]) are checked first. A profile
/// on the default list also runs `is-ai-agent`, which knows the variables many
/// coding agents set (Codex, Cursor, Gemini CLI, Copilot and others). Only the
/// environment is read, never the filesystem. Setting `lock_ai_markers`
/// replaces both, so an empty list still turns detection off.
pub fn detect_ai_context(profile: &Profile) -> Option<String> {
    detect_ai_context_with(profile, |name| {
        std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
    })
}

fn detect_ai_context_with<E>(profile: &Profile, env: E) -> Option<String>
where
    E: Fn(&str) -> Option<String>,
{
    if let Some(marker) = effective_markers(profile)
        .into_iter()
        .find(|m| env(m).is_some())
    {
        return Some(marker);
    }
    if profile.lock_ai_markers.is_some() {
        return None;
    }
    known_agent_marker(env)
}

/// Name of the variable through which `is-ai-agent` recognised an agent. The
/// value is never returned: some agents put session IDs in it.
fn known_agent_marker<E>(env: E) -> Option<String>
where
    E: Fn(&str) -> Option<String>,
{
    let agent = is_ai_agent::detect_with(env, |_| false)?;
    Some(match agent.signal {
        is_ai_agent::Signal::EnvVar { name, .. } => name.to_string(),
        _ => agent.name.to_string(),
    })
}

/// The profile the gate checks when `login` overrides the stored tenant, app
/// or role. Persistent AI consent (`allow_ai`) covers only the stored
/// identity, so an override turns it off for that call and the gate asks
/// again.
pub fn gate_profile(profile: &Profile, identity_overridden: bool) -> Cow<'_, Profile> {
    if identity_overridden && profile.allow_ai {
        Cow::Owned(Profile {
            allow_ai: false,
            ..profile.clone()
        })
    } else {
        Cow::Borrowed(profile)
    }
}

/// Hard cap (in hours) on any resolved unlock TTL, mirroring the CLI ratchet
/// in `cli::args::LOCK_TTL_HARD_CAP_HOURS`. Pinned here too so the
/// profile-stored override (`Profile.lock_ttl_hours`) cannot quietly defeat
/// the ratchet by setting an absurd value (e.g. 87600 = 10 years) directly
/// in `config.toml`.
const RESOLVED_TTL_HARD_CAP_HOURS: u64 = 720;

/// Resolve the TTL for an unlock, in seconds. Priority is CLI override,
/// then profile setting, then `DEFAULT_TTL_HOURS`. The resolved value is
/// clamped to `RESOLVED_TTL_HARD_CAP_HOURS` (30 days) so that an
/// out-of-band edit to `Profile.lock_ttl_hours` cannot effectively turn
/// the lock into a one-time PIN; a `tracing::warn!` records the clamp
/// for the operator.
pub fn resolve_ttl_secs(cli_hours: Option<u64>, profile: &Profile) -> u64 {
    let raw = cli_hours
        .or(profile.lock_ttl_hours)
        .unwrap_or(DEFAULT_TTL_HOURS);
    let hours = if raw > RESOLVED_TTL_HARD_CAP_HOURS {
        tracing::warn!(
            "unlock TTL {} h exceeds hard cap of {} h; clamping",
            raw,
            RESOLVED_TTL_HARD_CAP_HOURS
        );
        RESOLVED_TTL_HARD_CAP_HOURS
    } else {
        raw
    };
    hours.saturating_mul(3600)
}

// --- Gate ---

/// Outcome of an inline gate check that may consume user input on a TTY.
pub enum GateOutcome {
    /// No action needed.
    NotLocked,
    /// Existing token cleared the gate.
    AlreadyUnlocked,
    /// Inline password prompt cleared the gate and a token was written.
    UnlockedNow { allow_ai: bool },
    /// One-shot AI consent prompt cleared the gate; no token written. Next
    /// invocation will prompt again. Caller asked not to persist.
    ConsentedOnce,
}

/// Verify a credential operation may proceed for `profile_name`.
///
/// `allow_inline_prompt = true` permits an inline TTY prompt (password for a
/// locked profile when no AI is detected; y/N consent for an unlocked
/// profile under AI). Password input uses the controlling TTY; AI consent
/// requires terminal stdin and stderr. Otherwise an actionable error is returned.
///
/// `persist_consent` only affects the unlocked-profile + AI consent path.
/// `false` (default for `login`/`list-roles`) means the y/N prompt fires on
/// every invocation. `true` writes a session token after the first "yes" so
/// subsequent calls under the same session ID skip the prompt.
///
/// Fails with `SessionUnlockUnavailable` whenever the gate applies but the
/// current boot cannot be identified: no token is honoured or minted then.
pub fn enforce(
    profile_name: &str,
    profile: &Profile,
    allow_inline_prompt: bool,
    persist_consent: bool,
) -> Result<GateOutcome> {
    enforce_in_boot(
        profile_name,
        profile,
        allow_inline_prompt,
        persist_consent,
        current_boot_id(),
    )
}

fn enforce_in_boot(
    profile_name: &str,
    profile: &Profile,
    allow_inline_prompt: bool,
    persist_consent: bool,
    boot: Option<&str>,
) -> Result<GateOutcome> {
    let ai_marker = detect_ai_context(profile);

    // Fast path: nothing to enforce.
    if profile.lock_verifier.is_none() && (ai_marker.is_none() || profile.allow_ai) {
        return Ok(GateOutcome::NotLocked);
    }

    let boot = require_boot_id(boot)?;
    let token = read_valid_unlock_in_boot(profile_name, Some(boot));

    // Locked profile must have a password-derived token. Ask-every-time is
    // not applied here: re-typing a password on every aws call would be
    // unworkable, so a successful inline password prompt always writes a
    // session token (subject to the configured TTL).
    if let Some(phc) = profile.lock_verifier.as_deref() {
        // The token must have been minted under the profile's current lock.
        let current_fp = verifier_fingerprint(phc);
        let token_ok = token.as_ref().is_some_and(|t| {
            t.password_unlocked
                && t.verifier_fp.as_deref() == Some(current_fp.as_str())
                && (ai_marker.is_none() || t.allow_ai)
        });

        if token_ok {
            return Ok(GateOutcome::AlreadyUnlocked);
        }

        // No valid token — refuse, even if a TTY is attached. Inline password
        // prompts under AI gaze are a footgun; keep the unlock flow explicit.
        if let Some(marker) = ai_marker {
            return Err(AwzarsError::AiContextBlocked {
                profile: profile_name.to_string(),
                marker,
                hint: unlock_hint(profile_name, current_scope_kind(), true, true),
            });
        }

        // No AI: optionally inline-prompt for password, otherwise refuse.
        // Read directly from /dev/tty rather than via dialoguer so the prompt
        // works under credential-process (AWS CLI captures the subprocess
        // stderr, which is the file descriptor dialoguer reads from).
        if allow_inline_prompt && tty_available() {
            let pw =
                read_password_via_tty(&format!("Password for awzars profile '{}'", profile_name))?;
            verify_password_or_fail(&pw, phc, profile_name)?;
            let ttl = resolve_ttl_secs(None, profile);
            write_unlock_in_boot(profile_name, ttl, false, true, Some(phc), Some(boot))?;
            return Ok(GateOutcome::UnlockedNow { allow_ai: false });
        }

        return Err(AwzarsError::LockedProfile {
            profile: profile_name.to_string(),
            hint: unlock_hint(profile_name, current_scope_kind(), false, true),
        });
    }

    // Unlocked profile + AI marker detected.
    //
    // Default behaviour is "ask every time": the y/N prompt fires on every
    // invocation and the answer is NOT persisted. The caller can opt into
    // session-scoped remembering by passing `persist_consent = true`
    // (typically driven by the user's `--session-remember` flag).
    // A consent token minted while the profile had a password lock does not
    // carry over once that lock is removed.
    let consent_ok = token
        .as_ref()
        .is_some_and(|t| t.allow_ai && t.verifier_fp.is_none());
    if consent_ok {
        return Ok(GateOutcome::AlreadyUnlocked);
    }

    // AI tools may capture stdin; AWS CLI can inherit terminal stdin while
    // piping stderr. Dialoguer requires stderr to be a terminal as well.
    if allow_inline_prompt && std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
        let marker = ai_marker.expect("checked above");
        let prompt = if persist_consent {
            format!(
                "AI context detected ({}). Allow AI agents to use AWS credentials \
                 for profile '{}' for the rest of {}?",
                marker,
                profile_name,
                current_scope_kind().label()
            )
        } else {
            format!(
                "AI context detected ({}). Allow this single AWS use for profile '{}'? \
                 (will ask again next time; pass --session-remember to persist)",
                marker, profile_name
            )
        };
        let answer = dialoguer::Confirm::new()
            .with_prompt(prompt)
            .default(false)
            .interact()
            .map_err(|e| AwzarsError::Dialog(e.to_string()))?;
        if !answer {
            return Err(AwzarsError::AiContextBlocked {
                profile: profile_name.to_string(),
                marker,
                hint: unlock_hint(profile_name, current_scope_kind(), true, false),
            });
        }
        if persist_consent {
            let ttl = resolve_ttl_secs(None, profile);
            write_unlock_in_boot(profile_name, ttl, true, false, None, Some(boot))?;
            return Ok(GateOutcome::UnlockedNow { allow_ai: true });
        }
        return Ok(GateOutcome::ConsentedOnce);
    }

    Err(AwzarsError::AiContextBlocked {
        profile: profile_name.to_string(),
        marker: ai_marker.expect("checked above"),
        hint: unlock_hint(profile_name, current_scope_kind(), true, false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[cfg(unix)]
    #[test]
    fn ai_consent_with_terminal_stdin_and_piped_stderr_is_actionable() {
        const CHILD_MARKER: &str = "AWZARS_CONSENT_PIPE_TEST";
        if std::env::var_os(CHILD_MARKER).is_some() {
            assert!(std::io::stdin().is_terminal());
            assert!(!std::io::stderr().is_terminal());
            let profile = Profile {
                lock_ai_markers: Some(vec![CHILD_MARKER.into()]),
                ..Default::default()
            };
            let result = enforce(
                &format!("consent_{}", uuid::Uuid::new_v4()),
                &profile,
                true,
                false,
            );
            assert!(matches!(result, Err(AwzarsError::AiContextBlocked { .. })));
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let terminal = nix::pty::openpty(None, None).unwrap();
        let input = std::fs::File::from(terminal.slave);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "auth::lock::tests::ai_consent_with_terminal_stdin_and_piped_stderr_is_actionable",
            ])
            .env(CHILD_MARKER, "1")
            .env("XDG_RUNTIME_DIR", directory.path())
            .stdin(input)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Serialize tests that mutate process-global env vars. `cargo test`
    /// runs each test in a thread by default; without this, two tests both
    /// calling `set_var("XDG_RUNTIME_DIR", ...)` race and one observes the
    /// other's tempdir.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard {
        _tmp: tempfile::TempDir,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    fn temp_xdg() -> EnvGuard {
        let lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let tmp = tempfile::tempdir().expect("tempdir");
        std::env::set_var("XDG_RUNTIME_DIR", tmp.path());
        // Tests exercising the default (sid) scope must not inherit an
        // AWZARS_SESSION_ID or CLAUDE_CODE_SESSION_ID from the surrounding
        // shell (cargo test under Claude Code has the latter set), which would
        // flip the scope to Explicit/Claude and (e.g.) drop the start_time the
        // Linux tests assert. Tests that want those scopes set the vars back.
        std::env::remove_var("AWZARS_SESSION_ID");
        std::env::remove_var("CLAUDE_CODE_SESSION_ID");
        EnvGuard {
            _tmp: tmp,
            _lock: lock,
        }
    }

    /// Stand-in PHC strings: tokens bind to a hash of the verifier string, so
    /// the gate tests need no (slow) real Argon2 hash.
    const TEST_VERIFIER: &str = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$first";
    const TEST_VERIFIER_2: &str = "$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$second";

    /// A password-locked profile with AI detection disabled, so the gate's
    /// answer depends only on the token (cargo test may run under an agent).
    fn locked_profile(verifier: &str) -> Profile {
        Profile {
            lock_verifier: Some(verifier.into()),
            lock_ai_markers: Some(vec![]),
            ..Default::default()
        }
    }

    fn is_already_unlocked(outcome: Result<GateOutcome>) -> bool {
        matches!(outcome, Ok(GateOutcome::AlreadyUnlocked))
    }

    #[test]
    fn persistent_ai_consent_crosses_sessions_but_preserves_password_lock() {
        let _guard = temp_xdg();
        const MARKER: &str = "AWZARS_PERSISTENT_AI_TEST";
        std::env::set_var(MARKER, "1");
        let mut profile = Profile {
            allow_ai: true,
            lock_ai_markers: Some(vec![MARKER.into()]),
            ..Default::default()
        };
        for session in ["first", "second"] {
            std::env::set_var("AWZARS_SESSION_ID", session);
            assert!(matches!(
                enforce_in_boot("persistent", &profile, false, false, None),
                Ok(GateOutcome::NotLocked)
            ));
        }
        profile.allow_ai = false;
        assert!(matches!(
            enforce("persistent", &profile, false, false),
            Err(AwzarsError::AiContextBlocked { .. })
        ));
        profile.allow_ai = true;
        profile.lock_verifier = Some(TEST_VERIFIER.into());
        assert!(enforce("persistent", &profile, false, false).is_err());
        write_unlock("persistent", 3600, false, true, Some(TEST_VERIFIER)).unwrap();
        assert!(enforce("persistent", &profile, false, false).is_err());
        write_unlock("persistent", 3600, true, true, Some(TEST_VERIFIER)).unwrap();
        assert!(is_already_unlocked(enforce(
            "persistent",
            &profile,
            false,
            false
        )));
        profile.lock_verifier = Some(TEST_VERIFIER_2.into());
        assert!(enforce("persistent", &profile, false, false).is_err());
        profile.lock_verifier = Some(TEST_VERIFIER.into());
        std::env::set_var("AWZARS_SESSION_ID", "third");
        assert!(enforce("persistent", &profile, false, false).is_err());
        std::env::remove_var(MARKER);
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[test]
    fn refusals_say_how_to_unlock_in_the_scope_that_was_checked() {
        const MARKER: &str = "AWZARS_HINT_TEST_MARKER";
        let _g = temp_xdg();
        std::env::set_var(MARKER, "1");
        let prof = format!("hint_{}", std::process::id());
        let unlocked = Profile {
            lock_ai_markers: Some(vec![MARKER.into()]),
            ..Default::default()
        };
        let locked_ai = Profile {
            lock_verifier: Some(TEST_VERIFIER.into()),
            lock_ai_markers: Some(vec![MARKER.into()]),
            ..Default::default()
        };
        let locked = locked_profile(TEST_VERIFIER);
        let message = |profile: &Profile| match enforce(&prof, profile, false, false) {
            Err(error) => error.to_string(),
            Ok(_) => panic!("expected a refusal"),
        };
        let ai = format!("AI context detected ({MARKER}) for profile '{prof}'.");
        let password = format!("Profile '{prof}' is password-locked.");

        // Terminal scope: the wording is unchanged.
        assert_eq!(current_scope_kind(), ScopeKind::Terminal);
        let terminal_ai = format!(
            "{ai} Run `awzars --profile {prof} unlock --allow-ai` to grant AI access \
             for this terminal session."
        );
        assert_eq!(message(&unlocked), terminal_ai);
        assert_eq!(message(&locked_ai), terminal_ai);
        assert_eq!(
            message(&locked),
            format!(
                "{password} Run `awzars --profile {prof} unlock` interactively to unlock \
                 for this terminal session."
            )
        );

        // Claude Code scope: an unlock from another terminal does not count,
        // and a `!` command has no terminal for a password prompt.
        std::env::set_var(
            "CLAUDE_CODE_SESSION_ID",
            "11111111-2222-3333-4444-aaaaaaaaaaaa",
        );
        assert_eq!(current_scope_kind(), ScopeKind::ClaudeCode);
        assert_eq!(
            message(&unlocked),
            format!(
                "{ai} Run `awzars --profile {prof} unlock --allow-ai` inside this Claude \
                 Code session (for example with the `!` prefix) to grant AI access for \
                 this conversation. An unlock run in another terminal does not apply here."
            )
        );
        let claude_password = "A command run from Claude Code cannot prompt for the \
             password. Run `! echo $CLAUDE_CODE_SESSION_ID` in this Claude Code session to \
             get its id, then in a terminal run `CLAUDE_CODE_SESSION_ID=<id> awzars";
        assert_eq!(
            message(&locked_ai),
            format!(
                "{ai} The profile is password-locked. {claude_password} --profile {prof} \
                 unlock --allow-ai`."
            )
        );
        assert_eq!(
            message(&locked),
            format!("{password} {claude_password} --profile {prof} unlock`.")
        );

        // AWZARS_SESSION_ID scope: the unlock needs the same value.
        std::env::set_var("AWZARS_SESSION_ID", "hint_test");
        assert_eq!(current_scope_kind(), ScopeKind::Explicit);
        let explicit_ai = format!(
            "{ai} Run `awzars --profile {prof} unlock --allow-ai` with the same \
             AWZARS_SESSION_ID set to grant AI access for that session."
        );
        assert_eq!(message(&unlocked), explicit_ai);
        assert_eq!(message(&locked_ai), explicit_ai);
        assert_eq!(
            message(&locked),
            format!(
                "{password} Run `awzars --profile {prof} unlock` interactively with the \
                 same AWZARS_SESSION_ID set to unlock for that session."
            )
        );

        std::env::remove_var("AWZARS_SESSION_ID");
        std::env::remove_var("CLAUDE_CODE_SESSION_ID");
        std::env::remove_var(MARKER);
    }

    #[test]
    fn scope_labels_name_each_session_kind() {
        assert_eq!(ScopeKind::Terminal.label(), "this terminal session");
        assert_eq!(ScopeKind::ClaudeCode.label(), "this Claude Code session");
        assert_eq!(
            ScopeKind::Explicit.label(),
            "this AWZARS_SESSION_ID session"
        );
    }

    #[test]
    fn verifier_fingerprint_is_stable_and_distinct() {
        let fp = verifier_fingerprint(TEST_VERIFIER);
        assert_eq!(fp.len(), 32);
        assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(fp, verifier_fingerprint(TEST_VERIFIER));
        assert_ne!(fp, verifier_fingerprint(TEST_VERIFIER_2));
    }

    #[test]
    fn token_honoured_only_under_the_verifier_it_was_minted_with() {
        let _g = temp_xdg();
        let prof = format!("test_vfp_{}", std::process::id());
        write_unlock(&prof, 3600, false, true, Some(TEST_VERIFIER)).unwrap();

        assert!(is_already_unlocked(enforce(
            &prof,
            &locked_profile(TEST_VERIFIER),
            false,
            false
        )));
        // Same profile name, different lock (password changed, or the profile
        // was deleted and re-created): the old token no longer counts.
        assert!(matches!(
            enforce(&prof, &locked_profile(TEST_VERIFIER_2), false, false),
            Err(AwzarsError::LockedProfile { .. })
        ));
        let _ = remove_unlock(&prof);
    }

    #[test]
    fn legacy_format_token_is_not_honoured() {
        let _g = temp_xdg();
        let prof = format!("test_legacy_{}", std::process::id());
        let scope = session_scope().unwrap();
        let path = token_path(&scope, &prof).unwrap();
        // The pre-binding token shape: no `v`, no verifier fingerprint.
        let legacy = serde_json::json!({
            "profile": prof,
            "scope_key": scope.key(),
            "created_at": now_unix(),
            "ttl_secs": 3600,
            "allow_ai": true,
            "password_unlocked": true,
            "start_time": scope.start_time(),
        });
        let bytes = serde_json::to_vec(&legacy).unwrap();

        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            enforce(&prof, &locked_profile(TEST_VERIFIER), false, false),
            Err(AwzarsError::LockedProfile { .. })
        ));
        assert!(!path.exists(), "a legacy token is removed when read");

        // Same for AI consent on an unlocked profile.
        let marker = format!("AWZARS_TEST_LEGACY_AI_{}", std::process::id());
        std::env::set_var(&marker, "1");
        let consent_profile = Profile {
            lock_ai_markers: Some(vec![marker.clone()]),
            ..Default::default()
        };
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            enforce(&prof, &consent_profile, false, false),
            Err(AwzarsError::AiContextBlocked { .. })
        ));
        assert!(!path.exists());
        std::env::remove_var(&marker);
    }

    #[test]
    fn ai_consent_token_requires_an_unlocked_binding() {
        let _g = temp_xdg();
        let prof = format!("test_consent_{}", std::process::id());
        let marker = format!("AWZARS_TEST_CONSENT_AI_{}", std::process::id());
        std::env::set_var(&marker, "1");
        let unlocked = Profile {
            lock_ai_markers: Some(vec![marker.clone()]),
            ..Default::default()
        };

        // Consent granted on an unlocked profile keeps working.
        write_unlock(&prof, 3600, true, false, None).unwrap();
        assert!(is_already_unlocked(enforce(&prof, &unlocked, false, false)));

        // A token minted while the profile had a lock stops counting for AI
        // consent once the lock is removed.
        write_unlock(&prof, 3600, true, true, Some(TEST_VERIFIER)).unwrap();
        assert!(matches!(
            enforce(&prof, &unlocked, false, false),
            Err(AwzarsError::AiContextBlocked { .. })
        ));
        std::env::remove_var(&marker);
        let _ = remove_unlock(&prof);
    }

    #[test]
    fn lock_change_clears_tokens_in_every_scope() {
        let _g = temp_xdg();
        let prof = format!("test_sweep_{}", std::process::id());

        // Unlock in session A.
        std::env::set_var("AWZARS_SESSION_ID", "sweep_a");
        write_unlock(&prof, 3600, false, true, Some(TEST_VERIFIER)).unwrap();
        let path_a = token_path(&session_scope().unwrap(), &prof).unwrap();
        assert!(path_a.exists());

        // The lock changes from session B.
        std::env::set_var("AWZARS_SESSION_ID", "sweep_b");
        revoke_all_unlocks(&prof).unwrap();

        // Session A's token is gone, and A is locked again.
        std::env::set_var("AWZARS_SESSION_ID", "sweep_a");
        assert!(!path_a.exists());
        assert!(matches!(
            enforce(&prof, &locked_profile(TEST_VERIFIER), false, false),
            Err(AwzarsError::LockedProfile { .. })
        ));
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[cfg(unix)]
    #[test]
    fn lock_change_sweep_matches_the_exact_profile_only() {
        let _g = temp_xdg();
        let dir = unlock_dir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("target.json");
        std::fs::write(&target, b"{}").unwrap();

        let swept = ["env-x-p.json", "env-x-p.fails", "sid-42-p.json"];
        let kept = [
            "env-x-a-p.json",  // profile `a-p`
            "env-x-a-p.fails", // profile `a-p`
            "env-x-pp.json",   // profile `pp`
            "p.json",          // no scope key
            "bogus-x-p.json",  // unknown scope tag
            "env-x-p.txt",     // unknown extension
            "notes",           // unrelated file
        ];
        for name in swept.iter().chain(kept.iter()) {
            std::fs::write(dir.join(name), b"{}").unwrap();
        }
        std::os::unix::fs::symlink(&target, dir.join("env-y-p.json")).unwrap();

        revoke_all_unlocks("p").unwrap();

        for name in swept {
            assert!(!dir.join(name).exists(), "{} should be removed", name);
        }
        for name in kept {
            assert!(dir.join(name).exists(), "{} should be kept", name);
        }
        // The symlink itself and its target are both left alone.
        assert!(std::fs::symlink_metadata(dir.join("env-y-p.json")).is_ok());
        assert!(target.exists());
    }

    #[test]
    fn profile_recovered_from_stem() {
        assert_eq!(profile_from_stem("env-x-p"), Some("p"));
        assert_eq!(profile_from_stem("env-x-a-p"), Some("a-p"));
        assert_eq!(profile_from_stem("sid-42-my-profile"), Some("my-profile"));
        assert_eq!(profile_from_stem("sid-notanumber-p"), None);
        assert_eq!(profile_from_stem("env-x-"), None);
        assert_eq!(profile_from_stem("p"), None);
    }

    const BOOT_A: &str = "0a0a0a0a-0000-4000-8000-00000000000a";
    const BOOT_B: &str = "0b0b0b0b-0000-4000-8000-00000000000b";

    /// Write a hand-made token for `prof` in the current scope.
    fn plant_token(prof: &str, boot_id: Option<&str>) -> PathBuf {
        let scope = session_scope().unwrap();
        let token = UnlockToken {
            v: UNLOCK_TOKEN_VERSION,
            profile: prof.to_string(),
            scope_key: scope.key(),
            created_at: now_unix(),
            ttl_secs: 3600,
            allow_ai: false,
            password_unlocked: true,
            start_time: scope.start_time(),
            verifier_fp: Some(verifier_fingerprint(TEST_VERIFIER)),
            boot_id: boot_id.map(String::from),
        };
        let path = token_path(&scope, prof).unwrap();
        std::fs::write(&path, serde_json::to_vec(&token).unwrap()).unwrap();
        path
    }

    #[test]
    fn token_honoured_only_in_the_boot_it_was_minted_in() {
        let _g = temp_xdg();
        std::env::set_var("AWZARS_SESSION_ID", "boot_bind");
        let prof = format!("test_boot_{}", std::process::id());
        let locked = locked_profile(TEST_VERIFIER);

        let written =
            write_unlock_in_boot(&prof, 3600, false, true, Some(TEST_VERIFIER), Some(BOOT_A))
                .unwrap();
        assert_eq!(written.boot_id.as_deref(), Some(BOOT_A));
        let path = token_path(&session_scope().unwrap(), &prof).unwrap();

        // Same boot: honoured.
        assert!(read_valid_unlock_in_boot(&prof, Some(BOOT_A)).is_some());
        assert!(is_already_unlocked(enforce_in_boot(
            &prof,
            &locked,
            false,
            false,
            Some(BOOT_A)
        )));

        // Another boot: refused and removed.
        assert!(matches!(
            enforce_in_boot(&prof, &locked, false, false, Some(BOOT_B)),
            Err(AwzarsError::LockedProfile { .. })
        ));
        assert!(!path.exists());

        // No boot id recorded: refused and removed.
        let path = plant_token(&prof, None);
        assert!(read_valid_unlock_in_boot(&prof, Some(BOOT_A)).is_none());
        assert!(!path.exists());
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[test]
    fn gc_removes_tokens_from_other_boots() {
        let _g = temp_xdg();
        std::env::set_var("AWZARS_SESSION_ID", "boot_gc");
        let current = plant_token("p_current", Some(BOOT_A));
        let other = plant_token("p_other", Some(BOOT_B));
        let missing = plant_token("p_missing", None);
        // Failed-attempt counters are not tied to a boot.
        write_failure_counter(
            "p_other",
            &FailureCounter {
                count: 1,
                last_failure: now_unix(),
            },
        );
        let fails = failure_path("p_other").unwrap();

        gc_stale_unlocks_in_boot(Some(BOOT_A));

        assert!(current.exists());
        assert!(!other.exists());
        assert!(!missing.exists());
        assert!(fails.exists());

        // Unknown current boot: GC does not judge boot ids at all.
        let other = plant_token("p_other", Some(BOOT_B));
        gc_stale_unlocks_in_boot(None);
        assert!(other.exists());
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[test]
    fn session_unlock_unavailable_without_a_boot_id() {
        let _g = temp_xdg();
        std::env::set_var("AWZARS_SESSION_ID", "boot_none");
        let prof = format!("test_noboot_{}", std::process::id());

        // No token is minted.
        assert!(matches!(
            write_unlock_in_boot(&prof, 3600, false, true, Some(TEST_VERIFIER), None),
            Err(AwzarsError::SessionUnlockUnavailable)
        ));
        let path = token_path(&session_scope().unwrap(), &prof).unwrap();
        assert!(!path.exists());

        // An otherwise valid token is not honoured, for a locked profile or
        // for AI consent.
        plant_token(&prof, Some(BOOT_A));
        assert!(read_valid_unlock_in_boot(&prof, None).is_none());
        assert!(matches!(
            enforce_in_boot(&prof, &locked_profile(TEST_VERIFIER), false, false, None),
            Err(AwzarsError::SessionUnlockUnavailable)
        ));
        let marker = format!("AWZARS_TEST_NOBOOT_AI_{}", std::process::id());
        std::env::set_var(&marker, "1");
        let consent_profile = Profile {
            lock_ai_markers: Some(vec![marker.clone()]),
            ..Default::default()
        };
        assert!(matches!(
            enforce_in_boot(&prof, &consent_profile, false, false, None),
            Err(AwzarsError::SessionUnlockUnavailable)
        ));
        std::env::remove_var(&marker);
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[test]
    fn boot_id_shape() {
        assert!(is_well_formed_boot_id(BOOT_A));
        assert!(is_well_formed_boot_id(
            "0A0FE65E-F8F3-48A2-AC7B-25AD71D6EEF0"
        ));
        assert!(!is_well_formed_boot_id(""));
        assert!(!is_well_formed_boot_id(&BOOT_A[1..]));
        assert!(!is_well_formed_boot_id(&format!("{}0", BOOT_A)));
        assert!(!is_well_formed_boot_id(
            "0a0a0a0a-0000-4000-8000-00000000000g"
        ));
        assert!(!is_well_formed_boot_id(
            "0a0a0a0a-0000-4000-8000-00000000000/"
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn current_boot_id_is_available_and_stable() {
        let id = current_boot_id().expect("this host exposes a boot id");
        assert!(is_well_formed_boot_id(id), "unexpected boot id {:?}", id);
        assert_eq!(current_boot_id(), Some(id));
        assert_eq!(read_boot_id().as_deref(), Some(id));
    }

    #[test]
    fn argon2_round_trip() {
        let phc = hash_password("hunter2hunter2").unwrap();
        assert!(verify_password("hunter2hunter2", &phc));
        assert!(!verify_password("wrong", &phc));
        assert!(!verify_password("", &phc));
    }

    #[test]
    fn verify_rejects_malformed_phc() {
        assert!(!verify_password("anything", "not a phc string"));
    }

    /// Pin the Argon2id parameters so an accidental downgrade (e.g. someone
    /// switching back to `Argon2::default()`) fails CI rather than silently
    /// weakening every new password hash.
    #[test]
    fn argon2_params_are_pinned() {
        let phc = hash_password("regression-anchor").unwrap();
        // PHC format: `$argon2id$v=19$m=<m>,t=<t>,p=<p>$<salt>$<hash>`
        assert!(
            phc.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "expected pinned m=65536,t=3,p=4 params, got: {}",
            phc
        );
    }

    #[test]
    fn backoff_grows_then_caps() {
        assert_eq!(backoff_secs(1), 2);
        assert_eq!(backoff_secs(2), 4);
        assert_eq!(backoff_secs(3), 8);
        assert_eq!(backoff_secs(5), 32);
        // Cap kicks in.
        assert_eq!(backoff_secs(6), FAILURE_BACKOFF_CAP_SECS);
        assert_eq!(backoff_secs(50), FAILURE_BACKOFF_CAP_SECS);
        assert_eq!(backoff_secs(u32::MAX), FAILURE_BACKOFF_CAP_SECS);
    }

    #[test]
    fn failure_counter_persists_and_clears() {
        let _g = temp_xdg();
        let prof = format!("test_fail_{}", std::process::id());
        clear_failed_unlocks(&prof);

        // Synthesize three failed attempts without paying real backoff cost
        // (record_failed_unlock sleeps; bypass it here for test speed).
        for expected in 1..=3 {
            let mut fc = read_failure_counter(&prof);
            fc.count = fc.count.saturating_add(1);
            fc.last_failure = now_unix();
            write_failure_counter(&prof, &fc);
            assert_eq!(read_failure_counter(&prof).count, expected);
        }

        clear_failed_unlocks(&prof);
        assert_eq!(read_failure_counter(&prof).count, 0);
    }

    #[test]
    fn failure_counter_ages_out() {
        let _g = temp_xdg();
        let prof = format!("test_age_{}", std::process::id());
        clear_failed_unlocks(&prof);

        // Plant a stale failure record from "yesterday".
        let stale = FailureCounter {
            count: 7,
            last_failure: now_unix().saturating_sub(FAILURE_RESET_SECS + 60),
        };
        write_failure_counter(&prof, &stale);

        // Reads must reset the counter rather than carry the stale value.
        let fresh = read_failure_counter(&prof);
        assert_eq!(fresh.count, 0);
    }

    #[test]
    fn terminal_session_sid_resolves() {
        // Smoke test: must succeed and return a real SID for the host. We
        // can't assert the value (depends on whether the test runner has a
        // controlling terminal), only that the function returns Ok and
        // produces a positive integer.
        let sid = terminal_session_sid().expect("must resolve");
        assert!(sid > 0);
    }

    #[test]
    fn terminal_session_sid_matches_self_when_owning_tty() {
        // When the test process itself has a controlling TTY, the walk
        // should stop at level 0 and return our own SID. When it doesn't
        // (typical under `cargo test`), we can't assert anything specific,
        // so just confirm the call shape.
        if !cfg!(target_os = "linux") {
            return;
        }
        let resolved = terminal_session_sid().unwrap();
        let raw = current_sid().unwrap();
        // If self has a TTY, resolved == raw. If not, resolved is some
        // ancestor's SID — either way both are valid u32s.
        let _ = (resolved, raw);
    }

    #[test]
    fn unlock_token_records_start_time_on_linux() {
        let _g = temp_xdg();
        let prof = format!("test_st_{}", std::process::id());
        let _ = remove_unlock(&prof);

        let token = write_unlock(&prof, 3600, false, true, Some(TEST_VERIFIER)).unwrap();
        // On Linux we must capture a start_time; elsewhere it's best-effort.
        if cfg!(target_os = "linux") {
            assert!(
                token.start_time.is_some(),
                "Linux build must record session-leader start_time"
            );
        }
        let _ = remove_unlock(&prof);
    }

    #[test]
    fn unlock_token_with_mismatched_start_time_is_rejected() {
        // Skip on non-Linux: process_start_time may return None there
        // (always, or for a root-owned session leader on macOS), making the
        // mismatch branch unreachable.
        if !cfg!(target_os = "linux") {
            return;
        }
        let _g = temp_xdg();
        let prof = format!("test_st_mm_{}", std::process::id());
        let _ = remove_unlock(&prof);

        // Hand-craft a token whose start_time can't possibly match the
        // current session leader's, then verify read_valid_unlock rejects it.
        let scope = session_scope().unwrap();
        let bogus = UnlockToken {
            v: UNLOCK_TOKEN_VERSION,
            profile: prof.clone(),
            scope_key: scope.key(),
            created_at: now_unix(),
            ttl_secs: 3600,
            allow_ai: false,
            password_unlocked: true,
            start_time: Some(u64::MAX),
            verifier_fp: Some(verifier_fingerprint(TEST_VERIFIER)),
            boot_id: current_boot_id().map(String::from),
        };
        let path = token_path(&scope, &prof).unwrap();
        std::fs::write(&path, serde_json::to_vec(&bogus).unwrap()).unwrap();

        assert!(read_valid_unlock(&prof).is_none());
        // Read-side rejection must also unlink the bad token.
        assert!(!path.exists());
    }

    #[test]
    fn unlock_token_round_trip() {
        let _g = temp_xdg();
        let prof = format!("test_rt_{}", std::process::id());
        let _ = remove_unlock(&prof);

        assert!(read_valid_unlock(&prof).is_none());
        let written = write_unlock(&prof, 3600, true, true, Some(TEST_VERIFIER)).unwrap();
        let read = read_valid_unlock(&prof).expect("token should exist");
        assert_eq!(read.profile, written.profile);
        assert_eq!(read.scope_key, written.scope_key);
        assert!(read.allow_ai);
        assert!(read.password_unlocked);

        remove_unlock(&prof).unwrap();
        assert!(read_valid_unlock(&prof).is_none());
    }

    #[test]
    fn expired_token_returns_none() {
        let _g = temp_xdg();
        let prof = format!("test_exp_{}", std::process::id());
        let _ = remove_unlock(&prof);

        // Hand-craft a token whose created_at + ttl is in the past. We can't
        // round-trip through write_unlock for this anymore — `ttl_secs == 0`
        // is now the "never expires" sentinel, not "instantly expired".
        let scope = session_scope().unwrap();
        let stale = UnlockToken {
            v: UNLOCK_TOKEN_VERSION,
            profile: prof.clone(),
            scope_key: scope.key(),
            created_at: now_unix().saturating_sub(3600),
            ttl_secs: 60,
            allow_ai: false,
            password_unlocked: true,
            start_time: scope.start_time(),
            verifier_fp: Some(verifier_fingerprint(TEST_VERIFIER)),
            boot_id: current_boot_id().map(String::from),
        };
        let path = token_path(&scope, &prof).unwrap();
        std::fs::write(&path, serde_json::to_vec(&stale).unwrap()).unwrap();

        assert!(read_valid_unlock(&prof).is_none());
        // Read-side rejection unlinks the expired token.
        assert!(!path.exists());
    }

    #[test]
    fn no_expire_sentinel_never_expires() {
        let _g = temp_xdg();
        let prof = format!("test_noexp_{}", std::process::id());
        let _ = remove_unlock(&prof);

        // ttl_secs = 0 is the --no-expire sentinel: token must remain valid.
        write_unlock(&prof, 0, true, false, None).unwrap();
        let read = read_valid_unlock(&prof).expect("no-expire token must be valid");
        assert_eq!(read.ttl_secs, 0);
        assert!(!read.is_expired(now_unix()));
        // Even far in the future, the sentinel still reads as not expired.
        assert!(!read.is_expired(u64::MAX));

        let _ = remove_unlock(&prof);
    }

    #[test]
    fn ai_context_detection() {
        // Use a unique marker name to avoid colliding with real env vars.
        let marker = format!("AWZARS_TEST_AI_{}", std::process::id());
        std::env::remove_var(&marker);
        assert!(is_ai_context(std::slice::from_ref(&marker)).is_none());

        std::env::set_var(&marker, "1");
        assert_eq!(
            is_ai_context(std::slice::from_ref(&marker)),
            Some(marker.clone())
        );

        std::env::remove_var(&marker);
    }

    #[test]
    fn effective_markers_default_when_unset() {
        let p = Profile {
            lock_ai_markers: None,
            ..Profile::default()
        };
        let got = effective_markers(&p);
        assert!(got.iter().any(|m| m == "CLAUDECODE"));
    }

    /// Environment lookup over a fixed list, for the detector tests.
    fn env_of<'a>(
        vars: &'a [(&'static str, &'static str)],
    ) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn known_agents_are_detected_by_variable_name() {
        let default = Profile::default();
        assert_eq!(detect_ai_context_with(&default, env_of(&[])), None);
        assert_eq!(
            detect_ai_context_with(&default, env_of(&[("CLAUDECODE", "1")])).as_deref(),
            Some("CLAUDECODE")
        );
        for (name, value) in [
            ("CODEX_SANDBOX", "seatbelt"),
            ("GEMINI_CLI", "1"),
            ("CURSOR_AGENT", "1"),
        ] {
            assert_eq!(
                detect_ai_context_with(&default, env_of(&[(name, value)])).as_deref(),
                Some(name),
                "{name}={value}"
            );
        }
    }

    #[test]
    fn detected_marker_never_carries_the_variable_value() {
        const ID: &str = "019b3f9c-session-value";
        let found = detect_ai_context_with(
            &Profile::default(),
            env_of(&[("CODEX_SANDBOX", "seatbelt"), ("CODEX_THREAD_ID", ID)]),
        )
        .expect("codex is detected");
        assert!(!found.contains(ID), "{found}");
    }

    #[test]
    fn ide_terminals_and_ci_are_not_agents() {
        let default = Profile::default();
        for (k, v) in [
            ("TERM_PROGRAM", "vscode"),
            ("TERM_PROGRAM", "zed"),
            ("GITHUB_ACTIONS", "true"),
            ("CI", "true"),
        ] {
            assert_eq!(
                detect_ai_context_with(&default, env_of(&[(k, v)])),
                None,
                "{k}={v}"
            );
        }
    }

    #[test]
    fn an_explicit_marker_list_replaces_library_detection() {
        let codex = env_of(&[("CODEX_SANDBOX", "seatbelt")]);
        let off = Profile {
            lock_ai_markers: Some(vec![]),
            ..Default::default()
        };
        assert_eq!(detect_ai_context_with(&off, &codex), None);
        let custom = Profile {
            lock_ai_markers: Some(vec!["MY_AGENT".into()]),
            ..Default::default()
        };
        assert_eq!(detect_ai_context_with(&custom, &codex), None);
        assert_eq!(
            detect_ai_context_with(&custom, env_of(&[("MY_AGENT", "")])).as_deref(),
            Some("MY_AGENT")
        );
    }

    #[test]
    fn identity_overrides_drop_persistent_ai_consent() {
        let _guard = temp_xdg();
        const MARKER: &str = "AWZARS_OVERRIDE_CONSENT_TEST";
        std::env::set_var(MARKER, "1");
        let profile = Profile {
            allow_ai: true,
            lock_ai_markers: Some(vec![MARKER.into()]),
            ..Default::default()
        };
        assert!(gate_profile(&profile, false).allow_ai);
        assert!(!gate_profile(&profile, true).allow_ai);
        assert!(matches!(
            enforce("override", &gate_profile(&profile, false), false, false),
            Ok(GateOutcome::NotLocked)
        ));
        assert!(matches!(
            enforce("override", &gate_profile(&profile, true), false, false),
            Err(AwzarsError::AiContextBlocked { .. })
        ));
        std::env::remove_var(MARKER);
    }

    #[test]
    fn effective_markers_override_can_disable() {
        let p = Profile {
            lock_ai_markers: Some(vec![]),
            ..Profile::default()
        };
        assert!(effective_markers(&p).is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_proc_stat_reads_self() {
        let stat = ProcStat::read(std::process::id()).expect("proc_pidinfo on self");
        assert_eq!(stat.ppid, nix::unistd::getppid().as_raw() as u32);
        assert!(stat.start_time > 0);
        assert!(ProcStat::read(u32::MAX >> 1).is_none());
    }

    #[test]
    fn scope_defaults_to_sid() {
        let _g = temp_xdg();
        assert!(matches!(session_scope().unwrap(), SessionScope::Sid(_)));
    }

    #[test]
    fn scope_explicit_override_is_honored() {
        let _g = temp_xdg();
        std::env::set_var("AWZARS_SESSION_ID", "ci_box_7");
        let scope = session_scope().unwrap();
        assert!(matches!(scope, SessionScope::Explicit(_)));
        assert_eq!(scope.key(), "env-ci_box_7");
        assert!(scope.start_time().is_none(), "env scope binds no PID");
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[test]
    fn claude_session_id_sets_scope() {
        let _g = temp_xdg();
        // No explicit override, but a Claude conversation id present -> the
        // scope is the (sanitized) Claude session, stable across the agent's
        // per-command processes regardless of setsid/PTY isolation.
        std::env::set_var(
            "CLAUDE_CODE_SESSION_ID",
            "5bf45b20-98d5-4745-9430-69ab49906531",
        );
        let scope = session_scope().unwrap();
        assert!(matches!(scope, SessionScope::Claude(_)));
        assert_eq!(scope.key(), "claude-5bf45b2098d54745943069ab49906531");
        assert!(scope.start_time().is_none());
        // An explicit override still wins over the Claude id.
        std::env::set_var("AWZARS_SESSION_ID", "override1");
        assert!(matches!(
            session_scope().unwrap(),
            SessionScope::Explicit(_)
        ));
        std::env::remove_var("AWZARS_SESSION_ID");
        std::env::remove_var("CLAUDE_CODE_SESSION_ID");
    }

    #[test]
    fn invalid_override_falls_through_to_sid() {
        let _g = temp_xdg();
        // Path-traversal / separator characters are rejected; the chain
        // degrades to the controlling-terminal sid rather than erroring.
        std::env::set_var("AWZARS_SESSION_ID", "../sneaky");
        assert!(matches!(session_scope().unwrap(), SessionScope::Sid(_)));
        std::env::remove_var("AWZARS_SESSION_ID");
    }

    #[test]
    fn scope_key_validation() {
        assert!(ScopeKey::try_from("good_123".to_string()).is_ok());
        assert!(ScopeKey::try_from(String::new()).is_err()); // empty
        assert!(ScopeKey::try_from("a/b".to_string()).is_err()); // separator
        assert!(ScopeKey::try_from("a.b".to_string()).is_err()); // dot/traversal
        assert!(ScopeKey::try_from("a-b".to_string()).is_err()); // dash reserved for tag split
        assert!(ScopeKey::try_from("a b".to_string()).is_err()); // space
        assert!(ScopeKey::try_from("x".repeat(SCOPE_KEY_MAX_LEN + 1)).is_err());
        // too long
    }

    #[test]
    fn scope_tags_prevent_collision() {
        // A sid of 20545 and an AWZARS_SESSION_ID of "20545" must map to
        // distinct files, hence the `sid-`/`env-` tags.
        let sid = SessionScope::Sid(20545);
        let env = SessionScope::Explicit(ScopeKey::try_from("20545".to_string()).unwrap());
        assert_eq!(sid.key(), "sid-20545");
        assert_eq!(env.key(), "env-20545");
        assert_ne!(sid.key(), env.key());
    }

    #[test]
    fn scope_key_round_trips_through_from_key() {
        for scope in [
            SessionScope::Sid(413124),
            SessionScope::Claude(ScopeKey::try_from("abc123".to_string()).unwrap()),
            SessionScope::Explicit(ScopeKey::try_from("box1".to_string()).unwrap()),
        ] {
            assert_eq!(SessionScope::from_key(&scope.key()), Some(scope.clone()));
        }
        assert_eq!(SessionScope::from_key("weird-key"), None);
        assert_eq!(SessionScope::from_key("sid-notanumber"), None);
    }

    #[test]
    fn scope_key_recovered_from_fails_stem() {
        // `<scope_key>-<profile>.fails` stem parsing used by gc, including a
        // profile name that itself contains dashes.
        assert_eq!(
            scope_key_from_stem("sid-413124-my-profile").as_deref(),
            Some("sid-413124")
        );
        assert_eq!(
            scope_key_from_stem("env-box1-default").as_deref(),
            Some("env-box1")
        );
        assert_eq!(
            scope_key_from_stem("claude-abc123-default").as_deref(),
            Some("claude-abc123")
        );
        // Legacy untagged shape doesn't parse — gc falls back to age-out.
        assert_eq!(scope_key_from_stem("448346-default"), None);
    }

    #[test]
    fn explicit_scope_token_round_trip() {
        let _g = temp_xdg();
        std::env::set_var("AWZARS_SESSION_ID", "roundtrip_box");
        let prof = format!("test_env_rt_{}", std::process::id());
        let _ = remove_unlock(&prof);

        let written = write_unlock(&prof, 3600, true, false, None).unwrap();
        assert_eq!(written.scope_key, "env-roundtrip_box");
        assert!(written.start_time.is_none(), "env scope binds no PID");

        let read = read_valid_unlock(&prof).expect("env-scoped token must read back");
        assert_eq!(read.scope_key, "env-roundtrip_box");
        assert!(read.allow_ai);

        remove_unlock(&prof).unwrap();
        assert!(read_valid_unlock(&prof).is_none());
        std::env::remove_var("AWZARS_SESSION_ID");
    }
}
