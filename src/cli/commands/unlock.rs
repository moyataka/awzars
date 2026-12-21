//! `unlock` command: clear the session gate for one profile.
//!
//! For a password-locked profile, prompts for the password and writes a
//! session token that lets credential operations through. Always requires
//! an interactive TTY — typing a password through piped stdin is the
//! footgun the lock exists to prevent.
//!
//! For an unlocked profile, the command is only useful with `--allow-ai`:
//! it writes a token tagged `allow_ai = true`. When stdin is a TTY, the
//! user is asked to confirm via a y/N dialoguer prompt. When stdin is
//! piped (typical when invoked through Claude Code's Bash tool, which
//! has already prompted the user to approve running this exact command
//! via its own permission layer), the explicit `--allow-ai` flag is
//! treated as the consent and the prompt is skipped — same end state,
//! same audit trail, no need to escape to a real terminal.
//!
//! Without `--allow-ai`, the command prints a no-op message.
//!
//! `--no-expire` writes a token with `ttl_secs = 0`, the sentinel that
//! `UnlockToken::is_expired` treats as "never". The token still dies with
//! the terminal session — `$XDG_RUNTIME_DIR` is tmpfs (auto-reaped on
//! logout) and `gc_stale_unlocks` drops tokens whose SID is no longer
//! alive — and with a reboot, since tokens are bound to the boot. There is
//! no time fallback, so a forgotten unlock on a long-lived session has no
//! safety net beyond logging out or rebooting.

use crate::auth::lock;
use crate::cli::args::{LOCK_TTL_HARD_CAP_HOURS, LOCK_TTL_SOFT_CAP_HOURS};
use crate::config::Config;
use crate::error::{AwzarsError, Result};
use std::io::IsTerminal;
use zeroize::Zeroizing;

pub fn run(
    profile_name: &str,
    allow_ai: bool,
    ttl_hours: Option<u64>,
    allow_long_ttl: bool,
    no_expire: bool,
    quiet: bool,
) -> Result<()> {
    // Soft-cap the CLI override at 24 h unless the operator explicitly opts
    // into a long-lived token. The profile-stored `lock_ttl_hours` is left
    // alone — it is a deliberate one-time edit, not the per-call easy
    // ratchet the audit (L-3) flagged. Checked before the TTY gate so a
    // shape error is reported even from a non-interactive shell. Bypassed
    // for `--no-expire` (clap also enforces mutual exclusion with
    // `--ttl-hours` / `--allow-long-ttl`, but defence-in-depth).
    if !no_expire {
        if let Some(h) = ttl_hours {
            if h > LOCK_TTL_SOFT_CAP_HOURS && !allow_long_ttl {
                return Err(AwzarsError::Config(format!(
                    "--ttl-hours {} exceeds the {} h default cap; pass \
                     --allow-long-ttl to extend up to {} h ({} days). Long-lived \
                     unlock tokens approach \"always unlocked\" semantics on \
                     shared hosts — pick the smallest workable window.",
                    h,
                    LOCK_TTL_SOFT_CAP_HOURS,
                    LOCK_TTL_HARD_CAP_HOURS,
                    LOCK_TTL_HARD_CAP_HOURS / 24,
                )));
            }
        }
    }

    let config = Config::load()?;
    let profile = config.get_profile(profile_name)?;

    let stdin_is_tty = std::io::stdin().is_terminal();
    let is_password_locked = profile.lock_verifier.is_some();

    // Password-locked profiles always require a TTY — the password is read
    // through dialoguer's raw-mode stdin reader and must come from a human
    // at a real terminal, not a pipe. Refuse early so a piped caller gets
    // a clear error instead of a hang inside dialoguer.
    if is_password_locked && !stdin_is_tty {
        return Err(AwzarsError::LockRequiresTty);
    }

    lock::gc_stale_unlocks();

    // `ttl_secs = 0` is the "never expires" sentinel. `is_expired()` returns
    // false for it; the token then dies only with the session (tmpfs reap +
    // SID liveness check).
    let ttl_secs = if no_expire {
        0
    } else {
        lock::resolve_ttl_secs(ttl_hours, profile)
    };

    if let Some(phc) = profile.lock_verifier.as_deref() {
        lock::ensure_session_unlock_available()?;
        let pw: lock::PasswordInput = Zeroizing::new(
            dialoguer::Password::new()
                .with_prompt(format!("Password for awzars profile '{}'", profile_name))
                .interact()
                .map_err(|e| AwzarsError::Dialog(e.to_string()))?,
        );
        lock::verify_password_or_fail(&pw, phc, profile_name)?;
        let token = lock::write_unlock(profile_name, ttl_secs, allow_ai, true, Some(phc))?;
        print_unlocked(profile_name, &token, quiet);
        return Ok(());
    }

    // Unlocked profile.
    if !allow_ai {
        if !quiet {
            println!(
                "Profile '{}' is not password-locked; nothing to unlock. \
                 Pass `--allow-ai` to grant AI agents session consent for this profile.",
                profile_name
            );
        }
        return Ok(());
    }

    // Unlocked + --allow-ai. On a TTY, ask for an explicit y/N confirmation
    // (the historical interactive flow). When stdin is piped — as it is
    // under Claude Code's Bash tool — the explicit `--allow-ai` flag *is*
    // the consent, and the AI tool's own command-approval layer has already
    // prompted the user. Skip the prompt rather than hanging.
    lock::ensure_session_unlock_available()?;
    if stdin_is_tty {
        let answer = dialoguer::Confirm::new()
            .with_prompt(format!(
                "Profile '{}' is not password-locked. Grant AI agents consent to \
                 use it for the rest of {}?",
                profile_name,
                lock::current_scope_kind().label()
            ))
            .default(false)
            .interact()
            .map_err(|e| AwzarsError::Dialog(e.to_string()))?;
        if !answer {
            if !quiet {
                println!("Aborted.");
            }
            return Ok(());
        }
    }

    let token = lock::write_unlock(profile_name, ttl_secs, true, false, None)?;
    print_unlocked(profile_name, &token, quiet);
    Ok(())
}

fn print_unlocked(profile_name: &str, token: &lock::UnlockToken, quiet: bool) {
    let ai = if token.allow_ai { "allowed" } else { "blocked" };
    let sid_note = match lock::current_sid().ok() {
        Some(raw)
            if token.scope_key.starts_with("sid-") && token.scope_key != format!("sid-{}", raw) =>
        {
            format!(
                " [terminal session via TTY-owning ancestor; this process's getsid(0) = {}]",
                raw
            )
        }
        _ => String::new(),
    };
    let expiry = format_expiry(
        token.created_at,
        token.ttl_secs,
        jiff::tz::TimeZone::system(),
    );
    if !quiet {
        println!(
            "Profile '{}' unlocked for session {} {} (AI access: {}).{}",
            profile_name, token.scope_key, expiry, ai, sid_note,
        );
    }
}

/// When a token created at `created_at` (UNIX seconds) with `ttl_secs`
/// expires, as a wall-clock time in `zone`. `ttl_secs = 0` never expires;
/// an expiry past what a timestamp can hold is shown as raw UNIX seconds.
fn format_expiry(created_at: u64, ttl_secs: u64, zone: jiff::tz::TimeZone) -> String {
    if ttl_secs == 0 {
        return "until session ends (no time expiry)".to_string();
    }
    let secs = created_at.saturating_add(ttl_secs);
    match i64::try_from(secs).map(jiff::Timestamp::from_second) {
        Ok(Ok(at)) => format!(
            "until {}",
            at.to_zoned_datetime(zone).strftime("%Y-%m-%d %H:%M:%S %Z")
        ),
        _ => format!("until unix time {secs}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::tz::{offset, TimeZone};

    /// 2026-12-21 00:00:00 UTC.
    const CREATED_AT: u64 = 1_797_811_200;

    #[test]
    fn expiry_past_the_timestamp_range_is_shown_as_unix_seconds() {
        // Saturates instead of wrapping around to 1970.
        assert_eq!(
            format_expiry(u64::MAX, 1, TimeZone::UTC),
            format!("until unix time {}", u64::MAX)
        );
        assert_eq!(
            format_expiry(u64::MAX - 10, 3600, TimeZone::UTC),
            format!("until unix time {}", u64::MAX)
        );
        // Fits an i64 but not a jiff timestamp (past year 9999).
        assert_eq!(
            format_expiry(1 << 40, 3600, TimeZone::UTC),
            format!("until unix time {}", (1u64 << 40) + 3600)
        );
        assert_eq!(
            format_expiry(i64::MAX as u64, 1, TimeZone::UTC),
            format!("until unix time {}", i64::MAX as u64 + 1)
        );
    }

    #[test]
    fn a_zero_ttl_never_expires_whatever_the_creation_time() {
        for created_at in [0, CREATED_AT, u64::MAX] {
            assert_eq!(
                format_expiry(created_at, 0, TimeZone::UTC),
                "until session ends (no time expiry)"
            );
        }
    }

    #[test]
    fn expiry_keeps_second_precision_for_short_and_already_past_ttls() {
        assert_eq!(
            format_expiry(CREATED_AT, 1, TimeZone::UTC),
            "until 2026-12-21 00:00:01 UTC"
        );
        assert_eq!(
            format_expiry(CREATED_AT, 59, TimeZone::UTC),
            "until 2026-12-21 00:00:59 UTC"
        );
        // A token whose expiry is already in the past still shows the time
        // it expired at, not "now".
        assert_eq!(
            format_expiry(0, 1, TimeZone::UTC),
            "until 1970-01-01 00:00:01 UTC"
        );
    }

    #[test]
    fn the_longest_allowed_ttl_lands_on_the_right_day() {
        let hard_cap = LOCK_TTL_HARD_CAP_HOURS * 3600;
        assert_eq!(hard_cap, 30 * 24 * 3600);
        assert_eq!(
            format_expiry(CREATED_AT, hard_cap, TimeZone::UTC),
            "until 2027-01-20 00:00:00 UTC"
        );
        assert_eq!(
            format_expiry(CREATED_AT, LOCK_TTL_SOFT_CAP_HOURS * 3600, TimeZone::UTC),
            "until 2026-12-22 00:00:00 UTC"
        );
    }

    #[test]
    fn expiry_is_shown_in_the_given_zone_not_the_process_zone() {
        let eight_hours = 8 * 3600;
        assert_eq!(
            format_expiry(CREATED_AT, eight_hours, TimeZone::UTC),
            "until 2026-12-21 08:00:00 UTC"
        );
        let ahead = format_expiry(CREATED_AT, eight_hours, TimeZone::fixed(offset(7)));
        assert!(ahead.starts_with("until 2026-12-21 15:00:00 "), "{ahead}");
        let behind = format_expiry(CREATED_AT, eight_hours, TimeZone::fixed(offset(-10)));
        assert!(behind.starts_with("until 2026-12-20 22:00:00 "), "{behind}");
    }
}
