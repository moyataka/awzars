# Command-line reference

`awzars --help` and `awzars <command> --help` list every option. This page
covers the commands, the options shared by all of them, shell completion and
exit codes.

## Commands

```text
awzars configure          create or update a profile
awzars login              sign in and store credentials
awzars credential-process print credentials for the AWS CLI (see credential-process.md)
awzars list-roles         list the roles in your SAML assertion
awzars tui                edit awzars and AWS profiles
awzars clear-cache        drop stored credentials, keep the browser session (--yes to skip the prompt)
awzars delete-profile     remove a profile and everything awzars stores for it; ~/.aws/config is not changed
awzars set-password | unlock | lock               profile lock
awzars read-only | read-catalog                   restricted sessions
awzars set-mcp-access | enroll-mcp | revoke-mcp   MCP clients
awzars completions <shell>                        shell completion script
```

Global options work on every command:

| Option | Effect |
|---|---|
| `-p`, `--profile <name>` | awzars profile (default: `default`) |
| `-v`, `-vv`, `-vvv` | Log level `info`, `debug`, `trace` for awzars (to stderr). Dependencies stay at `info`, so browser cookies, the SAML response and STS credentials are not logged. |
| `-q`, `--quiet` | Hide status text, text/table results and logs below error; overrides `-v` and `RUST_LOG`. JSON output, required prompts and the TUI still work. |
| `--config-dir <path>` | Absolute configuration directory; overrides `AWZARS_CONFIG_DIR` |

## Shell completion

`awzars completions <shell>` prints a completion script for commands and
options (not profile names) for `bash`, `zsh`, `fish`, `powershell` or
`elvish`. Create the target directory first, and run it again after upgrading.

| Shell | Install |
|---|---|
| fish | `awzars completions fish > ~/.config/fish/completions/awzars.fish` |
| bash with bash-completion | `awzars completions bash > ~/.local/share/bash-completion/completions/awzars` |
| bash without it | Add `eval "$(awzars completions bash)"` to `~/.bashrc` |
| zsh | `awzars completions zsh > ~/.zfunc/_awzars`; in `~/.zshrc`, put `fpath=(~/.zfunc $fpath)` before `autoload -Uz compinit && compinit` |
| PowerShell | Add `awzars completions powershell \| Out-String \| Invoke-Expression` to the file named by `$PROFILE` |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, or you quit a selector or the TUI |
| `1` | I/O or JSON error |
| `2` | Configuration error (missing profile, invalid or unparseable `config.toml`) |
| `3` | Entra ID or SAML failure, or the requested role is not in the assertion |
| `4` | Browser or network failure |
| `5` | STS, keyring or cache failure, or the refresh-lock wait timed out |
| `6` | TUI or prompt failure |
| `7` | Profile is password-locked and not unlocked in this session |
| `8` | AI agent detected without consent |
| `9` | Wrong password |
| `10` | A terminal was needed: `set-password`, `unlock` on a password-locked profile, or `set-mcp-access`, `enroll-mcp` and `revoke-mcp`, run without one |
| `11` | Session unlock unavailable: the current boot cannot be identified |
| `12` | MCP client authentication or authorization failed |
| `128 + N` | Stopped by signal N (for example `130` for Ctrl-C) |
