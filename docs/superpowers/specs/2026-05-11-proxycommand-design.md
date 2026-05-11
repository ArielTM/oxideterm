# Full ProxyCommand support — design

**Date:** 2026-05-11
**Author:** Ariel (ArielTM)
**Status:** Draft → awaiting user review before implementation plan
**Roadmap reference:** "Full ProxyCommand support" — present as an unchecked TODO in every README locale (en, zh-Hans, zh-Hant, ja, ko, fr, de, es, it, pt-BR, vi).

---

## Goal

Add full OpenSSH-compatible `ProxyCommand` support to OxideTerm. This means: the user can save a connection whose transport is a child process (typically `cloudflared`, `ssh -W`, `aws ssm start-session`, `gcloud compute start-iap-tunnel`, or any other tool that bridges stdin/stdout to a remote SSH endpoint), and every SSH-dependent feature (shell, SFTP, port-forwarding, reconnect, agent forwarding) works over that transport identically to a direct TCP connection.

## Non-goals

- `ProxyUseFdpass` (fd-passing variant of ProxyCommand) — niche; deferred.
- CLI / programmatic per-connect override of `proxy_command` — out of v1 scope.
- `Match` blocks in `~/.ssh/config` — separate parser feature.
- Per-connect approval modals or approved-hash tracking — explicit user decision to trust on save (one-time warning).
- Stacking `ProxyCommand` and `ProxyJump` — mutually exclusive, mirroring OpenSSH semantics.
- A dedicated UI panel for tailing ProxyCommand stderr — logs go through `tracing`; failure tail surfaces in error messages.

## Trust assumptions

| Asset | Trust level | Rationale |
|---|---|---|
| Strings the user types into the modal | Trusted | User typed it; matches OpenSSH behavior. One save-time warning shown. |
| `~/.ssh/config` on the local machine | Trusted | User's own file; imports populate `proxy_command` and run without re-prompt. |
| `.oxide` encrypted bundle imports | Trusted (explicit decision) | User chose simple imports. Documented in *Non-goals*. |
| Target `host` / `port` / `username` | **Untrusted** | Flow into `%h %p %r` substitutions inside a shell-interpreted string. Must be shell-quoted. |
| Child process stdout (the SSH byte stream) | Trusted as bytes, validated by russh | russh enforces SSH crypto over whatever bytes flow. |
| Child process stderr | Untrusted text | Captured, logged, surfaced in errors; rendered with React's default escaping. |

The injection we actively defend against: a malicious sync record or imported bundle setting `host = "evil$(rm -rf ~)"` and getting code execution via naïve substitution into a shell template. `expand_tokens()` shell-quotes every substituted value before splicing.

---

## Architecture

```
SavedConnection (vault, encrypted at rest)
  └─ options.proxy_command: Option<String>            ← NEW
  └─ proxy_chain: Vec<ProxyHopConfig>                  (existing; mutually exclusive)

UI (NewConnectionModal / EditConnectionPropertiesModal)
  └─ Proxy section: Direct │ ProxyJump │ ProxyCommand  ← NEW segmented control
        ProxyCommand pane: textarea + tokens cheatsheet (%h %p %r %n %%) + warning banner
        Toggling away clears the inactive field's state

Tauri command surface (commands/config.rs, commands/connect_v2.rs)
  └─ save_connection / update_connection: validate "not both"; pass through proxy_command
  └─ connect_v2 / quick_connect: accept proxy_command on ConnectRequest
  └─ test_connection: dispatch to connect_via_proxy_command_for_test for the test button
  └─ ~/.ssh/config import (config/ssh_config.rs:785): populate options.proxy_command,
     remove the "not supported" warn branch

Connect dispatch (ssh/client.rs::SshClient::connect, ssh/connection_registry.rs reconnect path)
  if options.proxy_command.is_some() && proxy_chain.is_empty():
      → ssh::proxy_command::connect_via_proxy_command(...)    ← NEW
  elif !proxy_chain.is_empty():
      → ssh::proxy::connect_via_proxy(...)                    (existing)
  else:
      → direct TcpStream::connect → russh::client::connect()  (existing)

ssh/proxy_command.rs (NEW)
  expand_tokens(spec) → Result<String, ExpandError>          (shell-quotes substituted values)
  spawn_proxy_command(expanded) → ProxyCommandStream         (sh -c on Unix, cmd /C on Windows)
  ProxyCommandStream  impl AsyncRead + AsyncWrite over child stdin/stdout
       Drop: close stdin → 2 s graceful → SIGKILL / TerminateProcess
  connect_via_proxy_command(spec, auth, ...) → ProxyCommandConnection
       = russh::client::connect_stream(config, stream, handler) + auth + wrap
  connect_via_proxy_command_for_test(...) → Result<_, ProxyCommandConnectError>
       sibling for the test button, returns structured errors
  ProxyCommandConnection { target_handle: Handle<ClientHandler>, _child_guard: ChildGuard }
       Drop chain: handle disconnects → stream drops → child reaped
```

Both ProxyJump and ProxyCommand return a `russh::client::Handle<ClientHandler>`, so SFTP, port-forward bridges, reconnect, and agent forwarding all work through ProxyCommand with no changes downstream — full feature parity with direct TCP and ProxyJump.

---

## Section 1 — Test-button flow

`commands/connect_v2.rs::test_connection` already branches between `connect_via_proxy_for_test` (jump) and `SshClient::connect(None)` (direct). We add a third branch for `proxy_command`:

```
test_connection(ConnectRequest{ proxy_command, proxy_chain, ... }):
  if proxy_command.is_some() && proxy_chain is empty:
      → ssh::proxy_command::connect_via_proxy_command_for_test(...)
        returns Result<ProxyCommandConnection, ProxyCommandConnectError>
        drop the connection (kills the child via Drop)
  elif proxy_chain non-empty:
      → connect_via_proxy_for_test(...)            (existing)
  else:
      → SshClient::connect(None)                   (existing)
```

`ProxyCommandConnectError` variants map to existing diagnostic taxonomy:

| Variant | Maps to phase | Maps to category |
|---|---|---|
| `Spawn { source }` — ENOENT, permission denied, bad shell | `Preparation` | `ProxyCommandFailure` (NEW) |
| `EarlyExit { code, stderr_tail }` — child exited before handshake | `Preparation` | `ProxyCommandFailure` |
| `Handshake { source }` — russh handshake over the stream failed | `Transport` | mapped by existing classifier |
| `HostKey { source }` | `HostKeyVerification` | existing |
| `Auth { source }` | `Authentication` | existing |

Two small taxonomy additions: `TestConnectionLocationKind::ProxyCommand` (so the banner says ProxyCommand rather than Target/JumpHost) and `TestConnectionCategory::ProxyCommandFailure` (so a missing binary reads distinctly from an auth rejection).

---

## Section 2 — `ssh/proxy_command.rs` types & API surface

```rust
// src-tauri/src/ssh/proxy_command.rs   (NEW)

#[derive(Debug, Clone)]
pub struct ProxyCommandSpec {
    pub template: String,        // raw, as the user typed it (%h %p %r %n %%)
    pub target_host: String,
    pub target_port: u16,
    pub target_user: String,
    pub alias: Option<String>,   // %n; falls back to target_host if None
}

/// Pure function — exposed for unit tests.
pub fn expand_tokens(spec: &ProxyCommandSpec) -> Result<String, ExpandError>;

/// AsyncRead+AsyncWrite over a spawned child's stdio.
/// On Drop: close stdin → wait 2 s → SIGKILL / TerminateProcess.
pub struct ProxyCommandStream { ... }
impl AsyncRead  for ProxyCommandStream { ... }
impl AsyncWrite for ProxyCommandStream { ... }

/// Owns the child & the stderr collector task.
struct ChildGuard {
    child: Option<Child>,
    stderr_tail: Arc<parking_lot::Mutex<RingBuffer>>,  // last ~4 KB
    stderr_task: Option<tokio::task::JoinHandle<()>>,
}

pub fn spawn_proxy_command(expanded: &str) -> Result<ProxyCommandStream, SshError>;

pub struct ProxyCommandConnection {
    pub target_handle: Handle<ClientHandler>,
    _child_guard: ChildGuard,
}
impl ProxyCommandConnection {
    pub fn into_target_handle(self) -> Handle<ClientHandler>;
    pub(crate) fn into_parts(self) -> (Handle<ClientHandler>, ChildGuard);
}

/// Production entry point.
pub async fn connect_via_proxy_command(
    spec: &ProxyCommandSpec,
    target_auth: &AuthMethod,
    timeout_secs: u64,
    trust_host_key: Option<bool>,
    expected_host_key_fingerprint: Option<String>,
    strict: bool,
    agent_forwarding: bool,
) -> Result<ProxyCommandConnection, SshError>;

/// Structured-error sibling for the test button.
pub async fn connect_via_proxy_command_for_test(
    spec: &ProxyCommandSpec,
    target_auth: &AuthMethod,
    timeout_secs: u64,
) -> Result<ProxyCommandConnection, ProxyCommandConnectError>;

#[derive(Debug)]
pub enum ProxyCommandConnectError {
    Spawn      { source: std::io::Error },
    EarlyExit  { code: Option<i32>, stderr_tail: String },
    Handshake  { source: SshError },
    HostKey    { source: SshError },
    Auth       { source: SshError },
}

#[derive(Debug, thiserror::Error)]
pub enum ExpandError {
    #[error("hostname contains characters that cannot be safely shell-quoted: {0:?}")]
    UnsafeHostname(String),
    #[error("username contains characters that cannot be safely shell-quoted: {0:?}")]
    UnsafeUsername(String),
}
```

Design choices:

- **`ProxyCommandStream` and `ProxyCommandConnection` are separate.** Stream is the transport; connection is the post-handshake wrapper. Matches how `proxy.rs` separates `ChannelStream` from `ProxyConnection`.
- **`ChildGuard` owns the stderr-tail ring buffer.** Shared via `Arc` with the `EarlyExit` error builder so the failure path can attach the last ~4 KB of stderr.
- **Production vs test entry points are explicit.** The production path collapses every failure into `SshError`; the `_for_test` path returns the structured enum the diagnostic UI consumes. A thin private helper does the actual work and the two public functions wrap it.
- **No chain abstraction.** ProxyCommand is single-shot by definition.

---

## Section 3 — Dispatch wiring

### 3.1 `ssh/config.rs::SshConfig`

```rust
pub struct SshConfig {
    // ... existing fields ...
    pub proxy_command: Option<ProxyCommandSpec>,   // NEW
}
```

`SshConfig` already carries `proxy_chain`. The call-builder enforces "at most one of {proxy_chain, proxy_command} is Some" (defense in depth — UI also enforces).

### 3.2 `ssh/client.rs::SshClient::connect()`

Today (line 95) the function does `TcpStream::connect` then `russh::client::connect_stream`. We make the transport pluggable:

```rust
let (handle, child_guard) = if let Some(spec) = self.config.proxy_command.as_ref() {
    let conn = connect_via_proxy_command(spec, ...).await?;
    let (h, g) = conn.into_parts();
    (h, Some(g))
} else if let Some(chain) = self.config.proxy_chain.as_ref().filter(|c| !c.is_empty()) {
    let proxy_conn = connect_via_proxy(...).await?;
    (proxy_conn.into_target_handle(), None)
} else {
    let stream = tokio::net::TcpStream::connect(socket_addr).await?;
    let h = russh::client::connect_stream(Arc::new(ssh_config), stream, handler).await?;
    (h, None)
};
```

`SshSession::new` grows an optional `_child_guard` field that's parked until the session drops. Drop chain: `SshSession` → `Handle` disconnects → `_child_guard` runs graceful-then-SIGKILL.

### 3.3 Reconnect path

`ssh/connection_registry.rs:1362-1365` and `session/auto_reconnect.rs` already call `russh::client::connect_stream` for the ProxyJump case. We refactor that single call into the same three-way switch as `SshClient::connect()`, sharing a private helper `build_transport_and_connect(config) → (Handle, Option<ChildGuard>)` so connect and reconnect aren't drifting copies.

**Reconnect rule:** the reconnect path must drop the previous `_child_guard` (killing the old child) *before* spawning a new ProxyCommand. The existing reconnect code disconnects-then-reconnects via the registry, so a `take()` on the old guard slot before the new connect call is sufficient.

### 3.4 Tauri command surface

| Command | File | Change |
|---|---|---|
| `connect_v2`, `quick_connect` | `commands/connect_v2.rs` | `ConnectRequest` gains `proxy_command: Option<String>`. Reject if both `proxy_command` and non-empty `proxy_chain` are set. |
| `test_connection` | `commands/connect_v2.rs:892` | New branch dispatching to `connect_via_proxy_command_for_test` per Section 1. |
| `save_connection`, `update_connection` | `commands/config.rs` | `SaveConnectionRequest` / update payload gain `proxy_command: Option<String>`. Stored at `SavedConnection.options.proxy_command`. Same mutual-exclusivity validation. |
| `list_connections` / `get_connection` | `commands/config.rs` | `ConnectionInfo` DTO gains `proxy_command: Option<String>` for the editor round-trip. |
| `import_ssh_config_hosts` | `commands/config.rs` + `config/ssh_config.rs:785` | Remove the warn-only branch; populate the new field. No new prompt. |
| Sync snapshot — `SavedConnectionSyncRecord` | `commands/config.rs:557` | Field rides along via the existing `ConnectionOptions` round-trip. |

### 3.5 Schema migration

`CONFIG_VERSION` stays at `1`. The new field is `Option<String>` with `serde(default)` + `skip_serializing_if = Option::is_none`. Round-trip test: load a v1 config with no `proxy_command`, save, byte-diff vs. original — must be empty. Added to the existing config-roundtrip test suite.

---

## Section 4 — Frontend changes

### 4.1 Type surface — `src/types/index.ts`

```ts
export interface ConnectRequest {
  // ...
  proxy_chain?: ProxyHopConfig[];
  proxy_command?: string;          // NEW — mutually exclusive with proxy_chain
}

export interface SaveConnectionRequest {
  // ...
  proxy_chain?: SaveProxyHopRequest[];
  proxy_command?: string;          // NEW
  post_connect_command?: string;
}

export interface ConnectionInfo {
  // ...
  proxy_chain?: ProxyHopInfo[];
  proxy_command?: string;          // NEW
}

export type TestConnectionLocationKind = 'target' | 'jump_host' | 'proxy_command';
export type TestConnectionCategory = ... | 'proxy_command_failure';
```

JSON keys are snake_case to match the existing Rust ↔ TS convention.

### 4.2 The Proxy section toggle — `NewConnectionModal.tsx`

Replace the current inline "Proxy chain" disclosure with a segmented control + conditional pane:

```
┌─ Proxy ───────────────────────────────────────────────┐
│  ( • ) Direct   ( ) ProxyJump   ( ) ProxyCommand      │
│                                                       │
│  [ pane content based on selection ]                  │
└───────────────────────────────────────────────────────┘
```

State model:

```ts
type ProxyMode = 'direct' | 'jump' | 'command';
const [proxyMode, setProxyMode] = useState<ProxyMode>('direct');
const [proxyServers, setProxyServers] = useState<ProxyHopConfig[]>([]);
const [proxyCommand, setProxyCommand] = useState('');
```

Toggle semantics — clear the inactive field's state on transition:

```
direct  → jump:    no-op
direct  → command: no-op
jump    → direct:  setProxyServers([])
jump    → command: setProxyServers([])
command → direct:  setProxyCommand('')
command → jump:    setProxyCommand('')
```

A user mid-edit can flip without manual cleanup; the eventual payload only ever carries one of the two fields.

ProxyCommand pane:

```
ProxyCommand
┌─────────────────────────────────────────────────────────┐
│ ssh -W %h:%p bastion.example.com                        │
└─────────────────────────────────────────────────────────┘
Tokens:  %h hostname · %p port · %r username · %n alias · %% literal %

⚠ This command runs on every connect with your shell privileges.
  Only paste commands you trust.
```

Textarea is multi-line — real recipes can be long (cloudflared, AWS SSM). The warning banner is the save-time consent moment; also re-shown briefly as a toast on save.

On edit, mode initializes to `'command'` when `proxy_command` is non-empty, to `'jump'` when `proxy_chain` is non-empty, otherwise `'direct'`.

### 4.3 The save / quick-connect call

```ts
const proxyFields = proxyMode === 'jump' && proxyServers.length > 0
  ? { proxy_chain: proxyServers }
  : proxyMode === 'command' && proxyCommand.trim()
    ? { proxy_command: proxyCommand.trim() }
    : {};

const request = {
  host, port, username, auth_type, ...,
  post_connect_command: normalizedPostConnectCommand || null,
  ...proxyFields,
};
```

`canSubmit` gains: `proxyMode === 'command' ? proxyCommand.trim().length > 0 : true`.

The `kbiDisabledForProxyChain` check at line 122 grows an OR for command mode — KBI through a piped child has the same no-UI-to-prompt-from problem.

### 4.4 Edit modal — `EditConnectionPropertiesModal.tsx`

Same segmented-control treatment, same state model, same toggle semantics. Smaller diff because Edit doesn't have host-key flows or quick-connect prefill.

### 4.5 Test button — Vitest test changes

`apiMocks.testConnection` cases:

- ProxyCommand mode → assert `proxy_command` in payload, `proxy_chain` undefined
- Toggle `jump → command` → assert `proxy_chain` cleared
- Diagnostic with `category: 'proxy_command_failure'` → renders the new failure banner with stderr tail

`src/lib/testConnectionRequest.ts` gets `assertSingleProxyMode()` invariant.

### 4.6 i18n — 12 locale bundles

All locales updated in this PR. New keys in `connections.json` and `modals.json`:

```jsonc
"proxy": {
  "section_title": "Proxy",
  "mode_direct": "Direct",
  "mode_jump": "ProxyJump",
  "mode_command": "ProxyCommand",
  "command_placeholder": "ssh -W %h:%p bastion.example.com",
  "command_tokens_help": "Tokens: %h hostname · %p port · %r username · %n alias · %% literal %",
  "command_security_warning": "This command runs on every connect with your shell privileges. Only paste commands you trust.",
  "command_required": "ProxyCommand cannot be empty in this mode",
  "diagnostic_proxy_command_failure": "ProxyCommand failed: {{detail}}",
  "diagnostic_proxy_command_early_exit": "ProxyCommand exited (code {{code}}) before SSH handshake. stderr: {{stderr}}"
}
```

`ProxyCommand` / `ProxyJump` proper nouns stay untranslated. Machine-translated body strings reviewed for zh-CN, ja, de, fr where the project tends to gloss most carefully.

---

## Section 5 — Security model

### 5.1 Shell-mode execution

Templates run under `/bin/sh -c <expanded>` on Unix and `cmd.exe /C <expanded>` on Windows. The user's interactive shell (zsh/fish/pwsh) is irrelevant — `/bin/sh` is POSIX-guaranteed.

### 5.2 Token expansion — `expand_tokens()` contract

Substitutes `%h %p %r %n %%` into the template. **Substituted values are shell-quoted before splicing.**

- Unix: wrap each substituted value in single quotes; escape any literal single quote as `'\''`. So `host = "evil$(rm -rf ~)"` becomes `'evil$(rm -rf ~)'` — a literal string to the shell, not command substitution.
- Windows (cmd.exe): wrap in double quotes and double-up internal double quotes. Reject hostnames containing `\r`, `\n`, `\0`, `%`, `"` at the API layer with a clear error — cmd.exe quoting cannot safely represent them.

Hostnames legitimately can't contain those characters per RFC 1123 / RFC 3986. Unit tests cover adversarial inputs.

### 5.3 Out of defense scope

- User pastes `rm -rf ~` themselves — they typed it; OpenSSH would also run it.
- Malicious binary on `$PATH` — OS-level concern; same risk a normal shell has.
- Imported bundle from attacker with malicious ProxyCommand — explicit user decision to trust imports uniformly; documented in *Non-goals*.
- Proxy command leaking credentials in its own arguments — not our problem to scrub; would break legitimate `--service-token-secret $ENV` patterns.

### 5.4 Logging hygiene

- The expanded command (post-substitution) is logged at `debug` only.
- The template (pre-substitution) is logged at `info` — it's exactly what the user saved.
- Stderr lines log at `info` with session_id as a span field; `RUST_LOG` controls visibility.
- Error messages containing stderr tails truncate to 512 chars and run through `String::escape_default()`.

### 5.5 Process isolation

- Child inherits the user's full environment (cloudflared and similar tools need `SSH_AUTH_SOCK`, OAuth tokens, etc).
- Unix: spawned without `setsid()`, in the same session/process group as OxideTerm. Killing OxideTerm kills its proxy children.
- Windows: `CREATE_NEW_PROCESS_GROUP` not set — same reason.
- No privilege elevation; none to drop.

---

## Section 6 — Error handling

| Boundary | When it fires | `SshError` (production) | `ProxyCommandConnectError` (test) |
|---|---|---|---|
| **Spawn** | `Command::spawn()` returns `Err` | `ConnectionFailed("ProxyCommand failed to start: {io_err}")` | `Spawn { source }` |
| **EarlyExit** | Child exits before russh reads a single handshake byte | `ConnectionFailed("ProxyCommand exited (code {n}) before SSH handshake. stderr: {tail}")` | `EarlyExit { code, stderr_tail }` |
| **Handshake** | Russh handshake fails (server didn't speak SSH, wrong port, etc.) | `ConnectionFailed("SSH handshake over ProxyCommand failed: {detail}")` | `Handshake { source }` |
| **Auth** | Handshake OK but auth rejected | Existing `AuthenticationFailed(...)` | `Auth { source }` |

### 6.1 EarlyExit detection

```rust
let mut child = Command::new(shell)
    .arg(shell_flag).arg(&expanded)
    .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
    .spawn()?;

let stderr_handle = child.stderr.take().unwrap();
let wait_handle = tokio::spawn(async move { child.wait().await });

tokio::select! {
    res = connect_stream(ssh_config, stream, handler) => {
        // Proxy stays alive; proceed to auth.
        res
    }
    exit = wait_handle => {
        // Child died before handshake completed.
        let tail = drain_stderr_tail(&stderr_buffer).await;
        Err(SshError::ConnectionFailed(format!(
            "ProxyCommand exited (code {:?}) before SSH handshake. stderr: {}",
            exit.ok().and_then(|s| s.code()), tail.escape_default()
        )))
    }
}
```

This mirrors the existing `tokio::time::timeout` race in `ssh/proxy.rs:448`.

### 6.2 Timeout

The whole `connect_via_proxy_command` body is wrapped in `tokio::time::timeout(Duration::from_secs(timeout_secs), ...)` — same knob the user already tunes (default 30 s), same pattern as direct + ProxyJump. On timeout: the future drops, the stream drops, `ChildGuard::Drop` kills the child.

### 6.3 Reconnect retry policy

`session/auto_reconnect.rs` already retries on `SshError` with backoff. Spawn failures with `ErrorKind::NotFound` (binary doesn't exist) are wrapped in an `is_permanent_proxy_failure()` predicate that short-circuits retry — the binary won't reappear by retrying. Other spawn errors still retry.

### 6.4 User-visible messages

| Scenario | Message |
|---|---|
| Typo in command name | "Couldn't run ProxyCommand: program not found" |
| Command needs unloaded credential | "ProxyCommand exited (code 1) before SSH handshake. stderr: Error: not logged in. Run `cloudflared access login ...`" |
| Hostname valid, wrong target service | "SSH handshake over ProxyCommand failed: server did not present an SSH banner" |
| Wrong username | Existing "Authentication rejected by server" |
| User typed `none` | Treated as empty (case-insensitive match, matches `config/ssh_config.rs:786` convention) |

### 6.5 Frontend rendering

`TestConnectionDiagnostic` phase/category-keyed lookup gains two new locale keys (`diagnostic_proxy_command_failure`, `diagnostic_proxy_command_early_exit`) with `{{detail}}`, `{{code}}`, `{{stderr}}` interpolation. Stderr tail rendered inside `<pre>` with `white-space: pre-wrap`. React's default escaping handles the untrusted-text concern.

---

## Section 7 — Testing strategy

Convention: unit tests in `#[cfg(test)] mod tests` inside the module; integration tests in a sibling `*_integration_tests.rs` with an in-process russh server (no external sshd, no env-flag gating).

### 7.1 Unit tests — `ssh/proxy_command.rs`

| Test | Asserts |
|---|---|
| `expand_tokens_basic` | `%h %p %r %n %%` substituted correctly. |
| `expand_tokens_no_tokens` | Template without `%` unchanged. |
| `expand_tokens_repeated_tokens` | `%h-%h-%p` — all occurrences replaced. |
| `expand_tokens_alias_falls_back_to_host` | `alias = None` → `%n` resolves to `target_host`. |
| `expand_tokens_quotes_unix_metacharacters` | `host = "evil$(rm -rf ~)"` produces literal single-quoted string, not command substitution. |
| `expand_tokens_quotes_unix_single_quote` | `host = "foo'bar"` → `'foo'\''bar'`. |
| `expand_tokens_unix_newline_rejected` | `host = "foo\nbar"` returns `ExpandError`. |
| `expand_tokens_windows_double_quote_rejected` | On Windows path, hostname containing `"` returns `ExpandError`. |
| `expand_tokens_double_percent_literal` | `%%h` → literal `%h`. |
| `proxy_command_spec_none_treated_as_empty` | Template exactly `"none"` (case-insensitive, after trim) rejected at construction. |

### 7.2 Integration tests — `ssh/proxy_command_integration_tests.rs`

A small in-repo helper binary (`tests/bin/proxy_bridge.rs`) bridges its stdin/stdout to a TCP socket given `(host, port)` argv. Cargo builds it; tests reference its path via `env!("CARGO_BIN_EXE_proxy_bridge")`. The russh `TestSshServer` from `proxy_integration_tests.rs:51-77` is extracted into a shared `mod common`.

| Test | Verifies |
|---|---|
| `test_proxy_command_password_auth_succeeds` | Happy path: spawn bridge → handshake → password → success. |
| `test_proxy_command_key_auth_succeeds` | Same with publickey. |
| `test_proxy_command_certificate_auth_succeeds` | Same with certificate. |
| `test_proxy_command_token_expansion_runtime` | `%h %p` reach the bridge as the right host:port argv. |
| `test_proxy_command_spawn_failure_returns_spawn_variant` | `/definitely/not/a/binary` → `Spawn { ErrorKind::NotFound }`. |
| `test_proxy_command_early_exit_returns_stderr_tail` | `sh -c 'echo "not logged in" >&2; exit 1'` → `EarlyExit` with tail. |
| `test_proxy_command_handshake_failure_when_target_not_ssh` | Bridge to a plain TCP echo server → `Handshake`. |
| `test_proxy_command_auth_failure_returns_auth_variant` | Bridge to sshd, wrong password → `Auth`. |
| `test_proxy_command_timeout_fires` | Bridge that `sleep 60` → outer 2s timeout fires; verify no orphan process. |
| `test_proxy_command_child_killed_on_connection_drop` | Successful connection → drop → child exits within 3 s. |
| `test_proxy_command_reconnect_respawns_fresh_child` | Reconnect produces a different PID; old PID gone. |
| `test_proxy_command_mutually_exclusive_with_proxy_chain` | `SshConfig` builder rejects both-set. |

### 7.3 Tauri-command tests — `commands/connect_v2.rs::tests`

| Test | Verifies |
|---|---|
| `test_build_session_auth_with_proxy_command` | `ConnectRequest` with `proxy_command` builds `SshConfig` with `proxy_command = Some`, `proxy_chain = None`. |
| `test_connect_request_rejects_both_proxy_modes` | Validator rejects both-set. |
| `test_test_connection_with_proxy_command_routes_correctly` | Dispatch hits `connect_via_proxy_command_for_test`. |
| `test_build_proxy_command_failure_diagnostic` | Diagnostic builder produces `TestConnectionLocationKind::ProxyCommand` + `ProxyCommandFailure` category for spawn/early-exit. |

### 7.4 Frontend Vitest tests

| File | Test |
|---|---|
| `src/test/components/NewConnectionModal.proxyMode.test.tsx` (new) | Toggle clears inactive field; payload carries exactly one of the two; test button uses same shape. |
| `src/test/components/EditConnectionPropertiesModal.proxyMode.test.tsx` (new) | Opening a connection with `proxy_command` selects command mode; toggling to jump-with-no-hops disables submit. |
| `src/test/components/NewConnectionModal.hostKey.test.tsx` (existing) | Cases for `category: 'proxy_command_failure'` rendering stderr tail. |
| `src/test/lib/testConnectionRequest.test.ts` (existing) | `assertSingleProxyMode()` invariant + transitions. |

### 7.5 SSH-config import tests — `config/ssh_config.rs::tests`

| Test | Asserts |
|---|---|
| `test_parse_proxycommand_populates_field` | Host with `ProxyCommand ssh -W %h:%p bastion` parses into `proxy_command = Some(...)`; no warning. |
| `test_parse_proxycommand_none_is_ignored` | `ProxyCommand none` (any case) → `None`. |
| `test_parse_proxycommand_and_proxyjump_in_same_host` | Both directives populate both fields; dispatch enforces precedence later. |

### 7.6 What we explicitly don't test in CI

- Real `cloudflared` / `aws ssm` / `gcloud compute ssh` recipes — manual checklist instead (Section 8).
- Cross-shell variations (zsh, fish) — we always invoke `/bin/sh` or `cmd.exe`.
- Windows `cmd.exe` quoting edge cases beyond unit tests — unsafe characters rejected at the API boundary.

---

## Section 8 — Logistics

### 8.1 Manual validation checklist (pre-release)

- `cloudflared access ssh --hostname %h.example.com` — cloudflared Zero Trust
- `ssh -W %h:%p bastion.internal` — classic bastion via stock OpenSSH
- `aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p`
- `gcloud compute start-iap-tunnel %h %p --listen-on-stdin`
- `sshpiper %h %p`
- Deliberately-failing case: `nonexistent-binary` → verify "program not found" banner

### 8.2 Delivery — fork & feature branch

```
upstream: AnalyseDeCircuit/oxideterm     (currently `origin`)
fork:     ArielTM/oxideterm              (via `gh repo fork`)
branch:   feat/proxycommand-support      (off main)
PR base:  AnalyseDeCircuit/oxideterm @ main
PR title: feat(ssh): full ProxyCommand support
```

Setup, when implementation is ready to push:

```
gh repo fork AnalyseDeCircuit/oxideterm --remote=true --remote-name=fork
git checkout -b feat/proxycommand-support
# ... implementation lands as multiple commits ...
git push -u fork feat/proxycommand-support
gh pr create --repo AnalyseDeCircuit/oxideterm \
  --base main --head ArielTM:feat/proxycommand-support \
  --title 'feat(ssh): full ProxyCommand support' \
  --body-file docs/superpowers/specs/2026-05-11-proxycommand-design.md
```

`gh repo fork` is idempotent — if `ArielTM/oxideterm` already exists it adds the remote without complaint.

### 8.3 Roadmap line removal

The line `- [ ] Full ProxyCommand support` is in 11 README locales. Final PR commit flips all 11 to `- [x]` in lock-step (en, zh-Hans, zh-Hant, ja, ko, fr, de, es, it, pt-BR, vi). Same commit adds a ProxyCommand mention to the `SSH & Auth` feature-matrix row alongside the existing ProxyJump entry. Proper noun `ProxyCommand` stays untranslated.

### 8.4 Backwards compatibility

- `CONFIG_VERSION` stays at 1.
- New field is `Option<String>` with `serde(default)` + `skip_serializing_if = Option::is_none`. Old configs round-trip byte-identical.
- Sync records carry the field through existing `ConnectionOptions` serialization. Older OxideTerm instances receiving a synced record deserialize it as unknown-but-preserved, re-save it unchanged, simply don't act on it. Mixed-version sync doesn't lose data.
- The `ProxyCommand is not supported` warning at `ssh_config.rs:788` is replaced by silent population — no log spam regression.
- For users not touching the feature: zero behavior change.

---

## Open questions for review

None — every clarifying question (Q1–Q16) was resolved before this spec was written. If reviewing this doc surfaces new questions, file them as comments and we'll iterate before the implementation plan is written.
