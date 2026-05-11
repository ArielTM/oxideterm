// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

//! ProxyCommand support for SSH.
//!
//! Executes a user-supplied shell command on every connect; bridges the
//! child's stdin/stdout to russh as an `AsyncRead + AsyncWrite` transport.
//!
//! See `docs/superpowers/specs/2026-05-11-proxycommand-design.md` for the
//! full design, threat model, and rationale.

use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use parking_lot::Mutex;
use russh::client::{self, Handle};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tracing::{debug, info, warn};

use super::auth::{
    authenticate_certificate_best_algo, authenticate_password, authenticate_publickey_best_algo,
    build_client_config, ensure_auth_success, load_certificate_auth_material,
    load_private_key_material, try_none_auth_probe, DEFAULT_AUTH_TIMEOUT_SECS,
};
use super::client::ClientHandler;
use super::config::AuthMethod;
use super::error::SshError;

/// `AsyncRead + AsyncWrite` over a spawned child's stdin/stdout.
///
/// Owned by `ProxyCommandConnection` (which also owns the `ChildGuard`
/// that kills the process on drop).
pub struct ProxyCommandStream {
    stdout: ChildStdout,
    stdin: ChildStdin,
}

impl ProxyCommandStream {
    pub(crate) fn new(stdout: ChildStdout, stdin: ChildStdin) -> Self {
        Self { stdout, stdin }
    }
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Last-N-bytes ring buffer for stderr capture.
const STDERR_TAIL_LIMIT: usize = 4096;

#[derive(Debug, Default)]
pub(crate) struct StderrTail {
    buf: Vec<u8>,
}
impl StderrTail {
    fn push_chunk(&mut self, chunk: &[u8]) {
        if chunk.len() >= STDERR_TAIL_LIMIT {
            self.buf.clear();
            self.buf.extend_from_slice(&chunk[chunk.len() - STDERR_TAIL_LIMIT..]);
            return;
        }
        let overflow = (self.buf.len() + chunk.len()).saturating_sub(STDERR_TAIL_LIMIT);
        if overflow > 0 {
            self.buf.drain(0..overflow);
        }
        self.buf.extend_from_slice(chunk);
    }
    pub(crate) fn snapshot(&self) -> String {
        String::from_utf8_lossy(&self.buf).to_string()
    }
}

/// Owns the spawned child and the stderr-reader task.
///
/// `Drop` issues a synchronous `start_kill()` (best-effort SIGKILL on Unix,
/// `TerminateProcess` on Windows). For graceful teardown, callers should
/// invoke `close().await` before dropping.
pub struct ChildGuard {
    child: Option<Child>,
    stderr_task: Option<tokio::task::JoinHandle<()>>,
    pub(crate) stderr_tail: Arc<Mutex<StderrTail>>,
}

impl ChildGuard {
    pub(crate) fn new(
        mut child: Child,
        stderr_tail: Arc<Mutex<StderrTail>>,
    ) -> Self {
        let stderr_task = child.stderr.take().map(|mut stderr| {
            let tail = stderr_tail.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stderr.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            let chunk = &buf[..n];
                            tail.lock().push_chunk(chunk);
                            // Log each line at info with session-id span elsewhere.
                            if let Ok(s) = std::str::from_utf8(chunk) {
                                for line in s.lines() {
                                    if !line.is_empty() {
                                        info!(target: "proxy_command::stderr", "{}", line);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            debug!("proxy_command stderr read error: {}", e);
                            break;
                        }
                    }
                }
            })
        });
        Self {
            child: Some(child),
            stderr_task,
            stderr_tail,
        }
    }

    /// Graceful close: close stdin (signals EOF), wait up to 2 s, then kill.
    pub async fn close(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        // Close stdin so the child sees EOF.
        drop(child.stdin.take());
        let wait = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        match wait {
            Ok(Ok(status)) => {
                debug!("proxy_command exited cleanly: {}", status);
            }
            Ok(Err(e)) => {
                warn!("proxy_command wait errored: {}", e);
            }
            Err(_) => {
                warn!("proxy_command did not exit within 2s; killing");
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        }
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // Synchronous best-effort kill. The actual `wait()` is left to
            // the kernel; we cannot await inside `Drop`. The stderr reader
            // task ends naturally once the pipe closes.
            let _ = child.start_kill();
        }
        if let Some(handle) = self.stderr_task.take() {
            handle.abort();
        }
    }
}

/// User-typed ProxyCommand template plus the runtime values to substitute.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProxyCommandSpec {
    pub template: String,
    pub target_host: String,
    pub target_port: u16,
    pub target_user: String,
    pub alias: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExpandError {
    #[error("hostname contains characters that cannot be safely shell-quoted: {0:?}")]
    UnsafeHostname(String),
    #[error("username contains characters that cannot be safely shell-quoted: {0:?}")]
    UnsafeUsername(String),
    #[error("alias contains characters that cannot be safely shell-quoted: {0:?}")]
    UnsafeAlias(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SpecError {
    #[error("ProxyCommand template is empty")]
    Empty,
    #[error("ProxyCommand is explicitly disabled (`none`)")]
    Disabled,
}

impl ProxyCommandSpec {
    /// Build a spec from a user template, normalizing OpenSSH's special
    /// `none` value (case-insensitive) into `SpecError::Disabled` so the
    /// caller treats it as "no proxy command at all".
    pub fn from_template(
        template: &str,
        target_host: String,
        target_port: u16,
        target_user: String,
        alias: Option<String>,
    ) -> Result<Self, SpecError> {
        let trimmed = template.trim();
        if trimmed.is_empty() {
            return Err(SpecError::Empty);
        }
        if trimmed.eq_ignore_ascii_case("none") {
            return Err(SpecError::Disabled);
        }
        Ok(Self {
            template: trimmed.to_string(),
            target_host,
            target_port,
            target_user,
            alias,
        })
    }
}

#[cfg(unix)]
fn is_quotable_unix(value: &str) -> bool {
    !value.chars().any(|c| matches!(c, '\0' | '\r' | '\n'))
}

#[cfg(unix)]
fn quote_unix(value: &str) -> String {
    let escaped = value.replace('\'', "'\\''");
    format!("'{}'", escaped)
}

#[cfg(windows)]
fn is_quotable_windows(value: &str) -> bool {
    !value.chars().any(|c| matches!(c, '\0' | '\r' | '\n' | '%' | '"'))
}

#[cfg(windows)]
fn quote_windows(value: &str) -> String {
    let escaped = value.replace('"', "\"\"");
    format!("\"{}\"", escaped)
}

/// Expand `%h %p %r %n %%` tokens in a ProxyCommand template.
///
/// Substituted values are shell-quoted according to the platform
/// (single-quotes on Unix, double-quotes on Windows).
pub fn expand_tokens(spec: &ProxyCommandSpec) -> Result<String, ExpandError> {
    let alias_owned = spec.alias.clone().unwrap_or_else(|| spec.target_host.clone());

    #[cfg(unix)]
    let (quote_fn, is_safe_fn): (fn(&str) -> String, fn(&str) -> bool) =
        (quote_unix, is_quotable_unix);
    #[cfg(windows)]
    let (quote_fn, is_safe_fn): (fn(&str) -> String, fn(&str) -> bool) =
        (quote_windows, is_quotable_windows);

    if !is_safe_fn(&spec.target_host) {
        return Err(ExpandError::UnsafeHostname(spec.target_host.clone()));
    }
    if !is_safe_fn(&spec.target_user) {
        return Err(ExpandError::UnsafeUsername(spec.target_user.clone()));
    }
    if !is_safe_fn(&alias_owned) {
        return Err(ExpandError::UnsafeAlias(alias_owned));
    }

    let host_q = quote_fn(&spec.target_host);
    let user_q = quote_fn(&spec.target_user);
    let alias_q = quote_fn(&alias_owned);
    let port_q = quote_fn(&spec.target_port.to_string());

    let mut out = String::with_capacity(spec.template.len());
    let mut chars = spec.template.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => out.push_str(&host_q),
            Some('p') => out.push_str(&port_q),
            Some('r') => out.push_str(&user_q),
            Some('n') => out.push_str(&alias_q),
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    Ok(out)
}

/// Spawn the expanded ProxyCommand string under the system shell, returning
/// the stream + a `ChildGuard` that owns lifecycle.
///
/// On Unix: `/bin/sh -c <expanded>`.
/// On Windows: `cmd.exe /C <expanded>`.
pub fn spawn_proxy_command(expanded: &str) -> Result<(ProxyCommandStream, ChildGuard), SshError> {
    info!(target: "proxy_command", "spawning ProxyCommand");
    debug!(target: "proxy_command", expanded = %expanded, "expanded template");

    #[cfg(unix)]
    let (program, flag) = ("/bin/sh", "-c");
    #[cfg(windows)]
    let (program, flag) = ("cmd.exe", "/C");

    let mut cmd = Command::new(program);
    cmd.arg(flag)
        .arg(expanded)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| SshError::ConnectionFailed(format!("ProxyCommand failed to start: {}", e)))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| SshError::ConnectionFailed("ProxyCommand: stdin not piped".to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SshError::ConnectionFailed("ProxyCommand: stdout not piped".to_string()))?;

    let stderr_tail = Arc::new(Mutex::new(StderrTail::default()));
    let guard = ChildGuard::new(child, stderr_tail);
    let stream = ProxyCommandStream::new(stdout, stdin);
    Ok((stream, guard))
}

/// Result of a successful ProxyCommand connect.
///
/// Owns both the SSH handle and the `ChildGuard`. Dropping closes the
/// SSH handle (russh sends disconnect) and kills the child.
pub struct ProxyCommandConnection {
    pub target_handle: Handle<ClientHandler>,
    _child_guard: ChildGuard,
}

impl ProxyCommandConnection {
    pub fn into_parts(self) -> (Handle<ClientHandler>, ChildGuard) {
        let ProxyCommandConnection { target_handle, _child_guard } = self;
        (target_handle, _child_guard)
    }
}

/// Run the full connect: spawn child, handshake, authenticate.
///
/// Failures are collapsed to `SshError` for the production path. The test
/// button calls `connect_via_proxy_command_for_test` for a structured error
/// enum (see Task 12).
pub async fn connect_via_proxy_command(
    spec: &ProxyCommandSpec,
    target_auth: &AuthMethod,
    timeout_secs: u64,
    trust_host_key: Option<bool>,
    expected_host_key_fingerprint: Option<String>,
    strict_host_key_checking: bool,
    agent_forwarding: bool,
) -> Result<ProxyCommandConnection, SshError> {
    let expanded = expand_tokens(spec)
        .map_err(|e| SshError::ConnectionFailed(format!("ProxyCommand token expansion failed: {}", e)))?;

    // Outer timeout matches direct + ProxyJump (Spec section 6.2).
    tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        connect_inner(
            &expanded,
            spec,
            target_auth,
            trust_host_key,
            expected_host_key_fingerprint,
            strict_host_key_checking,
            agent_forwarding,
        ),
    )
    .await
    .map_err(|_| SshError::Timeout(format!(
        "ProxyCommand connection to {}:{} timed out", spec.target_host, spec.target_port
    )))?
}

async fn connect_inner(
    expanded: &str,
    spec: &ProxyCommandSpec,
    target_auth: &AuthMethod,
    trust_host_key: Option<bool>,
    expected_host_key_fingerprint: Option<String>,
    strict: bool,
    agent_forwarding: bool,
) -> Result<ProxyCommandConnection, SshError> {
    let (stream, mut guard) = spawn_proxy_command(expanded)?;

    let ssh_config = Arc::new(build_client_config());
    let handler = ClientHandler::with_trust(
        spec.target_host.clone(),
        spec.target_port,
        strict,
        trust_host_key,
        agent_forwarding,
        expected_host_key_fingerprint,
    );

    // Race the handshake against premature child exit.
    let handshake = client::connect_stream(ssh_config, stream, handler);
    let mut handle = match race_handshake_with_child_exit(handshake, &mut guard).await? {
        Some(h) => h,
        None => unreachable!("race_handshake_with_child_exit returns Some on success"),
    };

    let scope = format!("SSH auth via ProxyCommand to {}:{}", spec.target_host, spec.target_port);
    let authenticated = if let Some(result) =
        try_none_auth_probe(&mut handle, &spec.target_user, &scope).await
    {
        result
    } else {
        match target_auth {
            AuthMethod::Password { password } => authenticate_password(
                &mut handle,
                &spec.target_user,
                password,
                DEFAULT_AUTH_TIMEOUT_SECS,
                "Password auth via ProxyCommand timed out",
                "Password auth via ProxyCommand timed out (retry)",
                "Password auth via ProxyCommand",
            ).await?,
            AuthMethod::Key { key_path, passphrase } => {
                let key = load_private_key_material(key_path, passphrase.as_ref().map(|p| p.as_str()))?;
                authenticate_publickey_best_algo(&mut handle, &spec.target_user, key).await?
            }
            AuthMethod::Agent => {
                let mut agent = crate::ssh::agent::SshAgentClient::connect().await?;
                agent.authenticate(&mut handle, spec.target_user.clone()).await?;
                client::AuthResult::Success
            }
            AuthMethod::Certificate { key_path, cert_path, passphrase } => {
                let (key, cert) = load_certificate_auth_material(
                    key_path, cert_path, passphrase.as_ref().map(|p| p.as_str()))?;
                authenticate_certificate_best_algo(&mut handle, &spec.target_user, key, cert).await?
            }
            AuthMethod::KeyboardInteractive => {
                // Per UI rule (NewConnectionModal.tsx), KBI is disabled for
                // ProxyCommand sessions: nowhere to surface prompts. Defensive
                // double-check here.
                return Err(SshError::AuthenticationFailed(
                    "KeyboardInteractive not supported with ProxyCommand".to_string(),
                ));
            }
        }
    };
    ensure_auth_success(&authenticated, "Authentication via ProxyCommand rejected")?;

    Ok(ProxyCommandConnection {
        target_handle: handle,
        _child_guard: guard,
    })
}

/// Run `handshake_fut`; if the child exits first, drain stderr and return
/// an `EarlyExit`-flavored `SshError`.
async fn race_handshake_with_child_exit<F>(
    handshake_fut: F,
    guard: &mut ChildGuard,
) -> Result<Option<Handle<ClientHandler>>, SshError>
where
    F: std::future::Future<Output = Result<Handle<ClientHandler>, SshError>>,
{
    tokio::pin!(handshake_fut);
    // SAFETY of expect: `ChildGuard::new` always sets `child: Some(_)`, and
    // the only path that takes it is `ChildGuard::close().await`, which the
    // caller must NOT invoke before the handshake completes. Adding an early
    // `close()` to the connect flow would break this invariant.
    let child = guard.child.as_mut().expect("ChildGuard holds child during connect");
    tokio::select! {
        res = &mut handshake_fut => match res {
            Ok(h) => Ok(Some(h)),
            Err(e) => Err(SshError::ConnectionFailed(format!(
                "SSH handshake over ProxyCommand failed: {}", e
            ))),
        },
        wait = child.wait() => {
            let code = wait.ok().and_then(|s| s.code());
            // Heuristic: give the stderr reader task 100ms to drain its pipe
            // before snapshotting. Under heavy load some output may be missed;
            // a drain-until-EOF approach is deferred for v1.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let tail = guard.stderr_tail.lock().snapshot();
            let escaped: String = tail.escape_default().take(512).collect();
            Err(SshError::ConnectionFailed(format!(
                "ProxyCommand exited (code {:?}) before SSH handshake. stderr: {}",
                code, escaped
            )))
        }
    }
}

#[derive(Debug)]
pub enum ProxyCommandConnectError {
    Spawn { source: std::io::Error },
    EarlyExit { code: Option<i32>, stderr_tail: String },
    Handshake { source: SshError },
    HostKey { source: SshError },
    Auth { source: SshError },
}

impl std::fmt::Display for ProxyCommandConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn { source } => write!(f, "spawn failed: {}", source),
            Self::EarlyExit { code, stderr_tail } => {
                write!(f, "proxy exited (code {:?}) before handshake: {}", code, stderr_tail)
            }
            Self::Handshake { source } => write!(f, "handshake: {}", source),
            Self::HostKey { source } => write!(f, "host key: {}", source),
            Self::Auth { source } => write!(f, "auth: {}", source),
        }
    }
}
impl std::error::Error for ProxyCommandConnectError {}

pub async fn connect_via_proxy_command_for_test(
    spec: &ProxyCommandSpec,
    target_auth: &AuthMethod,
    timeout_secs: u64,
) -> Result<ProxyCommandConnection, ProxyCommandConnectError> {
    let expanded = expand_tokens(spec).map_err(|e| ProxyCommandConnectError::Spawn {
        source: std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()),
    })?;

    let (stream, mut guard) =
        spawn_proxy_command(&expanded).map_err(|e| match e {
            SshError::ConnectionFailed(msg) => ProxyCommandConnectError::Spawn {
                source: std::io::Error::new(std::io::ErrorKind::Other, msg),
            },
            other => ProxyCommandConnectError::Spawn {
                source: std::io::Error::new(std::io::ErrorKind::Other, other.to_string()),
            },
        })?;

    let ssh_config = Arc::new(build_client_config());
    let handler = ClientHandler::with_trust(
        spec.target_host.clone(),
        spec.target_port,
        false, // non-strict: ephemeral test server keys are never in known_hosts
        Some(false), // trust for this session only (don't persist)
        false,
        None,
    );

    let handshake = client::connect_stream(ssh_config, stream, handler);
    let mut handle = match tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        race_handshake_with_child_exit_test(handshake, &mut guard),
    )
    .await
    {
        Ok(Ok(h)) => h,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(ProxyCommandConnectError::Handshake {
                source: SshError::Timeout(format!(
                    "ProxyCommand test connection to {}:{} timed out",
                    spec.target_host, spec.target_port
                )),
            });
        }
    };

    let scope = format!("Test SSH auth via ProxyCommand to {}:{}", spec.target_host, spec.target_port);
    let authenticated = if let Some(result) =
        try_none_auth_probe(&mut handle, &spec.target_user, &scope).await
    {
        result
    } else {
        match target_auth {
            AuthMethod::Password { password } => authenticate_password(
                &mut handle, &spec.target_user, password,
                DEFAULT_AUTH_TIMEOUT_SECS,
                "Password auth via ProxyCommand timed out",
                "Password auth via ProxyCommand timed out (retry)",
                "Password auth via ProxyCommand (test)",
            )
            .await
            .map_err(|e| ProxyCommandConnectError::Auth { source: e })?,
            AuthMethod::Key { key_path, passphrase } => {
                let key = load_private_key_material(key_path, passphrase.as_ref().map(|p| p.as_str()))
                    .map_err(|e| ProxyCommandConnectError::Auth { source: e })?;
                authenticate_publickey_best_algo(&mut handle, &spec.target_user, key)
                    .await
                    .map_err(|e| ProxyCommandConnectError::Auth { source: e })?
            }
            AuthMethod::Agent => {
                let mut agent = crate::ssh::agent::SshAgentClient::connect()
                    .await
                    .map_err(|e| ProxyCommandConnectError::Auth { source: e })?;
                agent.authenticate(&mut handle, spec.target_user.clone())
                    .await
                    .map_err(|e| ProxyCommandConnectError::Auth { source: e })?;
                client::AuthResult::Success
            }
            AuthMethod::Certificate { key_path, cert_path, passphrase } => {
                let (key, cert) = load_certificate_auth_material(
                    key_path, cert_path, passphrase.as_ref().map(|p| p.as_str()))
                    .map_err(|e| ProxyCommandConnectError::Auth { source: e })?;
                authenticate_certificate_best_algo(&mut handle, &spec.target_user, key, cert)
                    .await
                    .map_err(|e| ProxyCommandConnectError::Auth { source: e })?
            }
            AuthMethod::KeyboardInteractive => {
                return Err(ProxyCommandConnectError::Auth {
                    source: SshError::AuthenticationFailed(
                        "KeyboardInteractive not supported with ProxyCommand".to_string(),
                    ),
                });
            }
        }
    };
    ensure_auth_success(&authenticated, "Authentication via ProxyCommand rejected")
        .map_err(|e| ProxyCommandConnectError::Auth { source: e })?;

    Ok(ProxyCommandConnection { target_handle: handle, _child_guard: guard })
}

async fn race_handshake_with_child_exit_test<F>(
    handshake_fut: F,
    guard: &mut ChildGuard,
) -> Result<Handle<ClientHandler>, ProxyCommandConnectError>
where
    F: std::future::Future<Output = Result<Handle<ClientHandler>, SshError>>,
{
    tokio::pin!(handshake_fut);
    // Same invariant as the production helper above: `ChildGuard::new` set
    // `child: Some(_)` and `close()` hasn't been called yet on this path.
    let child = guard.child.as_mut().expect("ChildGuard holds child during connect");
    tokio::select! {
        res = &mut handshake_fut => match res {
            Ok(h) => Ok(h),
            Err(e) => {
                let msg = e.to_string();
                // russh's host-key rejection arrives as a protocol error.
                if msg.to_lowercase().contains("host key") {
                    Err(ProxyCommandConnectError::HostKey {
                        source: SshError::ProtocolError(msg),
                    })
                } else {
                    Err(ProxyCommandConnectError::Handshake {
                        source: SshError::ProtocolError(msg),
                    })
                }
            }
        },
        wait = child.wait() => {
            let code = wait.ok().and_then(|s| s.code());
            tokio::time::sleep(Duration::from_millis(100)).await;
            let stderr_tail = guard.stderr_tail.lock().snapshot();
            Err(ProxyCommandConnectError::EarlyExit { code, stderr_tail })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(template: &str) -> ProxyCommandSpec {
        ProxyCommandSpec {
            template: template.to_string(),
            target_host: "example.com".to_string(),
            target_port: 22,
            target_user: "alice".to_string(),
            alias: Some("prod".to_string()),
        }
    }

    #[test]
    fn expand_tokens_basic_substitutes_all_supported_tokens() {
        let out = expand_tokens(&spec("ssh -W %h:%p %r@%n %%done")).unwrap();
        assert_eq!(out, "ssh -W 'example.com':'22' 'alice'@'prod' %done");
    }

    #[test]
    fn expand_tokens_no_tokens_returns_unchanged() {
        let out = expand_tokens(&spec("plain text")).unwrap();
        assert_eq!(out, "plain text");
    }

    #[test]
    fn expand_tokens_repeated_tokens_all_replaced() {
        let out = expand_tokens(&spec("%h-%h-%p")).unwrap();
        assert_eq!(out, "'example.com'-'example.com'-'22'");
    }

    #[test]
    fn expand_tokens_alias_falls_back_to_host_when_none() {
        let mut s = spec("%n");
        s.alias = None;
        let out = expand_tokens(&s).unwrap();
        assert_eq!(out, "'example.com'");
    }

    #[test]
    fn expand_tokens_double_percent_yields_literal_percent() {
        let out = expand_tokens(&spec("%%h")).unwrap();
        assert_eq!(out, "%h");
    }

    #[test]
    fn expand_tokens_unknown_token_preserved() {
        let out = expand_tokens(&spec("%X-%h")).unwrap();
        assert_eq!(out, "%X-'example.com'");
    }

    #[test]
    fn expand_tokens_trailing_percent_preserved() {
        let out = expand_tokens(&spec("end%")).unwrap();
        assert_eq!(out, "end%");
    }

    #[test]
    fn expand_tokens_quotes_unix_metacharacters_as_literal() {
        let mut s = spec("ssh -W %h:%p bastion");
        s.target_host = "evil$(rm -rf ~)".to_string();
        let out = expand_tokens(&s).unwrap();
        assert_eq!(out, "ssh -W 'evil$(rm -rf ~)':'22' bastion");
    }

    #[test]
    fn expand_tokens_quotes_unix_single_quote_escaped() {
        let mut s = spec("echo %r");
        s.target_user = "foo'bar".to_string();
        let out = expand_tokens(&s).unwrap();
        assert_eq!(out, "echo 'foo'\\''bar'");
    }

    #[test]
    fn expand_tokens_quotes_safe_value_still_quoted() {
        let out = expand_tokens(&spec("%h")).unwrap();
        assert_eq!(out, "'example.com'");
    }

    #[test]
    fn expand_tokens_rejects_unix_newline_in_hostname() {
        let mut s = spec("ssh %h");
        s.target_host = "foo\nbar".to_string();
        let err = expand_tokens(&s).unwrap_err();
        assert!(matches!(err, ExpandError::UnsafeHostname(ref v) if v == "foo\nbar"));
    }

    #[test]
    fn expand_tokens_rejects_nul_in_username() {
        let mut s = spec("ssh %r");
        s.target_user = "user\0name".to_string();
        let err = expand_tokens(&s).unwrap_err();
        assert!(matches!(err, ExpandError::UnsafeUsername(ref v) if v == "user\0name"));
    }

    #[test]
    fn expand_tokens_rejects_carriage_return_in_alias() {
        let mut s = spec("ssh %n");
        s.alias = Some("alias\rfoo".to_string());
        let err = expand_tokens(&s).unwrap_err();
        assert!(matches!(err, ExpandError::UnsafeAlias(ref v) if v == "alias\rfoo"));
    }

    #[cfg(windows)]
    #[test]
    fn expand_tokens_windows_basic() {
        let out = expand_tokens(&spec("ssh -W %h:%p")).unwrap();
        assert_eq!(out, "ssh -W \"example.com\":\"22\"");
    }

    #[cfg(windows)]
    #[test]
    fn expand_tokens_windows_doubles_internal_double_quote() {
        let mut s = spec("echo %h");
        s.target_host = "a\"b".to_string();
        let out = expand_tokens(&s).unwrap();
        assert_eq!(out, "echo \"a\"\"b\"");
    }

    #[cfg(windows)]
    #[test]
    fn expand_tokens_windows_rejects_percent_in_hostname() {
        let mut s = spec("ssh %h");
        s.target_host = "evil%PATH%".to_string();
        let err = expand_tokens(&s).unwrap_err();
        assert!(matches!(err, ExpandError::UnsafeHostname(_)));
    }

    #[test]
    fn from_template_rejects_empty_string() {
        let err = ProxyCommandSpec::from_template(
            "", "example.com".to_string(), 22, "alice".to_string(), None,
        )
        .unwrap_err();
        assert_eq!(err, SpecError::Empty);
    }

    #[test]
    fn from_template_rejects_whitespace_only() {
        let err = ProxyCommandSpec::from_template(
            "   \t  ", "example.com".to_string(), 22, "alice".to_string(), None,
        )
        .unwrap_err();
        assert_eq!(err, SpecError::Empty);
    }

    #[test]
    fn from_template_rejects_none_case_insensitive() {
        for word in ["none", "NONE", "None", "  None  "] {
            let err = ProxyCommandSpec::from_template(
                word, "example.com".to_string(), 22, "alice".to_string(), None,
            )
            .unwrap_err();
            assert_eq!(err, SpecError::Disabled, "rejecting {:?}", word);
        }
    }

    #[test]
    fn from_template_accepts_valid_template() {
        let spec = ProxyCommandSpec::from_template(
            "ssh -W %h:%p bastion", "example.com".to_string(), 22, "alice".to_string(),
            Some("prod".to_string()),
        )
        .unwrap();
        assert_eq!(spec.template, "ssh -W %h:%p bastion");
        assert_eq!(spec.target_host, "example.com");
        assert_eq!(spec.target_port, 22);
        assert_eq!(spec.target_user, "alice");
        assert_eq!(spec.alias.as_deref(), Some("prod"));
    }
}
