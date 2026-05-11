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
use std::task::{Context, Poll};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::process::{ChildStdin, ChildStdout};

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

/// User-typed ProxyCommand template plus the runtime values to substitute.
#[derive(Debug, Clone, PartialEq, Eq)]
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
