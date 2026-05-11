// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

//! ProxyCommand support for SSH.
//!
//! Executes a user-supplied shell command on every connect; bridges the
//! child's stdin/stdout to russh as an `AsyncRead + AsyncWrite` transport.
//!
//! See `docs/superpowers/specs/2026-05-11-proxycommand-design.md` for the
//! full design, threat model, and rationale.

use thiserror::Error;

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

#[cfg(unix)]
fn shell_quote(value: &str) -> Result<String, ExpandError> {
    if value.chars().any(|c| matches!(c, '\0' | '\r' | '\n')) {
        return Err(ExpandError::UnsafeHostname(value.to_string()));
    }
    let escaped = value.replace('\'', "'\\''");
    Ok(format!("'{}'", escaped))
}

#[cfg(windows)]
fn shell_quote(value: &str) -> Result<String, ExpandError> {
    unreachable!("Windows shell_quote not yet implemented (Task 5)")
}

/// Expand `%h %p %r %n %%` tokens in a ProxyCommand template.
///
/// Substituted values are shell-quoted according to the platform
/// (single-quotes on Unix, double-quotes on Windows).
pub fn expand_tokens(spec: &ProxyCommandSpec) -> Result<String, ExpandError> {
    let alias = spec.alias.as_deref().unwrap_or(spec.target_host.as_str());
    let port = spec.target_port.to_string();

    let host_q = shell_quote(&spec.target_host)
        .map_err(|_| ExpandError::UnsafeHostname(spec.target_host.clone()))?;
    let user_q = shell_quote(&spec.target_user)
        .map_err(|_| ExpandError::UnsafeUsername(spec.target_user.clone()))?;
    let alias_q = shell_quote(alias)
        .map_err(|_| ExpandError::UnsafeAlias(alias.to_string()))?;
    let port_q = shell_quote(&port).expect("port is numeric");

    let mut out = String::with_capacity(spec.template.len());
    let mut chars = spec.template.chars().peekable();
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
}
