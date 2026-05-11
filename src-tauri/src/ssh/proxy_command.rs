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
        // Will fail until expand_tokens is implemented.
        let out = expand_tokens(&spec("ssh -W %h:%p %r@%n %%done")).unwrap();
        assert_eq!(out, "ssh -W example.com:22 alice@prod %done");
    }
}
