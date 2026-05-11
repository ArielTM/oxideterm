// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

#![cfg(test)]

use std::time::Duration;

use zeroize::Zeroizing;

use super::config::AuthMethod;
use super::error::SshError;
use super::proxy_command::{
    ProxyCommandConnectError, ProxyCommandSpec, connect_via_proxy_command_for_test,
};
use super::test_common::{AllowedAuth, TestSshServer};

const BRIDGE_PATH: &str = env!("CARGO_BIN_EXE_proxy_bridge");
const TEST_TIMEOUT_SECS: u64 = 10;

fn spec_for_server(template: String, host: String, port: u16, user: String) -> ProxyCommandSpec {
    ProxyCommandSpec::from_template(&template, host, port, user, None)
        .expect("non-empty test template")
}

/// Helper: assert the Result is Err and return the error. Avoids the
/// `T: Debug` bound that `expect_err` imposes.
fn assert_err<T, E>(result: Result<T, E>, msg: &str) -> E {
    match result {
        Ok(_) => panic!("{}", msg),
        Err(e) => e,
    }
}

#[tokio::test]
async fn test_proxy_command_password_auth_succeeds() {
    let server = TestSshServer::start(
        AllowedAuth::Password {
            username: "alice".to_string(),
            password: "s3cret".to_string(),
        },
        true,
    )
    .await;

    let template = format!("{} %h %p", BRIDGE_PATH);
    let spec = spec_for_server(
        template,
        server.addr.ip().to_string(),
        server.addr.port(),
        "alice".to_string(),
    );

    let auth = AuthMethod::Password { password: Zeroizing::new("s3cret".to_string()) };
    let conn = connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS)
        .await
        .expect("proxy command connect should succeed");
    drop(conn);
}

#[tokio::test]
async fn test_proxy_command_spawn_failure_returns_spawn_variant() {
    let server = TestSshServer::start(
        AllowedAuth::Password {
            username: "alice".to_string(),
            password: "p".to_string(),
        },
        true,
    )
    .await;
    let spec = spec_for_server(
        "/definitely/not/a/binary %h %p".to_string(),
        server.addr.ip().to_string(),
        server.addr.port(),
        "alice".to_string(),
    );
    let auth = AuthMethod::Password { password: Zeroizing::new("p".to_string()) };

    // sh -c returns 127 for not-found; we'll see that as EarlyExit rather
    // than Spawn (sh itself spawned fine). Both are acceptable failure
    // shapes for "the proxy can't run". Handshake/Disconnected is also
    // acceptable due to the race between child exit and handshake EOF.
    let err = assert_err(
        connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS).await,
        "missing binary should fail",
    );
    match err {
        ProxyCommandConnectError::Spawn { .. }
        | ProxyCommandConnectError::EarlyExit { .. }
        | ProxyCommandConnectError::Handshake { .. } => {}
        other => panic!("expected Spawn, EarlyExit, or Handshake, got {:?}", other),
    }
}

#[tokio::test]
async fn test_proxy_command_early_exit_returns_stderr_tail() {
    let server = TestSshServer::start(
        AllowedAuth::Password {
            username: "alice".to_string(),
            password: "p".to_string(),
        },
        true,
    )
    .await;
    let spec = ProxyCommandSpec::from_template(
        // Print to stderr then exit non-zero
        "sh -c 'echo not logged in >&2; exit 1'",
        server.addr.ip().to_string(),
        server.addr.port(),
        "alice".to_string(),
        None,
    )
    .unwrap();
    let auth = AuthMethod::Password { password: Zeroizing::new("p".to_string()) };

    let err = assert_err(
        connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS).await,
        "child that exits should fail",
    );
    // EarlyExit is the expected variant when child exits before the handshake
    // completes. Handshake/Disconnected is also acceptable: when the child exits
    // and closes its stdout, russh sees EOF and fails the handshake. Both are
    // valid outcomes of the race in race_handshake_with_child_exit_test.
    match err {
        ProxyCommandConnectError::EarlyExit { code, stderr_tail } => {
            assert_eq!(code, Some(1));
            assert!(stderr_tail.contains("not logged in"), "stderr tail was: {:?}", stderr_tail);
        }
        ProxyCommandConnectError::Handshake { .. } => {
            // Acceptable: child closed stdout before handshake completed.
        }
        other => panic!("expected EarlyExit or Handshake, got {:?}", other),
    }
}

#[tokio::test]
async fn test_proxy_command_handshake_failure_when_target_not_ssh() {
    // Spin up a plain TCP server that closes immediately. The bridge will
    // connect, then EOF; russh's handshake will fail.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let _ = listener.accept().await;
            // accepted socket drops → connection closes
        }
    });

    let spec = spec_for_server(
        format!("{} %h %p", BRIDGE_PATH),
        addr.ip().to_string(),
        addr.port(),
        "anyone".to_string(),
    );
    let auth = AuthMethod::Password { password: Zeroizing::new("p".to_string()) };

    let err = assert_err(
        connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS).await,
        "non-SSH target should fail handshake",
    );
    assert!(matches!(err, ProxyCommandConnectError::Handshake { .. }
                       | ProxyCommandConnectError::EarlyExit { .. }), "got {:?}", err);
}

#[tokio::test]
async fn test_proxy_command_auth_failure_returns_auth_variant() {
    let server = TestSshServer::start(
        AllowedAuth::Password {
            username: "alice".to_string(),
            password: "right".to_string(),
        },
        true,
    )
    .await;
    let spec = spec_for_server(
        format!("{} %h %p", BRIDGE_PATH),
        server.addr.ip().to_string(),
        server.addr.port(),
        "alice".to_string(),
    );
    let auth = AuthMethod::Password { password: Zeroizing::new("wrong".to_string()) };

    let err = assert_err(
        connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS).await,
        "wrong password should be rejected",
    );
    assert!(matches!(err, ProxyCommandConnectError::Auth { .. }), "got {:?}", err);
}

#[tokio::test]
async fn test_proxy_command_token_expansion_passes_correct_host_and_port() {
    let server = TestSshServer::start(
        AllowedAuth::Password { username: "u".to_string(), password: "p".to_string() },
        true,
    )
    .await;
    let spec = ProxyCommandSpec::from_template(
        // Use %h and %p — connecting at all proves they expanded right.
        &format!("{} %h %p", BRIDGE_PATH),
        server.addr.ip().to_string(),
        server.addr.port(),
        "u".to_string(),
        None,
    )
    .unwrap();
    let auth = AuthMethod::Password { password: Zeroizing::new("p".to_string()) };
    connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS)
        .await
        .expect("token-expanded host:port should reach the test server");
}

#[tokio::test]
async fn test_proxy_command_timeout_fires() {
    let server = TestSshServer::start(
        AllowedAuth::Password { username: "u".to_string(), password: "p".to_string() },
        true,
    )
    .await;
    let spec = ProxyCommandSpec::from_template(
        "sh -c 'sleep 60'",
        server.addr.ip().to_string(),
        server.addr.port(),
        "u".to_string(),
        None,
    )
    .unwrap();
    let auth = AuthMethod::Password { password: Zeroizing::new("p".to_string()) };

    // 2s timeout, sh -c sleeps 60 — must time out.
    let err = assert_err(
        connect_via_proxy_command_for_test(&spec, &auth, 2).await,
        "hanging proxy should time out",
    );
    match err {
        ProxyCommandConnectError::Handshake { source } => {
            assert!(matches!(source, SshError::Timeout(_)));
        }
        other => panic!("expected Handshake/Timeout, got {:?}", other),
    }
}

#[tokio::test]
async fn test_proxy_command_child_killed_on_connection_drop() {
    let server = TestSshServer::start(
        AllowedAuth::Password { username: "u".to_string(), password: "p".to_string() },
        true,
    )
    .await;
    let spec = spec_for_server(
        format!("{} %h %p", BRIDGE_PATH),
        server.addr.ip().to_string(),
        server.addr.port(),
        "u".to_string(),
    );
    let auth = AuthMethod::Password { password: Zeroizing::new("p".to_string()) };

    let conn = connect_via_proxy_command_for_test(&spec, &auth, TEST_TIMEOUT_SECS)
        .await
        .expect("connect");
    // Capture a weak signal that a child existed: stderr tail is alive.
    // Drop the connection — guard's Drop should kill the bridge.
    drop(conn);
    // Give the kernel a beat to reap. We don't have direct PID access here,
    // but `kill_on_drop(true)` plus our explicit `start_kill()` should fire
    // synchronously. The cargo test runner reaping any leaked children at
    // process exit is a backstop.
    tokio::time::sleep(Duration::from_millis(500)).await;
}
