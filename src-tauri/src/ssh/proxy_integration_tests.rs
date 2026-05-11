use super::proxy::{ProxyChain, ProxyHop, connect_via_proxy};
use super::test_common::*;
use crate::session::tree::MAX_CHAIN_DEPTH;

#[tokio::test]
async fn test_proxy_one_hop_password_to_password() {
    let target = TestSshServer::start(
        AllowedAuth::Password {
            username: "target-user".to_string(),
            password: "target-pass".to_string(),
        },
        false,
    )
    .await;
    let jump = TestSshServer::start(
        AllowedAuth::Password {
            username: "jump-user".to_string(),
            password: "jump-pass".to_string(),
        },
        true,
    )
    .await;

    let chain = ProxyChain::new().add_hop(jump_hop(
        "127.0.0.1",
        jump.port(),
        "jump-user",
        password_auth("jump-pass"),
    ));

    let connection = connect_via_proxy(
        &chain,
        "127.0.0.1",
        target.port(),
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    .unwrap();

    assert_eq!(connection.jump_handles.len(), 1);
}

#[tokio::test]
async fn test_proxy_one_hop_key_to_password() {
    let jump_key = generate_key_files();
    let target = TestSshServer::start(
        AllowedAuth::Password {
            username: "target-user".to_string(),
            password: "target-pass".to_string(),
        },
        false,
    )
    .await;
    let jump = TestSshServer::start(
        AllowedAuth::PublicKey {
            username: "jump-user".to_string(),
            public_key: jump_key.public_key.clone(),
        },
        true,
    )
    .await;

    let chain = ProxyChain::new().add_hop(jump_hop(
        "127.0.0.1",
        jump.port(),
        "jump-user",
        key_auth(&jump_key.key_path),
    ));

    let connection = connect_via_proxy(
        &chain,
        "127.0.0.1",
        target.port(),
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    .unwrap();

    assert_eq!(connection.jump_handles.len(), 1);
}

#[tokio::test]
async fn test_proxy_one_hop_certificate_to_password() {
    let jump_cert = generate_certificate_files("jump-user");
    let target = TestSshServer::start(
        AllowedAuth::Password {
            username: "target-user".to_string(),
            password: "target-pass".to_string(),
        },
        false,
    )
    .await;
    let jump = TestSshServer::start(
        AllowedAuth::Certificate {
            username: "jump-user".to_string(),
        },
        true,
    )
    .await;

    let chain = ProxyChain::new().add_hop(jump_hop(
        "127.0.0.1",
        jump.port(),
        "jump-user",
        certificate_auth(&jump_cert.key_path, &jump_cert.cert_path),
    ));

    let connection = connect_via_proxy(
        &chain,
        "127.0.0.1",
        target.port(),
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    .unwrap();

    assert_eq!(connection.jump_handles.len(), 1);
}

#[tokio::test]
async fn test_proxy_two_hop_password_to_key_to_password() {
    let jump_two_key = generate_key_files();
    let target = TestSshServer::start(
        AllowedAuth::Password {
            username: "target-user".to_string(),
            password: "target-pass".to_string(),
        },
        false,
    )
    .await;
    let jump_two = TestSshServer::start(
        AllowedAuth::PublicKey {
            username: "jump-two-user".to_string(),
            public_key: jump_two_key.public_key.clone(),
        },
        true,
    )
    .await;
    let jump_one = TestSshServer::start(
        AllowedAuth::Password {
            username: "jump-one-user".to_string(),
            password: "jump-one-pass".to_string(),
        },
        true,
    )
    .await;

    let chain = ProxyChain::new()
        .add_hop(jump_hop(
            "127.0.0.1",
            jump_one.port(),
            "jump-one-user",
            password_auth("jump-one-pass"),
        ))
        .add_hop(jump_hop(
            "127.0.0.1",
            jump_two.port(),
            "jump-two-user",
            key_auth(&jump_two_key.key_path),
        ));

    let connection = connect_via_proxy(
        &chain,
        "127.0.0.1",
        target.port(),
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    .unwrap();

    assert_eq!(connection.jump_handles.len(), 2);
}

#[tokio::test]
async fn test_proxy_two_hop_certificate_to_password_to_key() {
    let jump_one_cert = generate_certificate_files("jump-one-user");
    let target_key = generate_key_files();
    let target = TestSshServer::start(
        AllowedAuth::PublicKey {
            username: "target-user".to_string(),
            public_key: target_key.public_key.clone(),
        },
        false,
    )
    .await;
    let jump_two = TestSshServer::start(
        AllowedAuth::Password {
            username: "jump-two-user".to_string(),
            password: "jump-two-pass".to_string(),
        },
        true,
    )
    .await;
    let jump_one = TestSshServer::start(
        AllowedAuth::Certificate {
            username: "jump-one-user".to_string(),
        },
        true,
    )
    .await;

    let chain = ProxyChain::new()
        .add_hop(jump_hop(
            "127.0.0.1",
            jump_one.port(),
            "jump-one-user",
            certificate_auth(&jump_one_cert.key_path, &jump_one_cert.cert_path),
        ))
        .add_hop(jump_hop(
            "127.0.0.1",
            jump_two.port(),
            "jump-two-user",
            password_auth("jump-two-pass"),
        ));

    let connection = connect_via_proxy(
        &chain,
        "127.0.0.1",
        target.port(),
        "target-user",
        &key_auth(&target_key.key_path),
        TEST_TIMEOUT_SECS,
    )
    .await
    .unwrap();

    assert_eq!(connection.jump_handles.len(), 2);
}

#[tokio::test]
async fn test_proxy_reports_jump_auth_rejection() {
    let jump = TestSshServer::start(
        AllowedAuth::Password {
            username: "jump-user".to_string(),
            password: "correct-pass".to_string(),
        },
        true,
    )
    .await;
    let chain = ProxyChain::new().add_hop(jump_hop(
        "127.0.0.1",
        jump.port(),
        "jump-user",
        password_auth("wrong-pass"),
    ));

    use super::error::SshError;
    let error = match connect_via_proxy(
        &chain,
        "127.0.0.1",
        65000,
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    {
        Ok(_) => panic!("expected jump-hop authentication to fail"),
        Err(error) => error,
    };

    assert!(matches!(error, SshError::AuthenticationFailed(_)));
}

#[tokio::test]
async fn test_proxy_rejects_keyboard_interactive_hops() {
    use super::config::AuthMethod;
    let jump = TestSshServer::start(
        AllowedAuth::Password {
            username: "jump-user".to_string(),
            password: "jump-pass".to_string(),
        },
        true,
    )
    .await;
    let chain = ProxyChain::new().add_hop(jump_hop(
        "127.0.0.1",
        jump.port(),
        "jump-user",
        AuthMethod::KeyboardInteractive,
    ));

    let error = match connect_via_proxy(
        &chain,
        "127.0.0.1",
        65000,
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    {
        Ok(_) => panic!("expected keyboard-interactive proxy hop to be rejected"),
        Err(error) => error,
    };

    assert!(
        error
            .to_string()
            .contains("KeyboardInteractive authentication not supported for proxy chain hops")
    );
}

#[tokio::test]
async fn test_proxy_chain_too_long_is_rejected_before_network() {
    use super::error::SshError;
    let mut chain = ProxyChain::new();
    for index in 0..=MAX_CHAIN_DEPTH {
        chain = chain.add_hop(jump_hop(
            "127.0.0.1",
            2200 + index as u16,
            "jump-user",
            password_auth("jump-pass"),
        ));
    }

    let error = match connect_via_proxy(
        &chain,
        "127.0.0.1",
        22,
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    {
        Ok(_) => panic!("expected overlong proxy chain to be rejected"),
        Err(error) => error,
    };

    assert!(matches!(error, SshError::ConnectionFailed(_)));
    assert!(error.to_string().contains("Proxy chain too long"));
}

#[tokio::test]
async fn test_proxy_certificate_material_failure_surfaces_in_real_chain_setup() {
    use super::error::SshError;
    use tempfile::TempDir;
    let jump = TestSshServer::start(
        AllowedAuth::Certificate {
            username: "jump-user".to_string(),
        },
        true,
    )
    .await;
    let key_files = generate_key_files();
    let invalid_cert_dir = TempDir::new().unwrap();
    let invalid_cert_path = invalid_cert_dir.path().join("invalid-cert.pub");
    std::fs::write(&invalid_cert_path, "not a certificate").unwrap();

    let chain = ProxyChain::new().add_hop(jump_hop(
        "127.0.0.1",
        jump.port(),
        "jump-user",
        certificate_auth(&key_files.key_path, &invalid_cert_path.to_string_lossy()),
    ));

    let error = match connect_via_proxy(
        &chain,
        "127.0.0.1",
        65000,
        "target-user",
        &password_auth("target-pass"),
        TEST_TIMEOUT_SECS,
    )
    .await
    {
        Ok(_) => panic!("expected invalid certificate material to fail before auth"),
        Err(error) => error,
    };

    assert!(matches!(error, SshError::CertificateParseError(_)));
}

#[cfg(unix)]
#[tokio::test]
async fn test_agent_forward_channel_relays_to_local_agent_socket() {
    use std::time::Duration;
    use super::client::SshClient;
    use super::config::SshConfig;

    let request = b"ping-from-remote-agent-channel".to_vec();
    let response = b"pong-from-local-fake-agent".to_vec();
    let fake_agent = FakeAgentServer::start(request.len(), response.clone()).await;
    let _env_lock = agent_env_lock().lock().await;
    let _env_guard = EnvVarGuard::set("SSH_AUTH_SOCK", fake_agent.socket_path.as_os_str());

    let (target, server_result_rx) = TestSshServer::start_with_agent_forward_test(
        AllowedAuth::Password {
            username: "target-user".to_string(),
            password: "target-pass".to_string(),
        },
        false,
        request.clone(),
        response.len(),
    )
    .await;

    let client = SshClient::new(SshConfig {
        host: "127.0.0.1".to_string(),
        port: target.port(),
        username: "target-user".to_string(),
        auth: password_auth("target-pass"),
        timeout_secs: TEST_TIMEOUT_SECS,
        cols: 80,
        rows: 24,
        proxy_chain: None,
        proxy_command: None,
        strict_host_key_checking: false,
        trust_host_key: Some(false),
        expected_host_key_fingerprint: None,
        agent_forwarding: true,
    });

    let session = client.connect(None).await.unwrap();
    let (_shell, _controller) = session.request_shell_extended().await.unwrap();
    let FakeAgentServer {
        received_rx: fake_agent_received_rx,
        task: fake_agent_task,
        ..
    } = fake_agent;

    let server_received =
        tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), server_result_rx)
            .await
            .expect("server agent exchange timed out")
            .expect("server agent exchange channel dropped")
            .expect("server agent exchange failed");
    let fake_agent_received = tokio::time::timeout(
        Duration::from_secs(TEST_TIMEOUT_SECS),
        fake_agent_received_rx,
    )
    .await
    .expect("fake agent did not receive request in time")
    .expect("fake agent receive channel dropped");
    let _ = fake_agent_task.await;

    assert_eq!(fake_agent_received, request);
    assert_eq!(server_received, response);
}

fn jump_hop(host: &str, port: u16, username: &str, auth: super::config::AuthMethod) -> ProxyHop {
    ProxyHop {
        host: host.to_string(),
        port,
        username: username.to_string(),
        auth,
    }
}
