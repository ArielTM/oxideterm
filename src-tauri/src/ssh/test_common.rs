// Copyright (C) 2026 AnalyseDeCircuit
// SPDX-License-Identifier: GPL-3.0-only

//! Shared test helpers — currently the in-process russh `TestSshServer`
//! used by ProxyJump and ProxyCommand integration tests.

#![cfg(test)]

use std::net::SocketAddr;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(unix)]
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::certificate::{Builder as CertificateBuilder, CertType};
use russh::keys::{Algorithm, Certificate, PrivateKey, PublicKey};
use russh::server;
use tempfile::TempDir;
use tokio::io::copy_bidirectional;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
#[cfg(unix)]
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

use super::config::AuthMethod;
use zeroize::Zeroizing;

pub(crate) const TEST_TIMEOUT_SECS: u64 = 10;

#[derive(Clone)]
pub(crate) enum AllowedAuth {
    Password {
        username: String,
        password: String,
    },
    PublicKey {
        username: String,
        public_key: PublicKey,
    },
    Certificate {
        username: String,
    },
}

pub(crate) struct TestSshServer {
    pub(crate) addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl TestSshServer {
    pub(crate) async fn start(auth: AllowedAuth, allow_direct_tcpip: bool) -> Self {
        Self::start_internal(auth, allow_direct_tcpip, None).await
    }

    #[cfg(unix)]
    pub(crate) async fn start_with_agent_forward_test(
        auth: AllowedAuth,
        allow_direct_tcpip: bool,
        request: Vec<u8>,
        expected_response_len: usize,
    ) -> (Self, oneshot::Receiver<Result<Vec<u8>, String>>) {
        let (result_tx, result_rx) = oneshot::channel();
        let state = Arc::new(AgentForwardTestState {
            request,
            expected_response_len,
            result_tx: Mutex::new(Some(result_tx)),
        });

        (
            Self::start_internal(auth, allow_direct_tcpip, Some(state)).await,
            result_rx,
        )
    }

    async fn start_internal(
        auth: AllowedAuth,
        allow_direct_tcpip: bool,
        #[cfg(unix)] agent_forward_test: Option<Arc<AgentForwardTestState>>,
        #[cfg(not(unix))] _agent_forward_test: Option<()>,
    ) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let config = Arc::new(server::Config {
            auth_rejection_time: Duration::from_millis(1),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            inactivity_timeout: Some(Duration::from_secs(30)),
            keys: vec![PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()],
            ..Default::default()
        });
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        let Ok((socket, _peer_addr)) = accept else {
                            break;
                        };

                        let handler = TestServerHandler {
                            auth: auth.clone(),
                            allow_direct_tcpip,
                            #[cfg(unix)]
                            agent_forward_test: agent_forward_test.clone(),
                        };
                        let config = Arc::clone(&config);
                        tokio::spawn(async move {
                            if let Ok(session) = server::run_stream(config, socket, handler).await {
                                let _ = session.await;
                            }
                        });
                    }
                }
            }
        });

        tokio::task::yield_now().await;

        Self {
            addr,
            shutdown_tx,
            accept_task,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for TestSshServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
    }
}

struct TestServerHandler {
    auth: AllowedAuth,
    allow_direct_tcpip: bool,
    #[cfg(unix)]
    agent_forward_test: Option<Arc<AgentForwardTestState>>,
}

impl TestServerHandler {
    fn password_accepts(&self, user: &str, password: &str) -> bool {
        matches!(
            &self.auth,
            AllowedAuth::Password { username, password: expected }
                if username == user && expected == password
        )
    }

    fn public_key_accepts(&self, user: &str, public_key: &PublicKey) -> bool {
        match &self.auth {
            AllowedAuth::PublicKey {
                username,
                public_key: expected,
            } => username == user && expected == public_key,
            AllowedAuth::Certificate { username } => username == user,
            AllowedAuth::Password { .. } => false,
        }
    }

    fn certificate_accepts(&self, user: &str, _certificate: &Certificate) -> bool {
        matches!(&self.auth, AllowedAuth::Certificate { username } if username == user)
    }
}

impl server::Handler for TestServerHandler {
    type Error = russh::Error;

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<server::Msg>,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        if self.password_accepts(user, password) {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        if self.public_key_accepts(user, public_key) {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<server::Auth, Self::Error> {
        if self.public_key_accepts(user, public_key) {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<server::Auth, Self::Error> {
        if self.certificate_accepts(user, certificate) {
            Ok(server::Auth::Accept)
        } else {
            Ok(server::Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if !self.allow_direct_tcpip {
            return Ok(false);
        }

        let host = host_to_connect.to_string();
        tokio::spawn(async move {
            let Ok(mut upstream) =
                TcpStream::connect((host.as_str(), port_to_connect as u16)).await
            else {
                return;
            };
            let mut channel_stream = channel.into_stream();
            let _ = copy_bidirectional(&mut channel_stream, &mut upstream).await;
        });

        Ok(true)
    }

    #[cfg(unix)]
    async fn agent_request(
        &mut self,
        channel: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<bool, Self::Error> {
        if self.agent_forward_test.is_some() {
            let _ = session.channel_success(channel);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[cfg(unix)]
    async fn shell_request(
        &mut self,
        _channel: russh::ChannelId,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        let Some(agent_forward_test) = self.agent_forward_test.clone() else {
            return Ok(());
        };
        let handle = session.handle();

        tokio::spawn(async move {
            let mut agent_channel = match handle.channel_open_agent().await {
                Ok(channel) => channel,
                Err(error) => {
                    agent_forward_test
                        .send_result(Err(format!("failed to open agent channel: {error}")))
                        .await;
                    return;
                }
            };

            if let Err(error) = agent_channel
                .data(agent_forward_test.request.as_slice())
                .await
            {
                agent_forward_test
                    .send_result(Err(format!("failed to write to agent channel: {error}")))
                    .await;
                return;
            }

            let mut received = Vec::new();
            loop {
                match tokio::time::timeout(
                    Duration::from_secs(TEST_TIMEOUT_SECS),
                    agent_channel.wait(),
                )
                .await
                {
                    Ok(Some(russh::ChannelMsg::Data { data })) => {
                        received.extend_from_slice(&data);
                        if received.len() >= agent_forward_test.expected_response_len {
                            let _ = agent_channel.eof().await;
                            agent_forward_test.send_result(Ok(received)).await;
                            return;
                        }
                    }
                    Ok(Some(russh::ChannelMsg::ExtendedData { data, ext })) if ext == 1 => {
                        received.extend_from_slice(&data);
                        if received.len() >= agent_forward_test.expected_response_len {
                            let _ = agent_channel.eof().await;
                            agent_forward_test.send_result(Ok(received)).await;
                            return;
                        }
                    }
                    Ok(Some(russh::ChannelMsg::Eof | russh::ChannelMsg::Close)) => {
                        agent_forward_test
                            .send_result(Err(
                                "agent channel closed before response completed".to_string()
                            ))
                            .await;
                        return;
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        agent_forward_test
                            .send_result(Err(
                                "agent channel ended before response completed".to_string()
                            ))
                            .await;
                        return;
                    }
                    Err(_) => {
                        agent_forward_test
                            .send_result(Err("timed out waiting for agent response".to_string()))
                            .await;
                        return;
                    }
                }
            }
        });

        Ok(())
    }
}

#[cfg(unix)]
pub(crate) struct AgentForwardTestState {
    pub(crate) request: Vec<u8>,
    pub(crate) expected_response_len: usize,
    pub(crate) result_tx: Mutex<Option<oneshot::Sender<Result<Vec<u8>, String>>>>,
}

#[cfg(unix)]
impl AgentForwardTestState {
    pub(crate) async fn send_result(&self, result: Result<Vec<u8>, String>) {
        if let Some(result_tx) = self.result_tx.lock().await.take() {
            let _ = result_tx.send(result);
        }
    }
}

#[cfg(unix)]
pub(crate) struct FakeAgentServer {
    pub(crate) _dir: TempDir,
    pub(crate) socket_path: PathBuf,
    pub(crate) received_rx: oneshot::Receiver<Vec<u8>>,
    pub(crate) task: JoinHandle<()>,
}

#[cfg(unix)]
impl FakeAgentServer {
    pub(crate) async fn start(expected_request_len: usize, response: Vec<u8>) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("oxide-agent-test-")
            .tempdir_in(std::env::temp_dir())
            .unwrap();
        let socket_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let (received_tx, received_rx) = oneshot::channel();

        let task = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };

            let mut request = vec![0; expected_request_len];
            if stream.read_exact(&mut request).await.is_err() {
                return;
            }
            let _ = received_tx.send(request);
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        });

        Self {
            _dir: dir,
            socket_path,
            received_rx,
            task,
        }
    }
}

#[cfg(unix)]
pub(crate) struct EnvVarGuard {
    key: &'static str,
    previous: Option<std::ffi::OsString>,
}

#[cfg(unix)]
impl EnvVarGuard {
    pub(crate) fn set(key: &'static str, value: &std::ffi::OsStr) -> Self {
        let previous = std::env::var_os(key);
        unsafe {
            std::env::set_var(key, value);
        }
        Self { key, previous }
    }
}

#[cfg(unix)]
impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        unsafe {
            if let Some(previous) = &self.previous {
                std::env::set_var(self.key, previous);
            } else {
                std::env::remove_var(self.key);
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn agent_env_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub(crate) struct KeyMaterialFiles {
    pub(crate) _dir: TempDir,
    pub(crate) key_path: String,
    pub(crate) public_key: PublicKey,
}

pub(crate) struct CertificateMaterialFiles {
    pub(crate) _dir: TempDir,
    pub(crate) key_path: String,
    pub(crate) cert_path: String,
}

pub(crate) fn generate_key_files() -> KeyMaterialFiles {
    let temp_dir = TempDir::new().unwrap();
    let key_path = temp_dir.path().join("id_ed25519");
    let private_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let public_key = private_key.public_key().clone();
    private_key
        .write_openssh_file(&key_path, LineEnding::LF)
        .unwrap();

    KeyMaterialFiles {
        _dir: temp_dir,
        key_path: key_path.to_string_lossy().into_owned(),
        public_key,
    }
}

pub(crate) fn generate_certificate_files(username: &str) -> CertificateMaterialFiles {
    let temp_dir = TempDir::new().unwrap();
    let key_path = temp_dir.path().join("id_ed25519");
    let cert_path = temp_dir.path().join("id_ed25519-cert.pub");

    let ca_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let subject_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    subject_key
        .write_openssh_file(&key_path, LineEnding::LF)
        .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = CertificateBuilder::new_with_random_nonce(
        &mut OsRng,
        subject_key.public_key().clone(),
        now.saturating_sub(60),
        now + 3600,
    )
    .unwrap();
    builder.serial(1).unwrap();
    builder.cert_type(CertType::User).unwrap();
    builder.key_id(format!("{}-cert", username)).unwrap();
    builder.valid_principal(username).unwrap();
    builder
        .comment(format!("{}@oxideterm.test", username))
        .unwrap();
    let cert = builder.sign(&ca_key).unwrap();
    std::fs::write(&cert_path, cert.to_string()).unwrap();

    CertificateMaterialFiles {
        _dir: temp_dir,
        key_path: key_path.to_string_lossy().into_owned(),
        cert_path: cert_path.to_string_lossy().into_owned(),
    }
}

pub(crate) fn password_auth(password: &str) -> AuthMethod {
    AuthMethod::Password {
        password: Zeroizing::new(password.to_string()),
    }
}

pub(crate) fn key_auth(key_path: &str) -> AuthMethod {
    AuthMethod::Key {
        key_path: key_path.to_string(),
        passphrase: None,
    }
}

pub(crate) fn certificate_auth(key_path: &str, cert_path: &str) -> AuthMethod {
    AuthMethod::Certificate {
        key_path: key_path.to_string(),
        cert_path: cert_path.to_string(),
        passphrase: None,
    }
}
