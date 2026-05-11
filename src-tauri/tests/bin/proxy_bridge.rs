// src-tauri/tests/bin/proxy_bridge.rs
//
// Tiny helper used by ProxyCommand integration tests. Takes `host port`
// as argv, opens a TCP socket, and bridges it to its own stdin/stdout.
//
// NOT shipped in the OxideTerm binary; only built during `cargo test`.

use std::env;
use std::process::ExitCode;

use tokio::io::AsyncWriteExt;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: proxy_bridge <host> <port>");
        return ExitCode::from(2);
    }
    let host = args[1].clone();
    let port: u16 = match args[2].parse() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("bad port {:?}: {}", args[2], e);
            return ExitCode::from(2);
        }
    };

    let mut tcp = match tokio::net::TcpStream::connect((host.as_str(), port)).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("connect {}:{} failed: {}", host, port, e);
            return ExitCode::from(3);
        }
    };

    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let (mut tr, mut tw) = tcp.split();

    let to_tcp = async {
        let _ = tokio::io::copy(&mut stdin, &mut tw).await;
        let _ = tw.shutdown().await;
    };
    let from_tcp = async {
        let _ = tokio::io::copy(&mut tr, &mut stdout).await;
    };
    tokio::join!(to_tcp, from_tcp);
    ExitCode::SUCCESS
}
