//! An in-process SSH server running the commands it receives with a real `sh`.

use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use regent_sdk::hosts::privilege::Credentials;
use regent_sdk::hosts::transports::Transport;
use regent_sdk::hosts::transports::ssh2::{Ssh2AuthMethod, Ssh2Transport};
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::mpsc;

#[derive(Clone, Default)]
pub struct Shell {
    inputs: Arc<Mutex<HashMap<ChannelId, mpsc::UnboundedSender<Vec<u8>>>>>,
    /// Command lines received.
    pub lines: Arc<Mutex<Vec<String>>>,
    /// Added in front of `PATH` for the commands.
    path: Option<String>,
}

impl Shell {
    fn path(&self) -> String {
        let path = std::env::var("PATH").unwrap();
        match &self.path {
            Some(first) => format!("{first}:{path}"),
            None => path,
        }
    }
}

impl russh::server::Server for Shell {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for Shell {
    type Error = russh::Error;

    async fn auth_password(&mut self, _: &str, _: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        line: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let line = String::from_utf8(line.to_vec()).unwrap();
        self.lines.lock().unwrap().push(line.clone());
        session.channel_success(channel)?;
        let mut child = Command::new("sh")
            .args(["-c", &line])
            .env("PATH", self.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let (input, mut received) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(data) = received.recv().await {
                if stdin.write_all(&data).await.is_err() {
                    return;
                }
            }
        });
        self.inputs.lock().unwrap().insert(channel, input);
        let mut output = child.stdout.take().unwrap();
        let handle = session.handle();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok(n @ 1..) = output.read(&mut buffer).await {
                if handle.data(channel, buffer[..n].to_vec()).await.is_err() {
                    return;
                }
            }
            let code = child.wait().await.unwrap().code().unwrap_or(137);
            let _ = handle.exit_status_request(channel, code as u32).await;
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
        });
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.inputs.lock().unwrap().remove(&channel);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(input) = self.inputs.lock().unwrap().get(&channel) {
            let _ = input.send(data.to_vec());
        }
        Ok(())
    }
}

#[allow(dead_code)] // not used by every test file
pub async fn ssh() -> (Ssh2Transport, Shell) {
    ssh_with_path(None).await
}

pub async fn ssh_with_path(path: Option<String>) -> (Ssh2Transport, Shell) {
    let mut config = russh::server::Config::default();
    config.keys.push(PrivateKey::from(
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[1; 32]),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shell = Shell {
        path,
        ..Shell::default()
    };
    let mut server = shell.clone();
    tokio::spawn(async move {
        let _ = server.run_on_socket(Arc::new(config), &listener).await;
    });
    let mut transport = Ssh2Transport::NotConnected(
        Ssh2AuthMethod::UsernamePassword(Credentials::from("user", "password")),
        None,
    );
    transport
        .connect(&format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    (transport, shell)
}
