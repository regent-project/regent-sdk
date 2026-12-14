//! Raw commands (`hosts::raw`) over SSH, against an in-process russh server:
//! the PTY request and the line arrive as given, the bytes come back untouched,
//! Ctrl+C is written to the terminal, a deaf command is hung up. Also
//! commands (`Transport::run_command`): only an exit status is a return code.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use regent_sdk::error::RegentError;
use regent_sdk::hosts::privilege::Become;
use regent_sdk::hosts::privilege::Credentials;
use regent_sdk::hosts::transports::Transport;
use regent_sdk::hosts::transports::ssh2::{Ssh2AuthMethod, Ssh2Transport};
use regent_sdk::{CancellationToken, PtySize, RawEnd, RawExit};
use russh::keys::PrivateKey;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId, Pty, Sig};

#[derive(Default, Debug)]
struct Seen {
    pty: Option<(String, u32, u32)>,
    line: Option<Vec<u8>>,
    input: Vec<u8>,
}

#[derive(Clone)]
struct Fake {
    seen: Arc<Mutex<Seen>>,
    /// Refuse pseudo-terminals, as for a key with `no-pty`.
    no_pty: bool,
}

impl russh::server::Server for Fake {
    type Handler = Self;
    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
        self.clone()
    }
}

impl russh::server::Handler for Fake {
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

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.no_pty {
            return session.channel_failure(channel);
        }
        self.seen.lock().unwrap().pty = Some((term.to_string(), cols, rows));
        session.channel_success(channel)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        line: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().line = Some(line.to_vec());
        session.channel_success(channel)?;
        if line == b"print" {
            session.data(channel, b"x\xffy\x1b[1mbold\r\n".to_vec())?;
            session.exit_status_request(channel, 7)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        let has = |word: &[u8]| line.windows(word.len()).any(|w| w == word);
        if has(b"exits-3") {
            session.data(channel, b"out\n".to_vec())?;
            session.exit_status_request(channel, 3)?;
        } else if has(b"vanishes") {
            session.data(channel, b"half\n".to_vec())?;
        } else if has(b"is-killed") {
            session.exit_signal_request(channel, Sig::KILL, false, "", "")?;
        }
        if has(b"exits-3") || has(b"vanishes") || has(b"is-killed") {
            session.eof(channel)?;
            session.close(channel)?;
        }
        // "wait": until Ctrl+C; "deaf": never ends by itself
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let line = {
            let mut seen = self.seen.lock().unwrap();
            seen.input.extend_from_slice(data);
            seen.line.clone()
        };
        if data.contains(&0x03) && line.as_deref() == Some(b"wait") {
            session.data(channel, b"^C".to_vec())?;
            session.exit_signal_request(channel, Sig::INT, false, "", "")?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

async fn connected() -> (Ssh2Transport, Arc<Mutex<Seen>>) {
    connected_to(false).await
}

async fn connected_to(no_pty: bool) -> (Ssh2Transport, Arc<Mutex<Seen>>) {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let mut config = russh::server::Config::default();
    config.keys.push(PrivateKey::from(
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[1; 32]),
    ));
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut fake = Fake {
        seen: seen.clone(),
        no_pty,
    };
    tokio::spawn(async move {
        let _ = fake.run_on_socket(config, &listener).await;
    });
    let mut transport = Ssh2Transport::NotConnected(
        Ssh2AuthMethod::UsernamePassword(Credentials::from("user", "password")),
        None,
    );
    transport
        .connect(&format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    (transport, seen)
}

#[tokio::test]
async fn pty_line_and_bytes_cross_untouched() {
    let (mut transport, seen) = connected().await;
    let mut output = Vec::new();
    let exit = transport
        .run_raw(
            "print",
            PtySize {
                cols: 100,
                rows: 30,
            },
            &mut |bytes| output.extend_from_slice(bytes),
            &CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(
        exit,
        RawEnd {
            exit: RawExit::Status(7),
            terminal_refused: false
        }
    );
    assert_eq!(output, b"x\xffy\x1b[1mbold\r\n");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.pty, Some(("xterm-256color".to_string(), 100, 30)));
    // the line as typed: no `sh -c`, no sudo, no redirection added
    assert_eq!(seen.line.as_deref(), Some(&b"print"[..]));
}

#[tokio::test]
async fn interrupt_writes_ctrl_c_to_the_terminal() {
    let (mut transport, seen) = connected().await;
    let interrupt = CancellationToken::new();
    let trigger = interrupt.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        trigger.cancel();
    });
    let mut output = Vec::new();
    let exit = transport
        .run_raw(
            "wait",
            PtySize::default(),
            &mut |bytes| output.extend_from_slice(bytes),
            &interrupt,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(exit.exit, RawExit::Signal("INT".to_string()));
    assert_eq!(output, b"^C");
    assert_eq!(seen.lock().unwrap().input, b"\x03");
}

#[tokio::test]
async fn a_deaf_command_is_hung_up_after_the_grace() {
    let (mut transport, _) = connected().await;
    let interrupt = CancellationToken::new();
    interrupt.cancel();
    let started = std::time::Instant::now();
    let exit = transport
        .run_raw(
            "deaf",
            PtySize::default(),
            &mut |_| {},
            &interrupt,
            Duration::from_millis(300),
        )
        .await
        .unwrap();
    assert_eq!(exit.exit, RawExit::Closed);
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn a_refused_terminal_still_runs_the_command_and_says_so() {
    let (mut transport, seen) = connected_to(true).await;
    let mut output = Vec::new();
    let end = transport
        .run_raw(
            "print",
            PtySize::default(),
            &mut |bytes| output.extend_from_slice(bytes),
            &CancellationToken::new(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(
        end,
        RawEnd {
            exit: RawExit::Status(7),
            terminal_refused: true
        }
    );
    assert_eq!(output, b"x\xffy\x1b[1mbold\r\n");
    assert!(seen.lock().unwrap().pty.is_none());
}

#[tokio::test]
async fn only_an_exit_status_is_a_return_code() {
    let (mut transport, _) = connected().await;
    let result = transport
        .run_command("exits-3", &Become::None)
        .await
        .unwrap();
    assert_eq!(result.return_code, 3);
    assert_eq!(result.stdout, "out\n");

    let (mut transport, _) = connected().await;
    match transport.run_command("vanishes", &Become::None).await {
        Err(RegentError::ProblemWithHostConnection(_)) => {}
        other => panic!("a channel closed without exit status: {other:?}"),
    }

    let (mut transport, _) = connected().await;
    match transport.run_command("is-killed", &Become::None).await {
        Err(RegentError::FailureToRunCommand(message)) => {
            assert!(message.contains("KILL"), "{message}")
        }
        other => panic!("a command killed by a signal: {other:?}"),
    }
}
