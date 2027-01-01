use bytes::Bytes;
use russh::Disconnect;
use russh::Preferred;
use russh::client::AuthResult;
use russh::client::{Config, Handle, Handler};
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::keys::{PublicKeyOrCertificate, decode_secret_key};
use russh::{Channel, ChannelMsg};
use serde::Deserialize;
use serde::Serialize;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::time::{Duration, timeout};
use tokio_util::sync::CancellationToken;
#[allow(unused)]
use tracing::{debug, error, info, trace, warn};

use crate::error::RegentError;
use crate::hosts::command::CommandResult;
use crate::hosts::live::OutputStream;
use crate::hosts::lock::{self, HostLock, HostLockMode, HostLockSettings, RemoteLockProgress};
use crate::hosts::pool::ScriptEnd;
use crate::hosts::privilege::Become;
use crate::hosts::privilege::Credentials;
use crate::hosts::privilege::LoginKey;
use crate::hosts::privilege::LoginKeyRef;
use crate::hosts::raw::{INTERRUPT, PtySize, RawEnd, RawExit, TERM};
use crate::hosts::transports::Transport;
use crate::hosts::transports::availability_command;
use crate::hosts::transports::command_availability;
use crate::hosts::transports::localhost::WhichUser;
use crate::hosts::transports::{
    HostCommand, HostScript, LoginState, Preamble, host_command, host_script,
};
// use crate::secrets::SecretProvider;
use crate::secrets::SecretReference;

// #[derive(Clone)]
// pub struct Ssh2Transport {
//     auth: Ssh2AuthMethod,
//     session: Handle<Ssh2Client>,
// }

/// SSH host handler: authentication + host key verification policy (`None`:
/// the server's key is not verified), then the session once connected.
pub enum Ssh2Transport {
    NotConnected(Ssh2AuthMethod, Option<Ssh2HostKey>),
    Connected(Ssh2AuthMethod, Option<Ssh2HostKey>, Handle<Ssh2Client>),
}

/// How a runner verifies an SSH server's identity.
///
/// Without it ([`Ssh2Auth::host_key`] unset), any server key is accepted:
/// convenient, but a MITM attack cannot be detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Ssh2HostKey {
    /// An OpenSSH `known_hosts` file (hashed entries supported); the server
    /// must be listed with this key, for its address and port.
    KnownHostsFile(String),
    /// Accepted SHA-256 key fingerprints, OpenSSH format (`SHA256:…`, as
    /// printed by `ssh-keygen -lf`).
    Fingerprints(Vec<String>),
}

pub struct Ssh2Client {
    host_key: Option<Ssh2HostKey>,
    host: String,
    port: u16,
}

impl Ssh2Client {
    fn verify(&self, key: &russh::keys::PublicKey) -> bool {
        match &self.host_key {
            None => true,
            Some(Ssh2HostKey::Fingerprints(accepted)) => {
                let fingerprint = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
                let matches = accepted.iter().any(|f| f.trim() == fingerprint);
                if !matches {
                    warn!(host = %self.host, fingerprint, "SSH host key not in the accepted fingerprints");
                }
                matches
            }
            Some(Ssh2HostKey::KnownHostsFile(path)) => {
                match russh::keys::check_known_hosts_path(&self.host, self.port, key, path) {
                    Ok(true) => true,
                    Ok(false) => {
                        warn!(host = %self.host, path, "SSH host not in known_hosts");
                        false
                    }
                    Err(e) => {
                        warn!(host = %self.host, path, error = %e, "SSH host key rejected by known_hosts");
                        false
                    }
                }
            }
        }
    }
}

impl Handler for Ssh2Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(certificate) => {
                russh::keys::PublicKey::from(certificate.public_key().clone())
            }
        };
        Ok(self.verify(&key))
    }
}

impl Clone for Ssh2Transport {
    fn clone(&self) -> Self {
        match self {
            Ssh2Transport::NotConnected(auth, host_key) => {
                Ssh2Transport::NotConnected(auth.clone(), host_key.clone())
            }
            Ssh2Transport::Connected(auth, host_key, _) => {
                // When cloning a connected handler, return a new NotConnected handler
                // The caller will need to reconnect
                Ssh2Transport::NotConnected(auth.clone(), host_key.clone())
            }
        }
    }
}

impl std::fmt::Debug for Ssh2Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Ssh2Transport::NotConnected(auth, host_key) => f
                .debug_tuple("NotConnected")
                .field(auth)
                .field(host_key)
                .finish(),
            Ssh2Transport::Connected(auth, host_key, _) => f
                .debug_tuple("Connected")
                .field(auth)
                .field(host_key)
                .field(&"*SESSION HANDLE*")
                .finish(),
        }
    }
}

impl Transport for Ssh2Transport {
    async fn connect(&mut self, endpoint: &str) -> Result<(), RegentError> {
        // Check whether a session is already enabled or not (init() might have already been called
        // on this host)
        if self.is_connected().await {
            return Ok(());
        }

        let address_and_port: Vec<&str> = endpoint.split(':').collect();
        if address_and_port.is_empty() {
            return Err(RegentError::FailedInitialization(
                "empty address".to_string(),
            ));
        }

        let address = address_and_port[0];
        let ssh_port: u16 = match address_and_port.get(1) {
            Some(port) => match port.parse::<u16>() {
                Ok(p) => p,
                Err(e) => {
                    return Err(RegentError::FailedInitialization(format!(
                        "invalid port: {}",
                        e
                    )));
                }
            },
            None => 22,
        };

        let addrs = format!("{}:{}", address, ssh_port);

        // Create russh configuration
        let config = Arc::new(Config {
            keepalive_interval: Some(Duration::from_secs(5)),
            keepalive_max: 3,
            nodelay: true,
            window_size: 2097152,       // 2 MB
            maximum_packet_size: 32768, // 32 KB
            channel_buffer_size: 128,
            inactivity_timeout: None,
            preferred: Preferred::default(),
            ..Default::default()
        });

        // Connect using russh, verifying the server key per policy
        let host_key = match self {
            Ssh2Transport::NotConnected(_, host_key) | Ssh2Transport::Connected(_, host_key, _) => {
                host_key.clone()
            }
        };
        let client_handler = Ssh2Client {
            host_key,
            host: address.to_string(),
            port: ssh_port,
        };
        let connection_timeout = Duration::from_secs(10);
        let mut handle = match timeout(
            connection_timeout,
            russh::client::connect(config, addrs, client_handler),
        )
        .await
        {
            Ok(connection_result) => match connection_result {
                Ok(h) => h,
                Err(e) => {
                    return Err(RegentError::FailedTcpBinding(format!("{:?}", e)));
                }
            },
            Err(_details) => {
                return Err(RegentError::FailureToEstablishConnection(format!(
                    "Connection timeout elapsed ({} ms)",
                    connection_timeout.as_millis()
                )));
            }
        };

        // Authenticate based on the auth method
        if let Ssh2Transport::NotConnected(auth_method, host_key) = self {
            match auth_method {
                Ssh2AuthMethod::UsernamePassword(credentials) => {
                    match handle
                        .authenticate_password(credentials.username(), credentials.password())
                        .await
                    {
                        Ok(auth_result) => match auth_result {
                            AuthResult::Success => {
                                *self = Ssh2Transport::Connected(
                                    auth_method.clone(),
                                    host_key.clone(),
                                    handle,
                                );
                                return Ok(());
                            }
                            AuthResult::Failure {
                                remaining_methods,
                                partial_success,
                            } => {
                                return Err(RegentError::FailedInitialization(
                                    "Password authentication failed".to_string(),
                                ));
                            }
                        },
                        Err(e) => {
                            return Err(RegentError::FailedInitialization(format!(
                                "Password authentication error: {:?}",
                                e
                            )));
                        }
                    }
                }
                Ssh2AuthMethod::Key(login_key) => match parse_login_key(login_key) {
                    Ok(key_pair) => {
                        let best_hash = match handle.best_supported_rsa_hash().await {
                            Ok(h) => h.flatten(),
                            Err(e) => {
                                return Err(RegentError::FailedInitialization(format!(
                                    "Failed to get supported hash: {:?}",
                                    e
                                )));
                            }
                        };
                        let key_with_alg =
                            PrivateKeyWithHashAlg::new(Arc::new(key_pair), best_hash);
                        match handle
                            .authenticate_publickey(login_key.username(), key_with_alg)
                            .await
                        {
                            Ok(auth_result) => match auth_result {
                                AuthResult::Success => {
                                    *self = Ssh2Transport::Connected(
                                        auth_method.clone(),
                                        host_key.clone(),
                                        handle,
                                    );
                                    return Ok(());
                                }
                                AuthResult::Failure {
                                    remaining_methods,
                                    partial_success,
                                } => {
                                    return Err(RegentError::FailedInitialization(
                                        "Public key authentication failed".to_string(),
                                    ));
                                }
                            },
                            Err(e) => {
                                return Err(RegentError::FailedInitialization(format!(
                                    "Public key authentication error: {:?}",
                                    e
                                )));
                            }
                        }
                    }
                    Err(error_details) => {
                        return Err(RegentError::FailedInitialization(format!(
                            "Failed to load key: {:?}",
                            error_details
                        )));
                    }
                },
            }
        } else {
            Ok(())
        }
    }

    async fn is_connected(&mut self) -> bool {
        match self {
            Ssh2Transport::NotConnected(..) => false,
            Ssh2Transport::Connected(auth_method, host_key, session) => {
                match session.send_ping().await {
                    Ok(()) => true,
                    Err(_error_details) => {
                        *self = Ssh2Transport::NotConnected(auth_method.clone(), host_key.clone());
                        false
                    }
                }
            }
        }
    }

    async fn disconnect(&mut self) -> Result<(), RegentError> {
        match self {
            Ssh2Transport::NotConnected(..) => Ok(()),
            Ssh2Transport::Connected(auth_method, host_key, session) => {
                match session
                    .disconnect(Disconnect::ByApplication, "regent", "English")
                    .await
                {
                    Ok(()) => {
                        *self = Ssh2Transport::NotConnected(auth_method.clone(), host_key.clone());
                        Ok(())
                    }
                    Err(error_details) => Err(RegentError::ProblemWithHostConnection(format!(
                        "{:?}",
                        error_details
                    ))),
                }
            }
        }
    }

    async fn is_this_command_available(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<bool, RegentError> {
        let check_cmd_content = availability_command(command);
        let check_cmd_result = self.run_command(check_cmd_content.as_str(), r#become).await;

        match check_cmd_result {
            Ok(cmd_result) => command_availability(command, &cmd_result),
            Err(e) => Err(RegentError::FailureToRunCommand(format!("{:?}", e))),
        }
    }

    async fn run_command(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<CommandResult, RegentError> {
        self.run_command_observed(command, r#become, &mut |_, _| {})
            .await
    }

    async fn run_command_observed(
        &mut self,
        command: &str,
        r#become: &Become,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        match self {
            Ssh2Transport::NotConnected(..) => {
                return Err(RegentError::NotConnectedToHost);
            }
            Ssh2Transport::Connected(auth_method, _, session_handle) => {
                match session_handle.channel_open_session().await {
                    Ok(mut channel) => {
                        let effective_user = which_user_for_auth_method(auth_method);
                        let HostCommand {
                            line,
                            input,
                            marker,
                        } = host_command(command, r#become, &effective_user);

                        if let Err(details) = channel.exec(true, line).await {
                            return Err(RegentError::FailureToRunCommand(format!("{:?}", details)));
                        }
                        if let Some(input) = input {
                            let sent = async {
                                channel.data_bytes(input.into_bytes()).await?;
                                channel.eof().await
                            };
                            sent.await.map_err(|e| {
                                RegentError::FailureToRunCommand(format!("sudo password: {e:?}"))
                            })?;
                        }

                        command_outcome(&mut channel, Preamble::new(marker), on_output).await
                    }
                    Err(e) => Err(RegentError::FailureToEstablishConnection(e.to_string())),
                }
            }
        }
    }

    async fn run_raw(
        &mut self,
        line: &str,
        pty: PtySize,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
        interrupt: &CancellationToken,
        grace: Duration,
    ) -> Result<RawEnd, RegentError> {
        let Ssh2Transport::Connected(_, _, session_handle) = self else {
            return Err(RegentError::NotConnectedToHost);
        };
        let mut channel = session_handle
            .channel_open_session()
            .await
            .map_err(|e| RegentError::FailureToEstablishConnection(e.to_string()))?;
        channel
            .request_pty(true, TERM, pty.cols.into(), pty.rows.into(), 0, 0, &[])
            .await
            .map_err(|e| RegentError::FailureToRunCommand(format!("pty request: {e}")))?;
        // the server's answer: a refusal (e.g. a key with `no-pty`) still runs
        // the command, without a terminal, as `ssh -t` does
        let terminal_refused = loop {
            match timeout(Duration::from_secs(30), channel.wait()).await {
                Ok(Some(ChannelMsg::Success)) => break false,
                Ok(Some(ChannelMsg::Failure)) => break true,
                Ok(Some(_)) => continue,
                Ok(None) => {
                    return Err(RegentError::FailureToRunCommand(
                        "the session closed after the pty request".to_string(),
                    ));
                }
                Err(_) => {
                    return Err(RegentError::FailureToRunCommand(
                        "no answer to the pty request".to_string(),
                    ));
                }
            }
        };
        channel
            .exec(true, line)
            .await
            .map_err(|e| RegentError::FailureToRunCommand(format!("{e:?}")))?;

        let mut exit = RawExit::Closed;
        let hang_up = tokio::time::sleep(Duration::MAX);
        tokio::pin!(hang_up);
        let mut interrupted = false;
        loop {
            tokio::select! {
                msg = channel.wait() => match msg {
                    None => break,
                    Some(ChannelMsg::Data { data }) => on_output(&data),
                    Some(ChannelMsg::ExtendedData { data, ext: _ }) => on_output(&data),
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        exit = RawExit::Status(exit_status)
                    }
                    Some(ChannelMsg::ExitSignal {
                        signal_name,
                        core_dumped: _,
                        error_message: _,
                        lang_tag: _,
                    }) => exit = RawExit::Signal(signal_name_of(&signal_name)),
                    Some(_) => {}
                },
                _ = interrupt.cancelled(), if !interrupted => {
                    interrupted = true;
                    let _ = channel.data(INTERRUPT).await;
                    hang_up.as_mut().reset(tokio::time::Instant::now() + grace);
                }
                _ = &mut hang_up, if interrupted => {
                    let _ = channel.close().await;
                    break;
                }
            }
        }
        Ok(RawEnd {
            exit,
            terminal_refused,
        })
    }

    async fn run_script(
        &mut self,
        script: &str,
        r#become: &Become,
        silence_timeout: Duration,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ScriptEnd, RegentError> {
        let Ssh2Transport::Connected(auth_method, _, session_handle) = self else {
            return Err(RegentError::NotConnectedToHost);
        };
        let user = which_user_for_auth_method(auth_method);
        let Some(HostScript {
            line,
            script,
            login,
        }) = host_script(script, r#become, &user)
        else {
            return Ok(ScriptEnd::Unsupported);
        };
        let mut channel = session_handle
            .channel_open_session()
            .await
            .map_err(|e| RegentError::FailureToEstablishConnection(e.to_string()))?;
        channel
            .exec(true, line)
            .await
            .map_err(|e| RegentError::FailureToRunCommand(format!("{e:?}")))?;

        let lost = || {
            RegentError::ProblemWithHostConnection(
                "the connection ended before the script exited".to_string(),
            )
        };
        if let Some(mut login) = login {
            channel
                .data_bytes(login.password.clone().into_bytes())
                .await
                .map_err(|e| RegentError::FailureToRunCommand(format!("sudo password: {e:?}")))?;
            loop {
                let end = match timeout(silence_timeout, channel.wait()).await {
                    Err(_elapsed) => ScriptEnd::Silent,
                    Ok(None) => return Err(lost()),
                    Ok(Some(ChannelMsg::ExitStatus { exit_status })) => {
                        ScriptEnd::Exited(exit_status.into())
                    }
                    Ok(Some(ChannelMsg::Data { data })) => match login.push(&data) {
                        LoginState::Waiting => continue,
                        LoginState::Started => break,
                        LoginState::Refused => ScriptEnd::Refused,
                    },
                    Ok(Some(_)) => continue,
                };
                let _ = channel.close().await;
                return Ok(end);
            }
        }

        // Written while the output is read: each side could wait for the other
        let mut input = channel.make_writer();
        let send = input.write_all(script.as_bytes());
        tokio::pin!(send);
        let mut sent = false;
        let mut exit_code = None;
        loop {
            tokio::select! {
                // A shell that did not start (sudo refused) says so in its output
                _ = &mut send, if !sent => sent = true,
                msg = timeout(silence_timeout, channel.wait()) => match msg {
                    Err(_elapsed) => {
                        let _ = channel.close().await;
                        return Ok(ScriptEnd::Silent);
                    }
                    Ok(None) => break,
                    Ok(Some(ChannelMsg::Data { data })) => on_output(&data),
                    Ok(Some(ChannelMsg::ExitStatus { exit_status })) => {
                        exit_code = Some(exit_status)
                    }
                    Ok(Some(_)) => {}
                },
            }
        }
        match exit_code {
            Some(code) => Ok(ScriptEnd::Exited(code.into())),
            None => Err(lost()),
        }
    }

    #[cfg(feature = "windows")]
    async fn run_windows_command(&mut self, command: &str) -> Result<CommandResult, RegentError> {
        self.run_windows_command_observed(command, &mut |_, _| {})
            .await
    }

    #[cfg(feature = "windows")]
    async fn run_windows_command_observed(
        &mut self,
        command: &str,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        match self {
            Ssh2Transport::NotConnected(..) => {
                return Err(RegentError::NotConnectedToHost);
            }
            Ssh2Transport::Connected(_auth_method, _, session_handle) => {
                match session_handle.channel_open_session().await {
                    Ok(mut channel) => {
                        let final_command = format!("cmd /C {}", command);

                        if let Err(details) = channel.exec(true, final_command).await {
                            return Err(RegentError::FailureToRunCommand(format!("{:?}", details)));
                        }

                        command_outcome(&mut channel, Preamble::new(None), on_output).await
                    }

                    Err(e) => Err(RegentError::FailureToEstablishConnection(e.to_string())),
                }
            }
        }
    }

    async fn get_file(&mut self, path: PathBuf) -> Result<Vec<u8>, RegentError> {
        match self {
            Ssh2Transport::NotConnected(..) => {
                return Err(RegentError::NotConnectedToHost);
            }
            Ssh2Transport::Connected(_auth_method, _, session_handle) => {
                match session_handle.channel_open_session().await {
                    Ok(mut channel) => {
                        // 1. SCP request in "source" mode (-f)
                        let cmd = format!("scp -f \"{}\"", path.display());
                        if let Err(e) = channel.exec(true, cmd).await {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Russh exec error: {:?}",
                                e
                            )));
                        }

                        // Stream buffer to isolate the text header from the binary content
                        let mut stream_buffer = Vec::new();

                        // 2. Initialization: Send a NULL byte to indicate that the client is ready
                        if let Err(e) = channel.data(Cursor::new(&[0x00][..])).await {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Russh data transfer error: {:?}",
                                e
                            )));
                        }

                        // 3. Read and parse the header (until \n)
                        let mut header_line = String::new();
                        loop {
                            if stream_buffer.is_empty() {
                                match fetch_next_chunk(&mut channel).await {
                                    Ok(chunk) => stream_buffer.extend_from_slice(chunk.as_ref()),
                                    Err(e) => return Err(e),
                                }
                            }

                            let chunk = stream_buffer.remove(0);
                            if chunk == b'\n' {
                                break;
                            }
                            header_line.push(chunk as char);
                        }

                        // 4. Validate the received header type (\x01 = Warning, \x02 = Fatal Error)
                        if header_line.starts_with('\x01') || header_line.starts_with('\x02') {
                            return Err(RegentError::FailedToGetFile(header_line[1..].to_string()));
                        }
                        if !header_line.starts_with('C') {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Invalid SCP file header: {}",
                                header_line
                            )));
                        }

                        // 5. Extract the size and name of the original file
                        let parts: Vec<&str> = header_line[1..].splitn(3, ' ').collect();
                        if parts.len() < 3 {
                            return Err(RegentError::FailedToGetFile(
                                "Malformed SCP header format".to_string(),
                            ));
                        }

                        // `<mode> <size> <name>`
                        let file_size: usize;
                        if let Ok(size) = parts[1].parse() {
                            file_size = size;
                        } else {
                            return Err(RegentError::FailedToGetFile(
                                "Invalid file size integer in header".to_string(),
                            ));
                        }

                        // 6. Send ACK to validate the header and start the binary stream
                        if let Err(e) = channel.data(Cursor::new(&[0x00][..])).await {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Russh data transfer error: {:?}",
                                e
                            )));
                        }

                        // 7. Allocate the final memory vector
                        let mut file_payload = Vec::with_capacity(file_size);

                        // If file bytes were already in the buffer during header parsing
                        if !stream_buffer.is_empty() {
                            let buffered_take = std::cmp::min(stream_buffer.len(), file_size);
                            file_payload.extend(stream_buffer.drain(..buffered_take));
                        }

                        // Main network loop: fill the Vec until reaching `file_size`
                        while file_payload.len() < file_size {
                            let remaining_needed = file_size - file_payload.len();

                            let mut chunk;
                            match fetch_next_chunk(&mut channel).await {
                                Ok(c) => chunk = c,
                                Err(e) => return Err(e),
                            }

                            if chunk.len() <= remaining_needed {
                                file_payload.extend_from_slice(&chunk);
                            } else {
                                // The network block exceeds the file size (it contains the final ACK token)
                                let excess = chunk.split_off(remaining_needed);
                                file_payload.extend_from_slice(&chunk);
                                stream_buffer.extend_from_slice(&excess); // Keep the excess for final verification
                            }
                        }

                        // 8. Verify the final status byte sent by the server (\x00 expected)
                        if stream_buffer.is_empty() {
                            match fetch_next_chunk(&mut channel).await {
                                Ok(chunk) => stream_buffer.extend_from_slice(chunk.as_ref()),
                                Err(e) => return Err(e),
                            }
                        }

                        let end_ack = stream_buffer.remove(0);
                        if end_ack != 0x00 {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Unexpected end transfer token status byte: {}",
                                end_ack
                            )));
                        }

                        // 9. Send the final ACK to close the protocol
                        if let Err(e) = channel.data(Cursor::new(&[0x00][..])).await {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Russh data transfer error: {:?}",
                                e
                            )));
                        }
                        if let Err(e) = channel.eof().await {
                            return Err(RegentError::FailedToGetFile(format!(
                                "Russh channel EOF error: {:?}",
                                e
                            )));
                        }

                        Ok(file_payload)
                    }
                    Err(e) => Err(RegentError::FailureToEstablishConnection(e.to_string())),
                }
            }
        }
    }

    async fn acquire_host_lock(
        &mut self,
        settings: &HostLockSettings,
        mode: HostLockMode,
    ) -> Result<HostLock, RegentError> {
        match self {
            Ssh2Transport::NotConnected(..) => Err(RegentError::NotConnectedToHost),
            Ssh2Transport::Connected(_auth_method, _, session_handle) => {
                let mut channel = match session_handle.channel_open_session().await {
                    Ok(channel) => channel,
                    Err(e) => {
                        return Err(RegentError::FailureToEstablishConnection(e.to_string()));
                    }
                };

                // Run as the login user: taking the lock needs no privilege escalation
                if let Err(details) = channel
                    .exec(true, lock::remote_lock_command(settings, mode))
                    .await
                {
                    return Err(RegentError::FailureToRunCommand(format!("{:?}", details)));
                }

                let mut output = String::new();
                let wait_for_lock = async {
                    loop {
                        let Some(msg) = channel.wait().await else {
                            return Err(RegentError::HostLockUnavailable(format!(
                                "lock channel closed: {}",
                                output.trim()
                            )));
                        };
                        match msg {
                            ChannelMsg::Data { ref data } => {
                                output.push_str(&String::from_utf8_lossy(data));
                                if let RemoteLockProgress::Locked = lock::remote_progress(&output) {
                                    return Ok(());
                                }
                            }
                            ChannelMsg::ExitStatus { exit_status } => {
                                return Err(lock::remote_exit_error(
                                    settings,
                                    mode,
                                    exit_status.into(),
                                    &output,
                                ));
                            }
                            _ => {}
                        }
                    }
                };

                match timeout(lock::remote_answer_timeout(settings, mode), wait_for_lock).await {
                    Ok(Ok(())) => Ok(HostLock::ssh2(channel)),
                    Ok(Err(details)) => Err(details),
                    Err(_elapsed) => {
                        let _ = channel.close().await;
                        Err(RegentError::HostLockUnavailable(
                            "no answer from the lock command".to_string(),
                        ))
                    }
                }
            }
        }
    }
}

// impl Ssh2Transport {
//     pub fn from(auth: Ssh2AuthMethod) -> Result<Ssh2Transport, RegentError> {
//         match Session::new() {
//             Ok(session) => Ok(Ssh2Transport { auth, session }),
//             Err(details) => Err(RegentError::ProblemWithHostConnection(format!(
//                 "Failed to create new SSH2 session : {:?}",
//                 details
//             ))),
//         }
//     }

//     pub fn username_password(
//         username: &str,
//         password: &str,
//     ) -> Result<Ssh2Transport, RegentError> {
//         match Ssh2Transport::from(Ssh2AuthMethod::UsernamePassword(Credentials::from(
//             username, password,
//         ))) {
//             Ok(ssh2_transport) => Ok(ssh2_transport),
//             Err(details) => Err(RegentError::ProblemWithHostConnection(format!(
//                 "Failed to create new Ssh2Transport : {:?}",
//                 details
//             ))),
//         }
//     }

//     pub fn key(username: &str, key: String) -> Result<Ssh2Transport, RegentError> {
//         match Ssh2Transport::from(Ssh2AuthMethod::Key(LoginKey::from(
//             username.to_string(),
//             key,
//         ))) {
//             Ok(ssh2_transport) => Ok(ssh2_transport),
//             Err(details) => Err(RegentError::ProblemWithHostConnection(format!(
//                 "Failed to create new Ssh2Transport : {:?}",
//                 details
//             ))),
//         }
//     }
// }

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Ssh2AuthMethod {
    UsernamePassword(Credentials),

    Key(LoginKey),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Ssh2AuthReference {
    UsernamePassword(SecretReference),
    Key(LoginKeyRef),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct Ssh2Auth {
    pub auth_method: Ssh2AuthReference,
    /// Verification of the server's host key; `None` (default): any key is
    /// accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<Ssh2HostKey>,
}

impl Ssh2Auth {
    pub fn username_password(credentials: SecretReference) -> Self {
        Self {
            auth_method: Ssh2AuthReference::UsernamePassword(credentials),
            host_key: None,
        }
    }

    pub fn key(username: &str, key_secret_reference: SecretReference) -> Self {
        Self {
            auth_method: Ssh2AuthReference::Key(LoginKeyRef::from(
                username.to_string(),
                key_secret_reference,
            )),
            host_key: None,
        }
    }

    /// Verify the server's host key (see [`Ssh2HostKey`]).
    pub fn with_host_key(mut self, host_key: Ssh2HostKey) -> Self {
        self.host_key = Some(host_key);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize_username_password() {
        let yaml = r#"
            !UsernamePassword
              Username: "testuser"
              Password: "testpass"
        "#;
        let auth_method = yaml_serde::from_str::<Ssh2AuthMethod>(yaml);
        matches!(auth_method, Ok(Ssh2AuthMethod::UsernamePassword(_)));
    }

    #[test]
    fn test_deserialize_key_file() {
        let yaml = r#"
            !Key
              Username: testuser
              Key: /path/to/private/key
        "#;
        let auth_method = yaml_serde::from_str::<Ssh2AuthMethod>(yaml);
        matches!(auth_method, Ok(Ssh2AuthMethod::Key(_)));
    }

    #[test]
    fn test_parse_login_key_from_content() {
        use russh::keys::ssh_key::{LineEnding, PrivateKey, private::Ed25519Keypair};

        // Throwaway key: a fixed seed keeps the test free of key files and randomness
        let key_content = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))
            .to_openssh(LineEnding::LF)
            .unwrap()
            .to_string();
        let login_key = LoginKey::from("testuser".to_string(), key_content);
        assert!(parse_login_key(&login_key).is_ok());
    }
}

impl std::fmt::Debug for Ssh2AuthMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Ssh2AuthMethod::UsernamePassword(creds) => {
                write!(
                    f,
                    "UsernamePassword(Credentials {{ username: {:?}, password: \"*REDACTED*\" }})",
                    creds.username()
                )
            }
            Ssh2AuthMethod::Key(login_key_path) => {
                write!(f, "Key(({:?}, *REDACTED*))", login_key_path.username())
            }
        }
    }
}

// LoginKey holds the private key content resolved from the secret provider;
// russh's load_secret_key would misread it as a file path.
fn parse_login_key(login_key: &LoginKey) -> Result<russh::keys::PrivateKey, russh::keys::Error> {
    decode_secret_key(login_key.key(), None)
}

// A key-authenticated session has no password to offer, so privileged commands
// fall back to relying on passwordless (NOPASSWD) sudo, same as a plain current-user session.
fn which_user_for_auth_method(auth_method: &Ssh2AuthMethod) -> WhichUser {
    match auth_method {
        Ssh2AuthMethod::UsernamePassword(credentials) => {
            WhichUser::CurrentUserWithSudoPassword(credentials.password().to_string())
        }
        Ssh2AuthMethod::Key(_) => WhichUser::CurrentUser,
    }
}

async fn fetch_next_chunk(channel: &mut Channel<russh::client::Msg>) -> Result<Bytes, RegentError> {
    while let Some(msg) = channel.wait().await {
        if let ChannelMsg::Data { data } = msg {
            if !data.is_empty() {
                return Ok(data);
            }
        }
    }
    Err(RegentError::FailedToGetFile(
        "Unexpected end of SSH channel stream".to_string(),
    ))
}

/// The end of a command run on `channel`. Without an exit status, the
/// command's outcome is unknown: a lost connection or a signal is an error,
/// never a return code.
async fn command_outcome(
    channel: &mut Channel<russh::client::Msg>,
    mut preamble: Preamble,
    on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
) -> Result<CommandResult, RegentError> {
    let mut return_code = None;
    let mut signal = None;
    let mut command_output = Vec::new();
    // the exit status may come before the last output: read until the end
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { ref data } => {
                let data = preamble.push(data);
                on_output(OutputStream::Stdout, &data);
                command_output.extend(data);
            }
            // stderr (rare: Unix commands get `2>&1`), live view only
            ChannelMsg::ExtendedData { ref data, ext: 1 } => {
                on_output(OutputStream::Stderr, data);
            }
            ChannelMsg::ExitStatus { exit_status } => return_code = Some(exit_status),
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped: _,
                error_message: _,
                lang_tag: _,
            } => signal = Some(signal_name_of(&signal_name)),
            _ => {}
        }
    }
    let refusal = preamble.finish();
    on_output(OutputStream::Stdout, &refusal);
    command_output.extend(refusal);
    match (return_code, signal) {
        (Some(return_code), _) => Ok(CommandResult {
            return_code: return_code.into(),
            stdout: String::from_utf8_lossy(&command_output).to_string(),
            stderr: String::new(),
        }),
        (None, Some(signal)) => Err(RegentError::FailureToRunCommand(format!(
            "the command was killed by signal {signal}"
        ))),
        (None, None) => Err(RegentError::ProblemWithHostConnection(
            "the connection ended before the command exited".to_string(),
        )),
    }
}

/// A signal's name without `SIG`, as SSH sends it.
fn signal_name_of(signal: &russh::Sig) -> String {
    match signal {
        russh::Sig::Custom(name) => name.clone(),
        named => format!("{named:?}"),
    }
}
