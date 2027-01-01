//! Host connection handlers
//!
//! This module provides the connection handling infrastructure for Regent SDK.
//! It includes handlers for different connections (SSH, localhost) and
//! the traits that define the interface for host operations.

pub mod localhost;
pub mod ssh2;
pub mod sshoq;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::error::RegentError;
use crate::hosts::command::CommandResult;
use crate::hosts::live::OutputStream;
use crate::hosts::lock::{HostLock, HostLockMode, HostLockSettings};
use crate::hosts::pool::ScriptEnd;
use crate::hosts::privilege::Become;
use crate::hosts::privilege::Credentials;
use crate::hosts::raw::{PtySize, RawEnd};
use crate::hosts::transports::localhost::WhichUser;
use crate::hosts::transports::ssh2::Ssh2Auth;
use crate::hosts::transports::sshoq::SshoqAuth;
use crate::secrets::SecretProvider;
use crate::secrets::SecretReference;
use crate::{LocalTransport, Ssh2Transport, SshoqTransport};

// Intermediary representation of a WhichUser
// WhichUser holds secrets, TargetUser holds references to secrets

/// Defines the type of user for a connection.
///
/// - `CurrentUser`: Use the currently authenticated user
/// - `User`: Use a specific user identified by a secret reference
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TargetUserKind {
    /// Use the currently authenticated user for the connection.
    CurrentUser,
    /// Use a specific user, identified by its direct login/password values.
    RawUser(Credentials),
    /// Use a specific user, identified by a secret reference.
    User(SecretReference),
}

/// Specifies the target user for a host connection.
///
/// This struct is used during the connection setup phase and holds references
/// to secrets rather than the secrets themselves. The actual secrets are
/// retrieved from the secret provider when the connection is established.
///
/// # Example
///
/// ```no_run
/// use regent_sdk::hosts::transports::{Connection, TargetUser};
///
/// // Connect as the current user
/// let target = TargetUser::current_user();
///
/// // Connect as a specific user (secret will be retrieved from provider)
/// let target = TargetUser::user("admin_credentials", Some("files".to_string()));
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "PascalCase")]
pub struct TargetUser {
    /// The kind of user to connect as.
    pub user_kind: TargetUserKind,
}

impl TargetUser {
    /// Create a target user for the current user.
    ///
    /// # Example
    ///
    /// ```no_run
    /// let target = TargetUser::current_user();
    /// ```
    pub fn current_user() -> Self {
        Self {
            user_kind: TargetUserKind::CurrentUser,
        }
    }

    /// Create a target user for a specific user using a secret reference.
    ///
    /// # Example
    ///
    /// ```no_run
    /// let target = TargetUser::user("admin_password", Some("files".to_string()));
    /// ```
    pub fn user(sec_ref: &str, provider: Option<String>) -> Self {
        Self {
            user_kind: TargetUserKind::User(SecretReference::from(sec_ref, provider)),
        }
    }

    /// Create a target user for a specific user using its direct credentials.
    ///
    /// # Example
    ///
    /// ```no_run
    /// let target = TargetUser::user_raw("login", "some_password");
    /// ```
    pub fn user_raw(login: &str, password: &str) -> Self {
        Self {
            user_kind: TargetUserKind::RawUser(Credentials::from(login, password)),
        }
    }
}

/// Defines the method used to connect to a host.
///
/// # Variants
///
/// - `Localhost`: Connect to the local machine
/// - `Ssh2`: Connect via SSH protocol
///
/// # Example
///
/// ```no_run
/// use regent_sdk::hosts::transports::{Connection, TargetUser, Ssh2Auth};
/// use regent_sdk::secrets::{SecretProvider, SecretReference};
///
/// // Localhost connection
/// let method = Connection::Localhost(TargetUser::current_user());
///
/// // SSH connection
/// let files = SecretProvider::files("files");
/// let method = Connection::Ssh2(Ssh2Auth::username_password(
///     SecretReference::from_provider("creds", &files),
/// ));
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum Connection {
    /// Connect to the local machine.
    Localhost(TargetUser),
    /// Connect via SSH protocol.
    Ssh2(Ssh2Auth),
    /// Connect via SSHOQ protocol.
    Sshoq(SshoqAuth),
}

/// Trait defining the interface for host connection handlers.
///
/// All host handlers must implement this trait to provide the basic operations
/// needed for managing connections and executing commands on remote hosts.
///
/// # Methods
///
/// - `connect`: Establish a connection to the host
/// - `is_connected`: Check if currently connected
/// - `disconnect`: Close the connection
/// - `is_this_command_available`: Check if a command exists on the host
/// - `run_command`: Execute a command on the host
/// - `run_windows_command`: Execute a Windows command (available when the `windows` feature is enabled)
/// - `get_file`: Retrieve a file from the host
///
/// # Example
///
/// Implementers of this trait can be used interchangeably through the [`Handler`] enum.
pub trait Transport: Sized {
    /// Establish a connection to the specified endpoint.
    async fn connect(
        &mut self,
        endpoint: &str,
        // secret_provider: &Option<SecretProvider>,
    ) -> Result<(), RegentError>;

    /// Check if the handler is currently connected to a host.
    async fn is_connected(&mut self) -> bool;

    /// Disconnect from the host.
    async fn disconnect(&mut self) -> Result<(), RegentError>;

    /// Check if a specific command is available on the host.
    async fn is_this_command_available(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<bool, RegentError>;

    /// Execute a command on the host.
    async fn run_command(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<CommandResult, RegentError>;

    /// Same as [`Transport::run_command`], also giving the output to `on_output`
    /// while the command runs (live view, see [`crate::hosts::live`]).
    ///
    /// The default implementation gives the whole output at once, after the
    /// command; the SDK's handlers give it as it comes.
    async fn run_command_observed(
        &mut self,
        command: &str,
        r#become: &Become,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        let result = self.run_command(command, r#become).await?;
        on_output(OutputStream::Stdout, result.stdout.as_bytes());
        on_output(OutputStream::Stderr, result.stderr.as_bytes());
        Ok(result)
    }

    /// Whether the commands that follow show in the live view (default: yes).
    /// Off while the SDK prepares files, for instance.
    fn show_commands(&mut self, _shown: bool) {}

    /// What the live view shows for the next command, instead of its text.
    fn describe_next_command(&mut self, _description: String) {}

    /// From now on, run every command on the host, even one the answer pool
    /// (see [`crate::hosts::pool`]) has an answer to.
    fn forget_answers(&mut self) {}

    /// Run `line` as typed, in a pseudo-terminal of size `pty` (see
    /// [`crate::hosts::raw`]), giving its output bytes to `on_output` as they
    /// come. When `interrupt` is cancelled, Ctrl+C is written to the terminal;
    /// if the command has not ended `grace` later, the session is closed.
    async fn run_raw(
        &mut self,
        _line: &str,
        _pty: PtySize,
        _on_output: &mut (dyn FnMut(&[u8]) + Send),
        _interrupt: &CancellationToken,
        _grace: Duration,
    ) -> Result<RawEnd, RegentError> {
        Err(RegentError::FailureToRunCommand(
            "raw commands are not supported by this transport".to_string(),
        ))
    }

    /// Run a POSIX shell `script`, sent on the shell's standard input, giving
    /// its output (stderr included) to `on_output` as it comes. The script must
    /// end with `exit`. It is abandoned after `silence_timeout` without output.
    async fn run_script(
        &mut self,
        _script: &str,
        _become: &Become,
        _silence_timeout: Duration,
        _on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ScriptEnd, RegentError> {
        Ok(ScriptEnd::Unsupported)
    }

    /// Execute a Windows command on the host.
    ///
    /// This method is specifically for Windows command execution.
    #[cfg(feature = "windows")]
    async fn run_windows_command(&mut self, command: &str) -> Result<CommandResult, RegentError>;

    /// Same as [`Transport::run_windows_command`], also giving the output to
    /// `on_output` while the command runs (see [`Transport::run_command_observed`]).
    #[cfg(feature = "windows")]
    async fn run_windows_command_observed(
        &mut self,
        command: &str,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        let result = self.run_windows_command(command).await?;
        on_output(OutputStream::Stdout, result.stdout.as_bytes());
        on_output(OutputStream::Stderr, result.stderr.as_bytes());
        Ok(result)
    }

    /// Retrieve the contents of a file from the host.
    async fn get_file(&mut self, path: PathBuf) -> Result<Vec<u8>, RegentError>;

    /// Acquire the host lock (see [`crate::hosts::lock`]), waiting at most the
    /// mode's timeout before failing with [`RegentError::HostBusy`].
    async fn acquire_host_lock(
        &mut self,
        settings: &HostLockSettings,
        mode: HostLockMode,
    ) -> Result<HostLock, RegentError>;
}

/// Enum that can hold any type of host handler.
///
/// This enum provides a unified interface for working with different types
/// of host handlers (local or SSH) through the [`Transport`] trait.
///
/// # Variants
///
/// - `LocalHost`: Handler for local machine connections
/// - `Ssh2`: Handler for SSH connections
///
/// # Example
///
/// ```no_run
/// use regent_sdk::{Handler, LocalTransport, Ssh2Transport, hosts::transports::localhost::WhichUser};
///
/// // Create a local host handler
/// let local = Handler::localhost(LocalTransport::from(WhichUser::CurrentUser));
///
/// // Create an SSH handler (requires connection details)
/// // let ssh = Handler::ss2(Ssh2Transport::from(...).unwrap());
/// ```
// #[derive(Clone, Debug)]
pub enum Handler {
    /// Handler for local machine connections.
    LocalHost(LocalTransport),
    /// Handler for SSH connections.
    Ssh2(Ssh2Transport),
    /// Handler for SSHOQ (SSH over QUIC) connections.
    Sshoq(SshoqTransport),
}

impl Clone for Handler {
    fn clone(&self) -> Self {
        match self {
            Handler::LocalHost(h) => Handler::LocalHost(h.clone()),
            Handler::Ssh2(h) => Handler::Ssh2(h.clone()),
            Handler::Sshoq(h) => Handler::Sshoq(h.clone()),
        }
    }
}

impl Handler {
    /// Create a [`Handler`] from a [`LocalTransport`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::{Handler, LocalTransport, hosts::transports::localhost::WhichUser};
    ///
    /// let handler = Handler::localhost(LocalTransport::from(WhichUser::CurrentUser));
    /// ```
    pub fn localhost(localtransport: LocalTransport) -> Self {
        Handler::LocalHost(localtransport)
    }

    /// Create a [`Handler`] from a [`Ssh2Transport`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::{Handler, Ssh2Transport, hosts::transports::ssh2::Ssh2AuthMethod};
    ///
    /// // Assuming we have valid auth details
    /// // let ssh_handler = Ssh2Transport::from(Ssh2AuthMethod::Key(...)).unwrap();
    /// // let handler = Handler::ss2(ssh_handler);
    /// ```
    pub fn ss2(ss2_handler: Ssh2Transport) -> Self {
        Handler::Ssh2(ss2_handler)
    }

    /// Create a [`Handler`] from a [`SshoqTransport`].
    ///
    /// # Example
    ///
    /// ```no_run
    /// use regent_sdk::{Handler, SshoqTransport};
    /// use regent_sdk::hosts::transports::sshoq::SshoqConnectionParams;
    /// use regent_sdk::hosts::privilege::Credentials;
    ///
    /// let creds = Credentials::from("alice", "secret");
    /// let params = SshoqConnectionParams::username_password(
    ///     creds,
    ///     sshoq::ClientTlsConfig::with_system_roots(),
    /// );
    /// let handler = Handler::sshoq(SshoqTransport::NotConnected(params));
    /// ```
    pub fn sshoq(sshoq_handler: SshoqTransport) -> Self {
        Handler::Sshoq(sshoq_handler)
    }
}

impl Transport for Handler {
    async fn connect(
        &mut self,
        endpoint: &str,
        // secret_provider: &Option<SecretProvider>,
    ) -> Result<(), RegentError> {
        match self {
            Handler::LocalHost(handler) => handler.connect(endpoint).await,
            Handler::Ssh2(handler) => handler.connect(endpoint).await,
            Handler::Sshoq(handler) => handler.connect(endpoint).await,
        }
    }

    async fn is_connected(&mut self) -> bool {
        match self {
            Handler::LocalHost(handler) => handler.is_connected().await,
            Handler::Ssh2(handler) => handler.is_connected().await,
            Handler::Sshoq(handler) => handler.is_connected().await,
        }
    }

    async fn disconnect(&mut self) -> Result<(), RegentError> {
        match self {
            Handler::LocalHost(handler) => handler.disconnect().await,
            Handler::Ssh2(handler) => handler.disconnect().await,
            Handler::Sshoq(handler) => handler.disconnect().await,
        }
    }

    async fn is_this_command_available(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<bool, RegentError> {
        match self {
            Handler::LocalHost(handler) => {
                handler.is_this_command_available(command, r#become).await
            }
            Handler::Ssh2(handler) => handler.is_this_command_available(command, r#become).await,
            Handler::Sshoq(handler) => handler.is_this_command_available(command, r#become).await,
        }
    }

    async fn run_command(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<CommandResult, RegentError> {
        match self {
            Handler::LocalHost(handler) => handler.run_command(command, r#become).await,
            Handler::Ssh2(handler) => handler.run_command(command, r#become).await,
            Handler::Sshoq(handler) => handler.run_command(command, r#become).await,
        }
    }

    async fn run_command_observed(
        &mut self,
        command: &str,
        r#become: &Become,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        match self {
            Handler::LocalHost(handler) => {
                handler
                    .run_command_observed(command, r#become, on_output)
                    .await
            }
            Handler::Ssh2(handler) => {
                handler
                    .run_command_observed(command, r#become, on_output)
                    .await
            }
            Handler::Sshoq(handler) => {
                handler
                    .run_command_observed(command, r#become, on_output)
                    .await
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
        match self {
            Handler::LocalHost(handler) => {
                handler
                    .run_raw(line, pty, on_output, interrupt, grace)
                    .await
            }
            Handler::Ssh2(handler) => {
                handler
                    .run_raw(line, pty, on_output, interrupt, grace)
                    .await
            }
            Handler::Sshoq(handler) => {
                handler
                    .run_raw(line, pty, on_output, interrupt, grace)
                    .await
            }
        }
    }

    async fn run_script(
        &mut self,
        script: &str,
        r#become: &Become,
        silence_timeout: Duration,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ScriptEnd, RegentError> {
        match self {
            Handler::LocalHost(handler) => {
                handler
                    .run_script(script, r#become, silence_timeout, on_output)
                    .await
            }
            Handler::Ssh2(handler) => {
                handler
                    .run_script(script, r#become, silence_timeout, on_output)
                    .await
            }
            Handler::Sshoq(handler) => {
                handler
                    .run_script(script, r#become, silence_timeout, on_output)
                    .await
            }
        }
    }

    #[cfg(feature = "windows")]
    async fn run_windows_command(&mut self, command: &str) -> Result<CommandResult, RegentError> {
        match self {
            Handler::LocalHost(handler) => handler.run_windows_command(command).await,
            Handler::Ssh2(handler) => handler.run_windows_command(command).await,
            Handler::Sshoq(handler) => handler.run_windows_command(command).await,
        }
    }

    #[cfg(feature = "windows")]
    async fn run_windows_command_observed(
        &mut self,
        command: &str,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        match self {
            Handler::LocalHost(handler) => {
                handler
                    .run_windows_command_observed(command, on_output)
                    .await
            }
            Handler::Ssh2(handler) => {
                handler
                    .run_windows_command_observed(command, on_output)
                    .await
            }
            Handler::Sshoq(handler) => {
                handler
                    .run_windows_command_observed(command, on_output)
                    .await
            }
        }
    }

    async fn get_file(&mut self, path: PathBuf) -> Result<Vec<u8>, RegentError> {
        match self {
            Handler::LocalHost(handler) => handler.get_file(path).await,
            Handler::Ssh2(handler) => handler.get_file(path).await,
            Handler::Sshoq(handler) => handler.get_file(path).await,
        }
    }

    async fn acquire_host_lock(
        &mut self,
        settings: &HostLockSettings,
        mode: HostLockMode,
    ) -> Result<HostLock, RegentError> {
        match self {
            Handler::LocalHost(handler) => handler.acquire_host_lock(settings, mode).await,
            Handler::Ssh2(handler) => handler.acquire_host_lock(settings, mode).await,
            Handler::Sshoq(handler) => handler.acquire_host_lock(settings, mode).await,
        }
    }
}

// #[derive(Debug, Clone, Serialize, Deserialize)]
// pub enum ConnectionDetails {
//     // LocalHost(WhichUser),
//     // Ssh2(NewSsh2ConnectionDetails),
// }

/// Quote a string as a single, literal POSIX shell word.
///
/// Wraps `input` in single quotes and escapes any embedded single quote using the
/// standard `'\''` trick (close the quoted string, emit an escaped quote, reopen the
/// quoted string). The result is always safe to splice into a shell command line as
/// one argument, regardless of what bytes `input` contains (spaces, `$`, backticks,
/// `"`, `;`, `|`, newlines, other embedded single quotes, etc.) — none of it will be
/// interpreted by the shell.
pub fn shell_quote(input: &str) -> String {
    let mut quoted = String::with_capacity(input.len() + 2);
    quoted.push('\'');
    for c in input.chars() {
        if c == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(c);
        }
    }
    quoted.push('\'');
    quoted
}

// Note: `su` has no askpass equivalent (it reads only from the controlling tty or stdin), so
// this cannot be used for the plain `WhichUser::UsernamePassword` + `Become::None` (`su`)
// case — that one still pipes the password via stdin.
fn sudo_via_askpass(
    sudo_binary: &str,
    target_user: Option<&str>,
    password: &str,
    cmd: &str,
) -> String {
    let user_flag = match target_user {
        Some(username) => format!("-u {} ", shell_quote(username)),
        None => String::new(),
    };

    // Relying on ASKPASS means creating a temporary script which must provide the actual password
    // What is does :
    // - creates temporary script file with mktemp and deletes it ASAP with trap
    // - in this file, use printf to output actual password
    // - this file is given 700 permissions
    // - runs sudo/sudo-rs with SUDO_ASKPASS env var set
    // - avoid GUI prompts with "unset DISPLAY WAYLAND_DISPLAY"; no "-n": sudo would refuse
    //   before asking the askpass helper ("a password is required"), unless sudoers sets
    //   noninteractive_auth
    let inner = format!(
        "ASKPASS_HELPER=$(mktemp) && trap 'rm -f \"$ASKPASS_HELPER\"' EXIT && \
printf '#!/bin/sh\\nprintf %%s \"${var}\"\\n' > \"$ASKPASS_HELPER\" && chmod 700 \"$ASKPASS_HELPER\" && \
unset DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR && \
{var}={pw} SUDO_ASKPASS=\"$ASKPASS_HELPER\" SUDO_FORCE_ASKPASS=1 {sudo} -A {user_flag}sh -c {cmd}",
        var = "REGENT_SUDO_PASSWORD", // temporary environment variable used to pass password to sudo (avoids insecure "echo $PASSWORD | sudo -S ...")
        pw = shell_quote(password),
        sudo = sudo_binary,
        user_flag = user_flag,
        cmd = shell_quote(cmd),
    );

    format!("sh -c {} 2>&1", shell_quote(&inner))
}

pub(crate) fn availability_command(command: &str) -> String {
    format!("command -v {}", shell_quote(command))
}

/// Reads the result of [`availability_command`]: missing when it fails silently;
/// any message means the check itself could not run (e.g. sudo refused), which
/// must not be reported as a missing command.
pub(crate) fn command_availability(
    command: &str,
    result: &CommandResult,
) -> Result<bool, RegentError> {
    if result.return_code == 0 {
        return Ok(true);
    }
    let output = format!("{}{}", result.stdout, result.stderr);
    let output = output.trim();
    if output.is_empty() {
        Ok(false)
    } else {
        Err(RegentError::FailureToRunCommand(format!(
            "could not check whether {command} is available (exit {}): {output}",
            result.return_code
        )))
    }
}

pub fn final_command(cmd: &str, r#become: &Become, user: &WhichUser) -> String {
    match user {
        WhichUser::CurrentUser => match r#become {
            Become::None => format!("{} 2>&1", cmd),
            Become::Sudo => format!("sudo -n sh -c {} 2>&1", shell_quote(cmd)),
            Become::SudoRs => format!("sudo-rs -n sh -c {} 2>&1", shell_quote(cmd)),
        },
        WhichUser::CurrentUserWithSudoPassword(password) => match r#become {
            Become::None => format!("{} 2>&1", cmd),
            Become::Sudo => sudo_via_askpass("sudo", None, password, cmd),
            Become::SudoRs => sudo_via_askpass("sudo-rs", None, password, cmd),
        },
        WhichUser::UsernamePassword(credentials) => {
            let quoted_username = shell_quote(credentials.username());
            let quoted_password = shell_quote(credentials.password());
            let quoted_cmd = shell_quote(cmd);
            match r#become {
                // su - otheruser -c 'my command line', password piped in non-interactively.
                // (su has no askpass mechanism, unlike sudo/sudo-rs below.)
                Become::None => format!(
                    "printf '%s\\n' {} | su - {} -c {} 2>&1",
                    quoted_password, quoted_username, quoted_cmd
                ),
                Become::Sudo => sudo_via_askpass(
                    "sudo",
                    Some(credentials.username()),
                    credentials.password(),
                    cmd,
                ),
                Become::SudoRs => sudo_via_askpass(
                    "sudo-rs",
                    Some(credentials.username()),
                    credentials.password(),
                    cmd,
                ),
            }
        }
    }
}

/// A command line, with what it reads on its standard input.
pub(crate) struct HostCommand {
    pub line: String,
    /// Sent whole, then the input is closed.
    pub input: Option<String>,
    /// Printed once `sudo` has started the command (see [`Preamble`]).
    pub marker: Option<String>,
}

/// What `sudo` runs to give `cmd` an empty input: when it needs no password, the
/// one sent is still there to be read.
pub(crate) fn without_input(cmd: &str) -> String {
    format!("exec </dev/null\n{cmd}")
}

fn sudo_binary(r#become: &Become) -> Option<&'static str> {
    match r#become {
        Become::None => None,
        Become::Sudo => Some("sudo"),
        Become::SudoRs => Some("sudo-rs"),
    }
}

/// Like [`final_command`], with the password on the standard input: neither in
/// a command line, which every user of the host can read, nor in a file.
pub(crate) fn host_command(cmd: &str, r#become: &Become, user: &WhichUser) -> HostCommand {
    match (user, sudo_binary(r#become)) {
        (WhichUser::CurrentUserWithSudoPassword(password), Some(sudo)) => {
            let marker = format!("regent-{}", crate::task::random_key());
            let cmd = format!("echo {marker}\n{}", without_input(cmd));
            HostCommand {
                line: format!("{sudo} -S sh -c {} 2>&1", shell_quote(&cmd)),
                input: Some(format!("{password}\n")),
                marker: Some(marker),
            }
        }
        _ => HostCommand {
            line: final_command(cmd, r#become, user),
            input: None,
            marker: None,
        },
    }
}

/// A command line reading a script on its standard input.
pub(crate) struct HostScript {
    pub line: String,
    pub script: String,
    /// To go through before sending the script.
    pub login: Option<SudoLogin>,
}

/// The wait between the password and the script: `sudo-rs` reads its input in
/// blocks, so a script sent right behind the password would be lost with it.
pub(crate) struct SudoLogin {
    /// Sent first; the input stays open.
    pub password: String,
    marker: String,
    prompt: String,
    output: Vec<u8>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum LoginState {
    Waiting,
    Started,
    /// Asked again: `sudo` would wait for another password.
    Refused,
}

impl SudoLogin {
    pub(crate) fn push(&mut self, bytes: &[u8]) -> LoginState {
        self.output.extend_from_slice(bytes);
        let output = String::from_utf8_lossy(&self.output);
        if output.contains(&format!("{}\n", self.marker)) {
            LoginState::Started
        } else if output.matches(&self.prompt).count() > 1 {
            LoginState::Refused
        } else {
            LoginState::Waiting
        }
    }
}

/// `None` when the standard input is taken by a password (`su`).
pub(crate) fn host_script(script: &str, r#become: &Become, user: &WhichUser) -> Option<HostScript> {
    match (user, sudo_binary(r#become)) {
        (WhichUser::UsernamePassword(_), _) => None,
        (WhichUser::CurrentUserWithSudoPassword(password), Some(sudo)) => {
            let marker = format!("regent-{}", crate::task::random_key());
            let prompt = format!("{marker}?");
            // The password is still there when `sudo` needed none: skipped, not run
            let start = format!(
                "m={marker}; echo $m; while IFS= read -r l; do [ \"$l\" = $m ] && exec sh -s; done; exit 1"
            );
            Some(HostScript {
                line: format!(
                    "{sudo} -S -p {} sh -c {} 2>&1",
                    shell_quote(&prompt),
                    shell_quote(&start)
                ),
                script: format!("{marker}\n{script}"),
                login: Some(SudoLogin {
                    password: format!("{password}\n"),
                    marker,
                    prompt,
                    output: Vec::new(),
                }),
            })
        }
        _ => Some(HostScript {
            line: final_command("sh -s", r#become, user),
            script: script.to_string(),
            login: None,
        }),
    }
}

/// Sets aside what `sudo` prints before the command starts (prompt, lecture,
/// warnings). If it never starts, that text says why: it is the output.
pub(crate) struct Preamble {
    marker: Option<Vec<u8>>,
    held: Vec<u8>,
}

impl Preamble {
    pub(crate) fn new(marker: Option<String>) -> Self {
        Self {
            marker: marker.map(|marker| format!("{marker}\n").into_bytes()),
            held: Vec::new(),
        }
    }

    /// The part of `bytes` that is the command's output.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        let Some(marker) = &self.marker else {
            return bytes.to_vec();
        };
        self.held.extend_from_slice(bytes);
        let Some(start) = self
            .held
            .windows(marker.len())
            .position(|window| window == marker)
        else {
            return Vec::new();
        };
        let output = self.held.split_off(start + marker.len());
        self.marker = None;
        output
    }

    /// The output of a command that never started; empty otherwise.
    pub(crate) fn finish(self) -> Vec<u8> {
        match self.marker {
            Some(_) => self.held,
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(return_code: i64, stdout: &str, stderr: &str) -> CommandResult {
        CommandResult {
            return_code,
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
        }
    }

    #[test]
    fn a_found_command_is_available() {
        let found = result(0, "/usr/bin/systemctl\n", "");
        assert!(command_availability("systemctl", &found).unwrap());
    }

    #[test]
    fn a_silent_failure_means_the_command_is_missing() {
        let missing = result(1, "", "");
        assert!(!command_availability("systemctl", &missing).unwrap());
    }

    #[test]
    fn a_refused_sudo_is_an_error_carrying_its_message() {
        let refused = result(1, "sudo: interactive authentication is required\n", "");
        let error = command_availability("systemctl", &refused).unwrap_err();
        let RegentError::FailureToRunCommand(details) = error else {
            panic!("unexpected error: {error:?}");
        };
        assert!(details.contains("sudo: interactive authentication is required"));
        assert!(details.contains("systemctl"));
    }

    fn with_password() -> WhichUser {
        WhichUser::CurrentUserWithSudoPassword("s3cret".to_string())
    }

    #[test]
    fn a_sudo_password_is_never_in_the_command_line() {
        for r#become in [Become::Sudo, Become::SudoRs] {
            let command = host_command("id", &r#become, &with_password());
            assert!(!command.line.contains("s3cret"));
            assert_eq!(command.input.as_deref(), Some("s3cret\n"));
            let script = host_script("exit 0\n", &r#become, &with_password()).unwrap();
            assert!(!script.line.contains("s3cret") && !script.script.contains("s3cret"));
            assert_eq!(script.login.unwrap().password, "s3cret\n");
        }
    }

    #[test]
    fn without_a_password_the_command_is_unchanged() {
        for (r#become, user) in [
            (Become::None, WhichUser::CurrentUser),
            (Become::None, with_password()),
            (Become::Sudo, WhichUser::CurrentUser),
        ] {
            let command = host_command("id", &r#become, &user);
            assert_eq!(command.line, final_command("id", &r#become, &user));
            assert!(command.input.is_none() && command.marker.is_none());
        }
    }

    #[test]
    fn the_preamble_is_set_aside() {
        let output = b"lecture\nMARK\nout\xffput\n";
        for cut in 0..output.len() {
            let mut preamble = Preamble::new(Some("MARK".to_string()));
            let mut kept = preamble.push(&output[..cut]);
            kept.extend(preamble.push(&output[cut..]));
            kept.extend(preamble.finish());
            assert_eq!(kept, b"out\xffput\n", "{cut}");
        }
        let mut refused = Preamble::new(Some("MARK".to_string()));
        assert!(
            refused
                .push(b"sudo: 1 incorrect password attempt\n")
                .is_empty()
        );
        assert_eq!(refused.finish(), b"sudo: 1 incorrect password attempt\n");
    }

    #[test]
    fn a_script_waits_for_sudo() {
        let login = || {
            host_script("exit 0\n", &Become::Sudo, &with_password())
                .unwrap()
                .login
                .unwrap()
        };
        let mut accepted = login();
        let (prompt, marker) = (accepted.prompt.clone(), format!("{}\n", accepted.marker));
        assert_eq!(accepted.push(b"lecture\n"), LoginState::Waiting);
        assert_eq!(accepted.push(prompt.as_bytes()), LoginState::Waiting);
        let (first, last) = marker.split_at(9);
        assert_eq!(accepted.push(first.as_bytes()), LoginState::Waiting);
        assert_eq!(accepted.push(last.as_bytes()), LoginState::Started);

        let mut refused = login();
        let prompt = refused.prompt.clone();
        assert_eq!(refused.push(prompt.as_bytes()), LoginState::Waiting);
        assert_eq!(refused.push(b"Sorry, try again.\n"), LoginState::Waiting);
        assert_eq!(refused.push(prompt.as_bytes()), LoginState::Refused);
    }
}
