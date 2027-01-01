//! Local host connection handler
//!
//! This module provides the [LocalTransport] for executing operations
//! on the local machine. It implements the [Transport] trait and provides
//! command execution, file retrieval, and connection management for local operations.

use crate::error::RegentError;
use crate::hosts::command::CommandResult;
use crate::hosts::live::OutputStream;
use crate::hosts::lock::{HostLock, HostLockMode, HostLockSettings};
use crate::hosts::pool::ScriptEnd;
use crate::hosts::privilege::Become;
use crate::hosts::privilege::Credentials;
#[cfg(unix)]
use crate::hosts::raw::{PtySize, RawEnd};
use crate::hosts::transports::Transport;
use crate::hosts::transports::availability_command;
use crate::hosts::transports::command_availability;
use crate::hosts::transports::{HostScript, LoginState, host_script, without_input};
use crate::secrets::SecretProvider;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio_util::sync::CancellationToken;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::process::{Child, Command};
use tokio::time::timeout;
// use std::process::Command;

/// Handler for executing operations on the local machine.
///
/// This handler provides the ability to run commands, check for command availability,
/// and retrieve files from the local filesystem. Unlike remote handlers, the local
/// handler doesn't require actual connection/disconnection as it operates directly
/// on the current machine.
///
/// # Example
///
/// no_run
/// use regent_sdk::{LocalTransport, command::CommandResult};
/// use regent_sdk::hosts::transports::localhost::WhichUser;
/// use regent_sdk::hosts::privilege::Become;
///
/// let mut handler = LocalTransport::from(WhichUser::CurrentUser);
/// // Local handler is always "connected"
/// assert!(handler.is_connected());
///
/// // Run a command
/// let result = handler.run_command("echo hello", &Become::None).unwrap();
/// assert_eq!(result.stdout, "hello\n");
///
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalTransport {
    /// The user context for command execution.
    ///
    /// This determines how commands are executed (as current user or with credentials).
    pub user: WhichUser,
}

impl LocalTransport {
    /// Create a new local host handler with the specified user context.
    ///
    /// # Example
    ///
    /// no_run
    /// use regent_sdk::{LocalTransport};
    /// use regent_sdk::hosts::transports::localhost::WhichUser;
    ///
    /// // Create handler for current user
    /// let handler = LocalTransport::from(WhichUser::CurrentUser);
    ///
    /// // Create handler with specific credentials
    /// // let handler = LocalTransport::from(WhichUser::UsernamePassword(creds));
    ///
    pub fn from(user: WhichUser) -> Self {
        Self { user }
    }
}

impl Transport for LocalTransport {
    async fn connect(
        &mut self,
        _endpoint: &str,
        // _secret_provider: &Option<SecretProvider>,
    ) -> Result<(), RegentError> {
        Ok(())
    }

    async fn is_connected(&mut self) -> bool {
        true
    }

    async fn disconnect(&mut self) -> Result<(), RegentError> {
        Ok(())
    }

    async fn is_this_command_available(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<bool, RegentError> {
        let check_cmd_content = availability_command(command);

        let check_cmd_result = self
            .run_command(check_cmd_content.as_str(), &Become::None)
            .await;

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
        let result = match (r#become, &self.user) {
            (Become::None, _) => {
                let mut cmd = Command::new("sh");
                cmd.arg("-c").arg(command).kill_on_drop(true);
                spawn_and_collect(cmd, on_output).await
            }
            (Become::Sudo | Become::SudoRs, WhichUser::CurrentUser) => {
                // Expecting a working NOPASSD sudoers file here
                let mut cmd = Command::new(match r#become {
                    Become::SudoRs => "sudo-rs",
                    _ => "sudo",
                });
                cmd.arg("-n")
                    .arg("sh")
                    .arg("-c")
                    .arg(command)
                    .env_remove("DISPLAY")
                    .env_remove("WAYLAND_DISPLAY")
                    .env_remove("DBUS_SESSION_BUS_ADDRESS")
                    .env_remove("XDG_RUNTIME_DIR");
                spawn_and_collect(cmd, on_output).await
            }
            (Become::Sudo, WhichUser::CurrentUserWithSudoPassword(password)) => {
                run_with_sudo("sudo", password, command, on_output).await
            }
            (Become::SudoRs, WhichUser::CurrentUserWithSudoPassword(password)) => {
                run_with_sudo("sudo-rs", password, command, on_output).await
            }
            (Become::Sudo, WhichUser::UsernamePassword(credentials)) => {
                run_with_sudo("sudo", credentials.password(), command, on_output).await
            }
            (Become::SudoRs, WhichUser::UsernamePassword(credentials)) => {
                run_with_sudo("sudo-rs", credentials.password(), command, on_output).await
            }
        };

        match result {
            Ok(output) => match output.status.code() {
                Some(code) => Ok(CommandResult {
                    return_code: code.into(),
                    stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                }),
                None => Err(RegentError::FailureToRunCommand(format!(
                    "Process terminated by a signal : {:?}",
                    output
                ))),
            },
            Err(e) => Err(RegentError::FailureToRunCommand(format!("{}", e))),
        }
    }

    /// The line runs as the process's own user, through its login shell
    /// (`$SHELL`, else `/bin/sh`), in a new session whose controlling
    /// terminal is a local pseudo-terminal.
    #[cfg(unix)]
    async fn run_raw(
        &mut self,
        line: &str,
        pty: PtySize,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
        interrupt: &CancellationToken,
        grace: Duration,
    ) -> Result<RawEnd, RegentError> {
        local_pty::run(line, pty, on_output, interrupt, grace)
            .await
            .map(RawEnd::with_terminal)
            .map_err(|e| RegentError::FailureToRunCommand(format!("raw command: {e}")))
    }

    async fn run_script(
        &mut self,
        script: &str,
        r#become: &Become,
        silence_timeout: Duration,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ScriptEnd, RegentError> {
        // As `run_command` does: without `Become`, always the current user
        let user = match (r#become, &self.user) {
            (Become::None, _) => WhichUser::CurrentUser,
            (_, WhichUser::UsernamePassword(credentials)) => {
                WhichUser::CurrentUserWithSudoPassword(credentials.password().to_string())
            }
            (_, user) => user.clone(),
        };
        let Some(HostScript {
            line,
            script,
            login,
        }) = host_script(script, r#become, &user)
        else {
            return Ok(ScriptEnd::Unsupported);
        };
        let failed = |e: std::io::Error| RegentError::FailureToRunCommand(e.to_string());
        let mut child = Command::new("sh")
            .arg("-c")
            .arg(line)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(failed)?;
        let (Some(mut input), Some(mut output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(RegentError::InternalLogicError(
                "the script's pipes are missing".to_string(),
            ));
        };

        let mut buffer = vec![0u8; 8192];
        if let Some(mut login) = login {
            // A `sudo` that already ended says why in its exit code
            let _ = input.write_all(login.password.as_bytes()).await;
            loop {
                let Ok(read) = timeout(silence_timeout, output.read(&mut buffer)).await else {
                    return Ok(ScriptEnd::Silent);
                };
                match read.map_err(failed)? {
                    0 => break,
                    n => match login.push(&buffer[..n]) {
                        LoginState::Waiting => {}
                        LoginState::Started => break,
                        LoginState::Refused => return Ok(ScriptEnd::Refused),
                    },
                }
            }
        }

        // Written while the output is read: each side could wait for the other
        let send = input.write_all(script.as_bytes());
        tokio::pin!(send);
        let mut sent = false;
        loop {
            tokio::select! {
                // A shell that did not start (sudo refused) says so in its output
                _ = &mut send, if !sent => sent = true,
                read = timeout(silence_timeout, output.read(&mut buffer)) => match read {
                    Err(_elapsed) => return Ok(ScriptEnd::Silent),
                    Ok(read) => match read.map_err(failed)? {
                        0 => break,
                        n => on_output(&buffer[..n]),
                    },
                },
            }
        }
        match child.wait().await.map_err(failed)?.code() {
            Some(code) => Ok(ScriptEnd::Exited(code.into())),
            None => Err(RegentError::FailureToRunCommand(
                "the script was killed by a signal".to_string(),
            )),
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
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", command]).kill_on_drop(true);
        match spawn_and_collect(cmd, on_output).await {
            Ok(output) => match output.status.code() {
                Some(code) => Ok(CommandResult {
                    return_code: code.into(),
                    stdout: String::from_utf8_lossy(&output.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&output.stderr).to_string(),
                }),
                None => {
                    // Process terminated by a signal -> consider this as a failure to run the command to completion
                    Err(RegentError::FailureToRunCommand(format!(
                        "Process terminated by a signal : {:?}",
                        output
                    )))
                }
            },
            Err(e) => Err(RegentError::FailureToRunCommand(format!("{}", e))),
        }
    }

    async fn get_file(&mut self, path: PathBuf) -> Result<Vec<u8>, RegentError> {
        if !self.is_connected().await {
            return Err(RegentError::FailedInitialization(
                "Not connected to host".to_string(),
            ));
        }

        match std::fs::read(path) {
            Ok(file_content) => Ok(file_content),
            Err(details) => {
                return Err(RegentError::FailureToRunCommand(format!("{:?}", details)));
            }
        }
    }

    async fn acquire_host_lock(
        &mut self,
        settings: &HostLockSettings,
        mode: HostLockMode,
    ) -> Result<HostLock, RegentError> {
        crate::hosts::lock::acquire_local(settings, mode).await
    }
}

/// Specifies which user to execute commands as, and how to authenticate privilege escalation.
///
/// # Variants
///
/// - CurrentUser: Execute commands as the current process/session user. Privilege escalation
///   (sudo/sudo-rs) is attempted non-interactively and must be passwordless (NOPASSWD).
/// - CurrentUserWithSudoPassword: Same identity as CurrentUser (no su), but this password
///   is piped to sudo/sudo-rs non-interactively for privilege escalation.
/// - UsernamePassword: Switch to a specific, different user via su using these credentials,
///   also used with sudo/sudo-rs if required.
///
/// # Example
///
/// no_run
/// use regent_sdk::hosts::transports::localhost::WhichUser;
/// use regent_sdk::hosts::privilege::Credentials;
///
/// // Execute as current user
/// let user = WhichUser::CurrentUser;
///
/// // Execute as specific user
/// let creds = Credentials::from("admin", "password");
/// let user = WhichUser::UsernamePassword(creds);
///
#[derive(Clone, Serialize, Deserialize)]
pub enum WhichUser {
    /// Execute commands as the current user.
    CurrentUser,
    /// Execute as the current user, but use this password to escalate via sudo/sudo-rs.
    CurrentUserWithSudoPassword(String),
    /// Execute commands as a specific user with provided credentials.
    UsernamePassword(Credentials),
}

impl std::fmt::Debug for WhichUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WhichUser::CurrentUser => write!(f, "CurrentUser"),
            WhichUser::CurrentUserWithSudoPassword(_) => {
                write!(f, "CurrentUserWithSudoPassword(*REDACTED*)")
            }
            WhichUser::UsernamePassword(credentials) => {
                write!(f, "UsernamePassword({:?})", credentials)
            }
        }
    }
}

/// Run `command` like `Command::output` (no stdin, stdout and stderr captured),
/// giving the output to `on_output` as it arrives.
async fn spawn_and_collect(
    mut command: Command,
    on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
) -> Result<std::process::Output, std::io::Error> {
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    collect_output(child, on_output).await
}

/// Like `Child::wait_with_output`, giving the output to `on_output` as it arrives.
async fn collect_output(
    mut child: Child,
    on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
) -> Result<std::process::Output, std::io::Error> {
    async fn read_some<R: AsyncRead + Unpin>(
        reader: &mut Option<R>,
        buffer: &mut [u8],
    ) -> std::io::Result<usize> {
        match reader {
            Some(reader) => reader.read(buffer).await,
            None => std::future::pending().await,
        }
    }

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    // On the heap: in the future, they would be copied along every await in debug builds
    let (mut stdout_buffer, mut stderr_buffer) = (vec![0u8; 8192], vec![0u8; 8192]);

    while child_stdout.is_some() || child_stderr.is_some() {
        tokio::select! {
            read = read_some(&mut child_stdout, &mut stdout_buffer), if child_stdout.is_some() => {
                match read? {
                    0 => child_stdout = None,
                    n => {
                        on_output(OutputStream::Stdout, &stdout_buffer[..n]);
                        stdout.extend_from_slice(&stdout_buffer[..n]);
                    }
                }
            }
            read = read_some(&mut child_stderr, &mut stderr_buffer), if child_stderr.is_some() => {
                match read? {
                    0 => child_stderr = None,
                    n => {
                        on_output(OutputStream::Stderr, &stderr_buffer[..n]);
                        stderr.extend_from_slice(&stderr_buffer[..n]);
                    }
                }
            }
        }
    }

    let status = child.wait().await?;
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

async fn run_with_sudo(
    sudo_binary: &str,
    password: &str,
    command: &str,
    on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
) -> Result<std::process::Output, std::io::Error> {
    let mut child = Command::new(sudo_binary)
        .arg("-S") // Read password from stdin
        .arg("sh")
        .arg("-c")
        .arg(without_input(command))
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(password.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
    }

    collect_output(child, on_output).await
}

#[cfg(unix)]
mod local_pty {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    use std::time::Duration;

    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::process::Command;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    use crate::hosts::raw::{INTERRUPT, PtySize, RawExit, TERM};

    /// Output still read after the shell exits (its background children may
    /// keep the terminal open).
    const DRAIN: Duration = Duration::from_millis(200);

    fn open(size: PtySize) -> io::Result<(OwnedFd, OwnedFd)> {
        let (mut master, mut slave) = (-1, -1);
        let winsize = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: valid out-pointers; name and termios may be null.
        let done = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                &winsize,
            )
        };
        if done != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openpty returned two fresh descriptors that nothing else owns.
        let (master, slave) =
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        // SAFETY: fcntl on a descriptor we own.
        unsafe {
            let flags = libc::fcntl(master.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok((master, slave))
    }

    fn read(master: &AsyncFd<OwnedFd>, buffer: &mut [u8]) -> io::Result<usize> {
        // SAFETY: the buffer is valid for its length.
        let n = unsafe {
            libc::read(
                master.get_ref().as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn signal_group(pid: Option<u32>, signal: libc::c_int) {
        if let Some(pid) = pid {
            // SAFETY: the child leads its own session (setsid), so its group id
            // is its pid.
            unsafe {
                libc::killpg(pid as libc::pid_t, signal);
            }
        }
    }

    pub(super) fn signal_name(signal: i32) -> String {
        let name = match signal {
            libc::SIGHUP => "HUP",
            libc::SIGINT => "INT",
            libc::SIGQUIT => "QUIT",
            libc::SIGILL => "ILL",
            libc::SIGABRT => "ABRT",
            libc::SIGFPE => "FPE",
            libc::SIGKILL => "KILL",
            libc::SIGSEGV => "SEGV",
            libc::SIGPIPE => "PIPE",
            libc::SIGALRM => "ALRM",
            libc::SIGTERM => "TERM",
            libc::SIGUSR1 => "USR1",
            libc::SIGUSR2 => "USR2",
            other => return other.to_string(),
        };
        name.to_string()
    }

    pub(super) async fn run(
        line: &str,
        size: PtySize,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
        interrupt: &CancellationToken,
        grace: Duration,
    ) -> io::Result<RawExit> {
        let (master, slave) = open(size)?;
        let shell = std::env::var("SHELL")
            .ok()
            .filter(|shell| !shell.is_empty())
            .unwrap_or_else(|| "/bin/sh".to_string());
        let mut command = Command::new(shell);
        command
            .arg("-c")
            .arg(line)
            .env("TERM", TERM)
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave))
            .kill_on_drop(true);
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        // The command holds the terminal's other end: without dropping it, reads
        // would never see the end of the output.
        drop(command);
        let pid = child.id();
        // SAFETY: an `OwnedFd` stays open and keeps its descriptor until dropped.
        let master = unsafe { AsyncFd::register_with_interest(master, Interest::READABLE) }
            .map_err(io::Error::from)?;

        let mut buffer = vec![0u8; 8192];
        let mut status = None;
        let mut interrupted = false;
        let hang_up = tokio::time::sleep(Duration::MAX);
        tokio::pin!(hang_up);
        let drain = tokio::time::sleep(Duration::MAX);
        tokio::pin!(drain);
        loop {
            tokio::select! {
                ready = master.readable() => {
                    let mut ready = ready?;
                    match ready.try_io(|_| read(&master, &mut buffer)) {
                        Ok(Ok(0)) => break,
                        Ok(Ok(n)) => on_output(&buffer[..n]),
                        // EIO: every process closed the terminal
                        Ok(Err(e)) if e.raw_os_error() == Some(libc::EIO) => break,
                        Ok(Err(e)) => return Err(e),
                        Err(_would_block) => {}
                    }
                }
                exited = child.wait(), if status.is_none() => {
                    status = Some(exited?);
                    drain.as_mut().reset(Instant::now() + DRAIN);
                }
                _ = &mut drain, if status.is_some() => break,
                _ = interrupt.cancelled(), if !interrupted => {
                    interrupted = true;
                    // SAFETY: writing one byte from a valid buffer.
                    unsafe {
                        libc::write(master.get_ref().as_raw_fd(), INTERRUPT.as_ptr().cast(), INTERRUPT.len());
                    }
                    hang_up.as_mut().reset(Instant::now() + grace);
                }
                _ = &mut hang_up, if interrupted => {
                    signal_group(pid, libc::SIGHUP);
                    break;
                }
            }
        }
        let status = match status {
            Some(status) => status,
            None if interrupted => match tokio::time::timeout(grace, child.wait()).await {
                Ok(status) => status?,
                Err(_) => {
                    signal_group(pid, libc::SIGKILL);
                    child.wait().await?
                }
            },
            None => child.wait().await?,
        };
        Ok(match (status.code(), status.signal()) {
            (Some(code), _) => RawExit::Status(code as u32),
            (None, Some(signal)) => RawExit::Signal(signal_name(signal)),
            (None, None) => RawExit::Closed,
        })
    }
}
