//! Raw commands: a command line run on a host as a person would type it in an
//! SSH session, outside any automation engine.
//!
//! The line runs in a pseudo-terminal (like `ssh -t host '<line>'`): the remote
//! login shell interprets it, stdout and stderr arrive interleaved as one byte
//! stream, untouched (no decoding, no line splitting, no redaction). No host
//! lock is taken, no facts are gathered, no privilege escalation is added: the
//! line is run as typed (`sudo` included, if typed).
//!
//! ```no_run
//! # async fn example(host: &mut regent_sdk::ManagedHost) {
//! use regent_sdk::hosts::raw::RawOptions;
//! use regent_sdk::CancellationToken;
//!
//! let mut output = Vec::new();
//! let result = host
//!     .run_raw("ls --color=auto /etc", &RawOptions::default(), &mut |bytes| {
//!         output.extend_from_slice(bytes)
//!     }, CancellationToken::new())
//!     .await;
//! # }
//! ```

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::RegentError;

/// Terminal type announced to the host.
pub const TERM: &str = "xterm-256color";

/// Size of the pseudo-terminal, in characters.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for PtySize {
    fn default() -> Self {
        PtySize { cols: 80, rows: 24 }
    }
}

/// How a raw command runs.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub struct RawOptions {
    pub pty: PtySize,
    /// The command is interrupted after this long (as on cancellation).
    #[serde(with = "humantime_serde")]
    pub timeout: Duration,
    /// After an interrupt (Ctrl+C written to the terminal), how long the
    /// command has to end before the session is closed (the host then hangs
    /// up its processes).
    #[serde(with = "humantime_serde")]
    pub interrupt_grace: Duration,
}

impl Default for RawOptions {
    fn default() -> Self {
        RawOptions {
            pty: PtySize::default(),
            timeout: Duration::from_secs(60),
            interrupt_grace: Duration::from_secs(5),
        }
    }
}

/// How the command ended on the host.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum RawExit {
    /// Exit status.
    Status(u32),
    /// Killed by a signal, named without `SIG` (`INT`, `KILL`, …).
    Signal(String),
    /// The session ended without an exit status (closed after an interrupt,
    /// connection lost…).
    Closed,
}

/// Why the command was interrupted.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum RawStop {
    Cancelled,
    TimedOut,
}

/// The result of a raw command (its output went to the caller as it came).
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "PascalCase")]
pub struct RawResult {
    pub host_id: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    /// `Err`: the command could not be run (connection lost…).
    pub outcome: Result<RawExit, RegentError>,
    /// Set when the command was interrupted.
    pub stopped: Option<RawStop>,
    /// Bytes of output received.
    pub output_bytes: u64,
    /// The host refused the pseudo-terminal (e.g. an SSH key with `no-pty`):
    /// the command ran anyway, without one, as `ssh -t` does (stdout and
    /// stderr then arrive as two streams, both given to the output). Only
    /// known over SSH: SSHOQ servers do not answer the request.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminal_refused: bool,
}

/// How a raw command ended on a transport ([`crate::hosts::transports::Transport::run_raw`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawEnd {
    pub exit: RawExit,
    /// See [`RawResult::terminal_refused`].
    pub terminal_refused: bool,
}

impl RawEnd {
    pub fn with_terminal(exit: RawExit) -> Self {
        Self {
            exit,
            terminal_refused: false,
        }
    }
}

impl RawResult {
    /// The command ran and exited with status 0.
    pub fn succeeded(&self) -> bool {
        matches!(self.outcome, Ok(RawExit::Status(0)))
    }
}

/// The ETX byte a terminal sends for Ctrl+C.
pub(crate) const INTERRUPT: &[u8] = b"\x03";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_read_from_yaml() {
        let options: RawOptions = yaml_serde::from_str(
            "Pty: { Cols: 120, Rows: 40 }\nTimeout: 10m\nInterruptGrace: 2s\n",
        )
        .unwrap();
        assert_eq!(
            options.pty,
            PtySize {
                cols: 120,
                rows: 40
            }
        );
        assert_eq!(options.timeout, Duration::from_secs(600));
        assert_eq!(options.interrupt_grace, Duration::from_secs(2));
    }

    #[test]
    fn only_status_zero_succeeds() {
        let mut result = RawResult {
            host_id: "web-01".to_string(),
            started_at: Utc::now(),
            finished_at: Utc::now(),
            outcome: Ok(RawExit::Status(0)),
            stopped: None,
            output_bytes: 0,
            terminal_refused: false,
        };
        assert!(result.succeeded());
        result.outcome = Ok(RawExit::Signal("INT".to_string()));
        assert!(!result.succeeded());
        result.outcome = Ok(RawExit::Status(130));
        assert!(!result.succeeded());
    }
}

#[cfg(feature = "proto")]
#[path = "../proto/conv/hosts__raw.rs"]
mod proto_conv;
