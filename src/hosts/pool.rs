//! Answer pool: read-only commands of an assessment, run together on the host.
//!
//! Run one by one, each command waits for the network twice. The pool sends
//! many of them in one shell script per [`Become`] and keeps their answers.
//! A command without an answer (stuck, killed, not reached, script refused) is simply
//! absent from the pool: its caller runs it on the host itself.
//!
//! Used for `Apt`, `YumDnf`, `Pacman`, `Service`, `Template`, `LineInFile`,
//! `User`, `Group` and `Hostname`. The answers are dropped as soon as
//! something may have changed the host. `AnswerPool: null` turns the pool off;
//! its limits, per host:
//!
//! ```yaml
//! Id: web-01
//! Endpoint: web-01:22
//! AnswerPool:
//!   CommandsPerScript: 200   # default
//!   SilenceTimeout: 30s      # default
//! ```
//!
//! Design: `design/command-batching.md`.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::error::RegentError;
use crate::hosts::command::CommandResult;
use crate::hosts::facts::HostFacts;
use crate::hosts::live::OutputStream;
use crate::hosts::lock::{HostLock, HostLockMode, HostLockSettings};
use crate::hosts::privilege::Become;
use crate::hosts::raw::{PtySize, RawEnd};
use crate::hosts::transports::{
    Transport, availability_command, command_availability, shell_quote,
};

/// Above it, a shell reports a signal. Alone, a command killed by a signal is an
/// error, not an exit code: it is left to its caller.
const LAST_EXIT_CODE: i64 = 128;

/// How an answer pool is filled.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "PascalCase")]
#[serde(deny_unknown_fields)]
pub struct AnswerPoolSettings {
    /// Maximum number of commands sent in one script.
    #[serde(default = "default_commands_per_script")]
    pub commands_per_script: NonZeroUsize,
    /// A script giving no output for this long is abandoned: one of its
    /// commands is stuck.
    #[serde(
        default = "default_silence_timeout",
        serialize_with = "humantime_serde::serialize",
        deserialize_with = "positive_duration"
    )]
    pub silence_timeout: Duration,
}

fn default_commands_per_script() -> NonZeroUsize {
    NonZeroUsize::new(200).unwrap()
}

fn default_silence_timeout() -> Duration {
    Duration::from_secs(30)
}

fn positive_duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let duration: Duration = humantime_serde::deserialize(deserializer)?;
    if duration.is_zero() {
        return Err(serde::de::Error::custom("must be longer than zero"));
    }
    Ok(duration)
}

impl Default for AnswerPoolSettings {
    fn default() -> Self {
        Self {
            commands_per_script: default_commands_per_script(),
            silence_timeout: default_silence_timeout(),
        }
    }
}

/// A command for the pool. It must change nothing on the host and end quickly.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PoolCommand {
    pub command: String,
    pub r#become: Become,
}

impl PoolCommand {
    pub fn new(command: impl Into<String>, r#become: &Become) -> Self {
        Self {
            command: command.into(),
            r#become: r#become.clone(),
        }
    }

    /// The command of [`Transport::is_this_command_available`].
    pub fn available(command: &str, r#become: &Become) -> Self {
        Self::new(availability_command(command), r#become)
    }
}

/// Attributes whose assessment can use the pool.
pub(crate) trait PoolCommands {
    /// Commands the assessment will probably run. One too many is a little
    /// wasted work, one missing is run on the host: neither changes the verdict.
    /// Never one holding a secret.
    fn pool_commands(&self, host_facts: &Option<HostFacts>, r#become: &Become) -> Vec<PoolCommand>;
}

/// How a script sent by [`Transport::run_script`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptEnd {
    Exited(i64),
    /// No output for the time allowed; the script was abandoned.
    Silent,
    /// `sudo` refused the password.
    Refused,
    /// This transport, or this way to authenticate, cannot run scripts.
    Unsupported,
}

/// Answers of a host to commands run together.
#[derive(Debug, Default)]
pub struct AnswerPool {
    answers: HashMap<PoolCommand, Answer>,
    /// A script was stuck or failed: filling again would probably be as slow.
    abandoned: bool,
}

#[derive(Debug, PartialEq)]
struct Answer {
    return_code: i64,
    output: Vec<u8>,
}

impl AnswerPool {
    /// Run `commands` on the host, each distinct one once. Never fails: see
    /// the module's documentation.
    pub async fn fill<H: Transport>(
        transport: &mut H,
        commands: Vec<PoolCommand>,
        settings: &AnswerPoolSettings,
    ) -> Self {
        let mut pool = Self::default();
        let mut seen = HashSet::new();
        let mut groups: Vec<(Become, Vec<PoolCommand>)> = Vec::new();
        for command in commands {
            if !seen.insert(command.clone()) {
                continue;
            }
            match groups
                .iter_mut()
                .find(|(r#become, _)| *r#become == command.r#become)
            {
                Some((_, group)) => group.push(command),
                None => groups.push((command.r#become.clone(), vec![command])),
            }
        }

        for (r#become, group) in groups {
            for chunk in group.chunks(settings.commands_per_script.get()) {
                let nonce = format!("regent-{}", crate::task::random_key());
                let mut reader = AnswerReader::new(&nonce);
                let end = transport
                    .run_script(
                        &script(chunk, &nonce),
                        &r#become,
                        settings.silence_timeout,
                        &mut |bytes| reader.push(bytes),
                    )
                    .await;
                let answered = reader.answers.len();
                pool.answers.extend(
                    chunk
                        .iter()
                        .cloned()
                        .zip(reader.answers)
                        .filter(|(_, answer)| answer.return_code <= LAST_EXIT_CODE),
                );
                match end {
                    Ok(ScriptEnd::Exited(_)) if answered == chunk.len() => {}
                    Ok(ScriptEnd::Exited(code)) => {
                        debug!(target: "run", answered, commands = chunk.len(), code, "Script ended early");
                        break;
                    }
                    Ok(ScriptEnd::Unsupported | ScriptEnd::Refused) => break,
                    Ok(ScriptEnd::Silent) => {
                        debug!(target: "run", answered, commands = chunk.len(), "Script abandoned: no output");
                        pool.abandoned = true;
                        return pool;
                    }
                    Err(error) => {
                        debug!(target: "run", answered, commands = chunk.len(), %error, "Script failed");
                        pool.abandoned = true;
                        return pool;
                    }
                }
            }
        }
        pool
    }

    /// The answer to `command`, run with `become`, if the pool has it.
    pub fn get(&self, command: &str, r#become: &Become) -> Option<CommandResult> {
        self.answers
            .get(&PoolCommand::new(command, r#become))
            .map(|answer| CommandResult {
                return_code: answer.return_code,
                stdout: String::from_utf8_lossy(&answer.output).to_string(),
                stderr: String::new(),
            })
    }

    pub fn len(&self) -> usize {
        self.answers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.answers.is_empty()
    }
}

/// The pool of an Assess or an Apply, emptied when something may have changed
/// the host: a remediation, a check running the user's command, a wait.
///
/// Filling it again for all the attributes left, after each remediation, would
/// make the first Apply of a host much slower. It is then filled for the next one
/// only, then for twice as many each time nothing changed.
pub(crate) struct RunPool<'a> {
    settings: Option<&'a AnswerPoolSettings>,
    attributes: Vec<PooledAttribute>,
    pool: Option<AnswerPool>,
    filled_until: usize,
    /// How many attributes the next filling is for
    window: usize,
}

pub(crate) struct PooledAttribute {
    pub(crate) commands: Vec<PoolCommand>,
    pub(crate) may_change_the_host: bool,
}

impl<'a> RunPool<'a> {
    pub(crate) fn new(
        settings: Option<&'a AnswerPoolSettings>,
        attributes: Vec<PooledAttribute>,
    ) -> Self {
        Self {
            settings,
            attributes,
            pool: None,
            filled_until: 0,
            window: usize::MAX,
        }
    }

    /// The pool for the attribute at `index`, filled first when needed.
    pub(crate) async fn at<H: Transport>(
        &mut self,
        index: usize,
        transport: &mut H,
    ) -> Option<&AnswerPool> {
        if let Some(settings) = self.settings {
            let commands = self.to_ask(index);
            if !commands.is_empty() {
                let listed = commands.len();
                let pool = AnswerPool::fill(transport, commands, settings).await;
                debug!(target: "run", listed, answered = pool.len(), "Answer pool filled");
                if pool.abandoned {
                    self.settings = None;
                }
                self.pool = Some(pool);
            }
        }
        self.pool.as_ref()
    }

    /// Stops after an attribute that may change the host: the answers of the
    /// next ones would be dropped.
    fn to_ask(&mut self, index: usize) -> Vec<PoolCommand> {
        if index < self.filled_until || self.attributes[index].commands.is_empty() {
            return Vec::new();
        }
        let mut commands = Vec::new();
        let mut asking = 0;
        self.filled_until = index;
        for attribute in &self.attributes[index..] {
            self.filled_until += 1;
            if !attribute.commands.is_empty() {
                commands.extend(attribute.commands.iter().cloned());
                asking += 1;
            }
            if attribute.may_change_the_host || asking == self.window {
                break;
            }
        }
        self.window = self.window.saturating_mul(2);
        commands
    }

    /// To call once the attribute at `index` is done; `outdated`: it waited
    /// for the host to change (`Retries`).
    pub(crate) fn done(&mut self, index: usize, remediated: bool, outdated: bool) {
        if remediated {
            self.window = 1;
        }
        if remediated || outdated || self.attributes[index].may_change_the_host {
            self.pool = None;
            self.filled_until = 0;
        }
    }
}

/// Answers commands from the pool, and runs the others on the host.
pub(crate) struct PooledTransport<'a, H: Transport> {
    inner: &'a mut H,
    pool: Option<&'a AnswerPool>,
}

impl<'a, H: Transport> PooledTransport<'a, H> {
    pub(crate) fn new(inner: &'a mut H, pool: Option<&'a AnswerPool>) -> Self {
        Self { inner, pool }
    }

    pub(crate) fn is_forgotten(&self) -> bool {
        self.pool.is_none()
    }

    fn answer(&self, command: &str, r#become: &Become) -> Option<CommandResult> {
        self.pool.and_then(|pool| pool.get(command, r#become))
    }
}

impl<H: Transport> Transport for PooledTransport<'_, H> {
    fn forget_answers(&mut self) {
        self.pool = None;
    }

    fn show_commands(&mut self, shown: bool) {
        self.inner.show_commands(shown);
    }

    fn describe_next_command(&mut self, description: String) {
        self.inner.describe_next_command(description);
    }

    async fn connect(&mut self, endpoint: &str) -> Result<(), RegentError> {
        self.inner.connect(endpoint).await
    }

    async fn is_connected(&mut self) -> bool {
        self.inner.is_connected().await
    }

    async fn disconnect(&mut self) -> Result<(), RegentError> {
        self.inner.disconnect().await
    }

    async fn is_this_command_available(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<bool, RegentError> {
        match self.answer(&availability_command(command), r#become) {
            Some(answer) => command_availability(command, &answer),
            None => {
                self.inner
                    .is_this_command_available(command, r#become)
                    .await
            }
        }
    }

    async fn run_command(
        &mut self,
        command: &str,
        r#become: &Become,
    ) -> Result<CommandResult, RegentError> {
        match self.answer(command, r#become) {
            Some(answer) => Ok(answer),
            None => self.inner.run_command(command, r#become).await,
        }
    }

    async fn run_command_observed(
        &mut self,
        command: &str,
        r#become: &Become,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        match self.answer(command, r#become) {
            Some(answer) => {
                on_output(OutputStream::Stdout, answer.stdout.as_bytes());
                Ok(answer)
            }
            None => {
                self.inner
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
        self.inner
            .run_raw(line, pty, on_output, interrupt, grace)
            .await
    }

    async fn run_script(
        &mut self,
        script: &str,
        r#become: &Become,
        silence_timeout: Duration,
        on_output: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<ScriptEnd, RegentError> {
        self.inner
            .run_script(script, r#become, silence_timeout, on_output)
            .await
    }

    #[cfg(feature = "windows")]
    async fn run_windows_command(&mut self, command: &str) -> Result<CommandResult, RegentError> {
        self.inner.run_windows_command(command).await
    }

    #[cfg(feature = "windows")]
    async fn run_windows_command_observed(
        &mut self,
        command: &str,
        on_output: &mut (dyn FnMut(OutputStream, &[u8]) + Send),
    ) -> Result<CommandResult, RegentError> {
        self.inner
            .run_windows_command_observed(command, on_output)
            .await
    }

    async fn get_file(&mut self, path: PathBuf) -> Result<Vec<u8>, RegentError> {
        self.inner.get_file(path).await
    }

    async fn acquire_host_lock(
        &mut self,
        settings: &HostLockSettings,
        mode: HostLockMode,
    ) -> Result<HostLock, RegentError> {
        self.inner.acquire_host_lock(settings, mode).await
    }
}

/// Every command has its own `sh -c`, so that a syntax error stays its own,
/// and an empty input: the script itself comes on the shell's input. The final
/// `exit` ends the shell without waiting for the end of that input. The shell's
/// own messages (`Killed`) are dropped: they belong to no command.
fn script(commands: &[PoolCommand], nonce: &str) -> String {
    let mut script = format!("printf '\\n{nonce} start\\n'\nexec 2>/dev/null\n");
    for (index, command) in commands.iter().enumerate() {
        // As `final_command`: without `Become`, `a | b 2>&1` keeps only b's errors
        let line = match command.r#become {
            Become::None => shell_quote(&format!("{} 2>&1", command.command)),
            Become::Sudo | Become::SudoRs => format!("{} 2>&1", shell_quote(&command.command)),
        };
        script.push_str(&format!(
            "sh -c {line} </dev/null\nprintf '\\n{nonce} {index} %d\\n' \"$?\"\n"
        ));
    }
    script.push_str("exit 0\n");
    script
}

/// Cuts a script's output into answers, as it comes. What precedes the start
/// marker (e.g. a warning of sudo) belongs to no command.
struct AnswerReader {
    nonce: String,
    started: bool,
    answers: Vec<Answer>,
    pending: Vec<u8>,
    /// Bytes of `pending` where no marker starts
    scanned: usize,
}

impl AnswerReader {
    fn new(nonce: &str) -> Self {
        Self {
            nonce: nonce.to_string(),
            started: false,
            answers: Vec::new(),
            pending: Vec::new(),
            scanned: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        while self.next_marker() {}
    }

    fn next_marker(&mut self) -> bool {
        let marker = if self.started {
            format!("\n{} {} ", self.nonce, self.answers.len())
        } else {
            format!("\n{} start\n", self.nonce)
        };
        let marker = marker.as_bytes();
        let Some(found) = self.pending[self.scanned..]
            .windows(marker.len())
            .position(|window| window == marker)
        else {
            self.scanned = self
                .scanned
                .max((self.pending.len() + 1).saturating_sub(marker.len()));
            return false;
        };
        let start = self.scanned + found;
        let after = start + marker.len();
        if !self.started {
            self.started = true;
            self.pending.drain(..after);
        } else {
            let Some(length) = self.pending[after..].iter().position(|byte| *byte == b'\n') else {
                self.scanned = start;
                return false;
            };
            let Some(return_code) = std::str::from_utf8(&self.pending[after..after + length])
                .ok()
                .and_then(|code| code.parse().ok())
            else {
                self.scanned = after;
                return true;
            };
            let output = self.pending[..start].to_vec();
            self.pending.drain(..=after + length);
            self.answers.push(Answer {
                return_code,
                output,
            });
        }
        self.scanned = 0;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(chunks: &[&[u8]]) -> Vec<(i64, Vec<u8>)> {
        let mut reader = AnswerReader::new("N");
        for chunk in chunks {
            reader.push(chunk);
        }
        reader
            .answers
            .into_iter()
            .map(|answer| (answer.return_code, answer.output))
            .collect()
    }

    #[test]
    fn answers_do_not_depend_on_how_the_output_is_cut() {
        let output = b"sudo: warning\n\nN start\nhello\n\nN 0 0\n\nN 1 3\n\n\xff\0\n\nN 2 127\n";
        let expected = vec![
            (0, b"hello\n".to_vec()),
            (3, Vec::new()),
            (127, b"\n\xff\0\n".to_vec()),
        ];
        assert_eq!(read(&[output]), expected);
        for cut in 0..output.len() {
            assert_eq!(read(&[&output[..cut], &output[cut..]]), expected, "{cut}");
        }
        let bytes: Vec<&[u8]> = output.chunks(1).collect();
        assert_eq!(read(&bytes), expected);
    }

    #[test]
    fn an_unfinished_answer_is_not_an_answer() {
        assert_eq!(read(&[b"\nN start\na\nN 0 0\nhal"]), [(0, b"a".to_vec())]);
        assert_eq!(read(&[b"\nN start\na\nN 0 1"]), []);
        assert_eq!(read(&[b"a password is required\n"]), []);
    }

    #[test]
    fn a_false_marker_is_output() {
        assert_eq!(
            read(&[b"\nN start\n\nN 1 0\n\nN 0 x\n\nN 0 5\n"]),
            [(5, b"\nN 1 0\n\nN 0 x\n".to_vec())]
        );
    }

    fn run_pool(attributes: &[(&[&str], bool)]) -> RunPool<'static> {
        let attributes = attributes
            .iter()
            .map(|(commands, may_change_the_host)| PooledAttribute {
                commands: commands
                    .iter()
                    .map(|command| PoolCommand::new(*command, &Become::None))
                    .collect(),
                may_change_the_host: *may_change_the_host,
            })
            .collect();
        RunPool::new(None, attributes)
    }

    fn asked(pool: &mut RunPool, index: usize) -> String {
        pool.to_ask(index)
            .into_iter()
            .map(|command| command.command)
            .collect()
    }

    #[test]
    fn an_apply_asks_little_after_a_remediation_then_more() {
        let attribute = |command| (command, false);
        let commands: [&[&str]; 9] = [
            &["a"],
            &["b", "c"],
            &[],
            &["d"],
            &["e"],
            &["f"],
            &["g"],
            &["h"],
            &["i"],
        ];
        let mut pool = run_pool(&commands.map(attribute));
        assert_eq!(asked(&mut pool, 0), "abcdefghi");
        pool.done(0, true, false);
        assert_eq!(asked(&mut pool, 1), "bc");
        pool.done(1, false, false);
        assert_eq!(asked(&mut pool, 2), "");
        pool.done(2, false, false);
        assert_eq!(asked(&mut pool, 3), "de");
        pool.done(3, false, false);
        assert_eq!(asked(&mut pool, 4), "");
        pool.done(4, false, false);
        assert_eq!(asked(&mut pool, 5), "fghi");
        pool.done(5, false, true);
        assert_eq!(asked(&mut pool, 6), "ghi");
        pool.done(6, true, false);
        assert_eq!(asked(&mut pool, 7), "h");
    }

    #[test]
    fn an_apply_does_not_ask_beyond_what_may_change_the_host() {
        let mut pool = run_pool(&[
            (&["a"], false),
            (&[], true),
            (&["b"], true),
            (&["c"], false),
        ]);
        assert_eq!(asked(&mut pool, 0), "a");
        pool.done(0, false, false);
        pool.done(1, false, false);
        assert_eq!(asked(&mut pool, 2), "b");
        pool.done(2, false, false);
        assert_eq!(asked(&mut pool, 3), "c");
    }

    #[test]
    fn an_apply_drops_the_answers_after_any_possible_change() {
        for (index, remediated, outdated, kept) in [
            (0, false, false, true),
            (0, true, false, false),
            (0, false, true, false),
            (1, false, false, false),
        ] {
            let mut pool = run_pool(&[(&["a"], false), (&["b"], true)]);
            pool.pool = Some(AnswerPool::default());
            pool.done(index, remediated, outdated);
            assert_eq!(pool.pool.is_some(), kept, "{index} {remediated} {outdated}");
        }
    }

    #[test]
    fn settings_have_defaults_and_refuse_zero() {
        let read = yaml_serde::from_str::<AnswerPoolSettings>;
        assert_eq!(read("{}").unwrap(), AnswerPoolSettings::default());
        let settings = read("{ CommandsPerScript: 50, SilenceTimeout: 5s }").unwrap();
        assert_eq!(settings.commands_per_script.get(), 50);
        assert_eq!(settings.silence_timeout, Duration::from_secs(5));
        let written = yaml_serde::to_string(&settings).unwrap();
        assert_eq!(read(&written).unwrap(), settings);
        assert!(read("CommandsPerScript: 0").is_err());
        assert!(read("SilenceTimeout: 0s").is_err());
    }
}
