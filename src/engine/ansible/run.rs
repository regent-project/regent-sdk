//! Running `ansible-playbook` (feature `ansible`, Unix).

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Mutex as StdMutex, OnceLock};

use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tracing::warn;

use super::callback::{self, Event, Outcome, Step};
use super::content::{self, Prepared};
use super::{AnsibleModuleCall, AnsibleSettings, AnsibleState};
use crate::engine::{AutomationEngine, EngineInfo, EngineKind, EngineSettings, RunContext};
use crate::error::RegentError;
use crate::hosts::live::{LiveContext, LiveEvent, OutputStream};
use crate::hosts::transports::ssh2::Ssh2HostKey;
use crate::hosts::transports::{Connection, Handler, TargetUserKind};
use crate::secrets::redact::Redaction;
use crate::state::compliance::ManagedHostStatus;
use crate::task::{Mode, random_key};
use crate::{Ssh2AuthMethod, Ssh2Transport};

const MIN_CORE: (u32, u32) = (2, 15);

/// How long an interrupted `ansible-playbook` gets before `SIGKILL`.
const INTERRUPT_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// How long the output is still read after `ansible-playbook` exited
/// (processes it started may keep the pipes open).
const DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

pub(crate) struct Ansible;

pub(crate) fn program(settings: &AnsibleSettings, name: &str) -> PathBuf {
    match &settings.program_dir {
        Some(dir) => dir.join(name),
        None => PathBuf::from(name),
    }
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)
}

/// `ansible-core 2.19.2` from `ansible-playbook --version`'s first line
/// (`ansible-playbook [core 2.19.2]`).
fn parse_version(output: &str) -> Option<(String, (u32, u32))> {
    let first = output.lines().next()?;
    let start = first.find("[core ")? + "[core ".len();
    let version = first[start..].split(']').next()?.trim().to_string();
    let mut numbers = version.split('.').map(|part| {
        part.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u32>()
            .ok()
    });
    let major = numbers.next()??;
    let minor = numbers.next()??;
    Some((version, (major, minor)))
}

impl AutomationEngine for Ansible {
    const KIND: EngineKind = EngineKind::Ansible;
    type State = AnsibleState;

    async fn check_available(settings: &EngineSettings) -> Result<EngineInfo, RegentError> {
        // Asked for every task: checked once per program (a Python start is slow)
        static CHECKED: OnceLock<StdMutex<HashMap<PathBuf, EngineInfo>>> = OnceLock::new();
        let checked = CHECKED.get_or_init(Default::default);
        let playbook = program(&settings.ansible, "ansible-playbook");
        if let Some(info) = checked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&playbook)
        {
            return Ok(info.clone());
        }

        let unavailable = |why: String| RegentError::EngineUnavailable(format!("ansible: {why}"));
        let output = Command::new(&playbook)
            .arg("--version")
            .env("ANSIBLE_NOCOLOR", "1")
            .env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| unavailable(format!("cannot run {}: {e}", playbook.display())))?;
        let text = String::from_utf8_lossy(&output.stdout);
        let Some((version, numbers)) = parse_version(&text) else {
            return Err(unavailable(format!(
                "unexpected `ansible-playbook --version` output: {}",
                text.lines().next().unwrap_or_default()
            )));
        };
        if numbers < MIN_CORE {
            return Err(unavailable(format!(
                "ansible-core {version} is too old (needs {}.{} or later)",
                MIN_CORE.0, MIN_CORE.1
            )));
        }
        let info = EngineInfo {
            kind: EngineKind::Ansible,
            version: format!("ansible-core {version}"),
        };
        checked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(playbook, info.clone());
        Ok(info)
    }

    async fn run(
        ctx: &mut RunContext<'_>,
        state: &AnsibleState,
        mode: Mode,
    ) -> Result<ManagedHostStatus, RegentError> {
        let settings = &ctx.settings.ansible;
        state.check().map_err(RegentError::FailedInitialization)?;
        ctx.host.enable_secret_caching();

        // Content (cached per revision); nothing touched the host yet
        let prepared = tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return Ok(ManagedHostStatus::cancelled(Vec::new())),
            prepared = content::prepare(settings, &state.source, ctx.host.secret_providers()) => prepared?,
        };
        let play = match &state.playbook {
            Some(playbook) => Play::Playbook {
                path: prepared.content.join(playbook),
                vars: state.vars.clone(),
            },
            None => {
                let (roles, vars) = state.merged();
                let roles = roles.iter().map(|role| json!({ "role": role })).collect();
                Play::Roles { roles, vars }
            }
        };
        let inventory = state
            .source
            .inventory
            .as_ref()
            .map(|inventory| prepared.content.join(inventory));
        run_play(ctx, Some(&prepared), play, inventory, mode).await
    }
}

impl Ansible {
    /// One module call: a one-task play, without repository content.
    pub(crate) async fn run_module(
        ctx: &mut RunContext<'_>,
        call: &AnsibleModuleCall,
        mode: Mode,
    ) -> Result<ManagedHostStatus, RegentError> {
        call.check().map_err(RegentError::FailedInitialization)?;
        ctx.host.enable_secret_caching();
        if ctx.cancel.is_cancelled() {
            return Ok(ManagedHostStatus::cancelled(Vec::new()));
        }
        run_play(ctx, None, Play::Task(call.task()), None, mode).await
    }
}

/// What the run plays: a generated play (roles, one task) or a playbook of
/// the repository.
enum Play {
    Roles {
        roles: Vec<Value>,
        vars: Map<String, Value>,
    },
    Task(Value),
    Playbook {
        path: PathBuf,
        vars: Map<String, Value>,
    },
}

/// The `ansible-playbook` command line, besides the common options.
struct Invocation {
    /// The repository's inventory, before the generated one.
    inventory: Option<PathBuf>,
    playbook: PathBuf,
    /// A playbook's extra vars file.
    extra_vars: Option<PathBuf>,
    /// The repository's own playbook (not the generated play).
    repository_playbook: bool,
    vault_password: Option<String>,
}

/// Prints the vault password from the environment of `ansible-playbook`.
const VAULT_SCRIPT: &str = "#!/bin/sh\nprintf '%s\\n' \"$REGENT_VAULT_PASSWORD\"\n";

async fn run_play(
    ctx: &mut RunContext<'_>,
    prepared: Option<&Prepared>,
    play: Play,
    repository_inventory: Option<PathBuf>,
    mode: Mode,
) -> Result<ManagedHostStatus, RegentError> {
    let settings = &ctx.settings.ansible;
    let dir = RunDir::create()?;
    let host_id = ctx.builder.id.clone();
    if repository_inventory.is_some() && !plain_host_name(&host_id) {
        return Err(RegentError::EngineUnsupported(format!(
            "ansible: host id `{host_id}` cannot be used as a `--limit` pattern \
             (characters `*?[]!&:,~@` or spaces) with the repository's inventory"
        )));
    }
    let (inventory, mut secrets) = inventory(ctx, &dir).await?;
    let vault_password = match &settings.vault_password {
        None => None,
        Some(reference) => {
            let pool = ctx.host.secret_providers().ok_or_else(|| {
                RegentError::FailedInitialization(
                    "ansible: the vault password needs a secret provider".to_string(),
                )
            })?;
            let password = pool
                .get_secret_raw(reference)
                .await?
                .inner()
                .trim_end_matches(['\r', '\n'])
                .to_string();
            secrets.push(password.clone());
            Some(password)
        }
    };
    let redaction = ctx.host.redactor().snapshot().await.with_values(secrets);
    let live = ctx
        .host
        .live_context(ctx.run_id, mode, &ctx.host.redactor());
    if let Some(live) = &live {
        live.redaction().await;
    }
    let mut invocation = write_run_files(&dir, settings, prepared, play, &host_id, &inventory)?;
    invocation.inventory = repository_inventory;
    invocation.vault_password = vault_password;
    if invocation.vault_password.is_some() {
        let script = dir.path("vault-password");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&script)
            .and_then(|mut file| file.write_all(VAULT_SCRIPT.as_bytes()))
            .map_err(io_error("vault password script"))?;
    }

    execute(
        ctx,
        &dir,
        settings,
        mode,
        &invocation,
        &redaction,
        live.as_ref(),
    )
    .await
}

/// A host id `--limit` takes as itself (no pattern characters).
fn plain_host_name(id: &str) -> bool {
    !id.is_empty()
        && !id
            .chars()
            .any(|c| c.is_whitespace() || "*?[]!&:,~@".contains(c))
}

/// The run's temporary directory (0700), removed on drop.
struct RunDir(PathBuf);

impl RunDir {
    fn create() -> Result<Self, RegentError> {
        let path = std::env::temp_dir().join(format!("regent-ansible-{}", random_key()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|e| RegentError::FailedInitialization(format!("run directory: {e}")))?;
        Ok(Self(path))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for RunDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            warn!(path = %self.0.display(), %error, "Failed to remove an Ansible run directory");
        }
    }
}

fn io_error(what: &str) -> impl Fn(std::io::Error) -> RegentError + '_ {
    move |e| RegentError::FailedInitialization(format!("{what}: {e}"))
}

/// The inventory host's vars, and the secret values written into the run's files
/// (to redact).
async fn inventory(
    ctx: &RunContext<'_>,
    dir: &RunDir,
) -> Result<(Map<String, Value>, Vec<String>), RegentError> {
    let mut vars = Map::new();
    let mut secrets = Vec::new();
    // Host vars first: the connection settings below win
    for (key, value) in ctx.builder.host_vars.iter().flatten() {
        vars.insert(key.clone(), Value::String(value.clone()));
    }

    match &ctx.builder.connection {
        Some(Connection::Localhost(user)) => {
            if !matches!(user.user_kind, TargetUserKind::CurrentUser) {
                return Err(RegentError::EngineUnsupported(
                    "ansible: localhost tasks run as the current user only".to_string(),
                ));
            }
            vars.insert("ansible_connection".into(), json!("local"));
        }
        Some(Connection::Ssh2(_)) => {
            let Handler::Ssh2(
                Ssh2Transport::Connected(auth, host_key, _)
                | Ssh2Transport::NotConnected(auth, host_key),
            ) = &ctx.host.handler
            else {
                return Err(RegentError::InternalLogicError(
                    "SSH host without an SSH transport".to_string(),
                ));
            };
            let endpoint = ctx.host.endpoint();
            let mut parts = endpoint.split(':');
            let address = parts.next().unwrap_or_default();
            let port: u16 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(22);
            vars.insert("ansible_connection".into(), json!("ssh"));
            vars.insert("ansible_host".into(), json!(address));
            vars.insert("ansible_port".into(), json!(port));

            match auth {
                Ssh2AuthMethod::Key(login_key) => {
                    let path = dir.path("id_key");
                    let mut key = login_key.key().to_string();
                    if !key.ends_with('\n') {
                        key.push('\n');
                    }
                    write_private(&path, key.as_bytes()).map_err(io_error("SSH key"))?;
                    vars.insert("ansible_user".into(), json!(login_key.username()));
                    vars.insert(
                        "ansible_ssh_private_key_file".into(),
                        json!(path.display().to_string()),
                    );
                    secrets.push(login_key.key().to_string());
                }
                Ssh2AuthMethod::UsernamePassword(credentials) => {
                    // As the embedded engine: the login password is also sudo's
                    vars.insert("ansible_user".into(), json!(credentials.username()));
                    vars.insert("ansible_password".into(), json!(credentials.password()));
                    vars.insert(
                        "ansible_become_password".into(),
                        json!(credentials.password()),
                    );
                    secrets.push(credentials.password().to_string());
                }
            }

            let ssh_args = match host_key {
                None => "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null".to_string(),
                Some(Ssh2HostKey::KnownHostsFile(path)) => {
                    format!("-o StrictHostKeyChecking=yes -o UserKnownHostsFile={path}")
                }
                Some(Ssh2HostKey::Fingerprints(accepted)) => {
                    let path = dir.path("known_hosts_command");
                    let script = known_hosts_command(accepted).ok_or_else(|| {
                        RegentError::FailureToEstablishConnection(format!(
                            "no valid SHA-256 fingerprint accepted for {address}:{port}"
                        ))
                    })?;
                    write_private(&path, script.as_bytes())
                        .map_err(io_error("known hosts command"))?;
                    format!(
                        "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/dev/null \
                         -o GlobalKnownHostsFile=/dev/null \
                         -o KnownHostsCommand=\"/bin/sh {} %H %t %K %f\"",
                        path.display()
                    )
                }
            };
            vars.insert("ansible_ssh_common_args".into(), json!(ssh_args));
            vars.insert(
                "ansible_host_key_checking".into(),
                json!(host_key.is_some()),
            );
        }
        Some(Connection::Sshoq(_)) => {
            return Err(RegentError::EngineUnsupported(
                "ansible: SSHOQ hosts are not supported (Ansible connects over SSH)".to_string(),
            ));
        }
        None => {
            return Err(RegentError::WrongInitialization(
                "connection unset".to_string(),
            ));
        }
    }
    Ok((vars, secrets))
}

/// The `KnownHostsCommand` of hosts pinned by fingerprints: ssh gives it the
/// key the server offers (`%H %t %K %f`) and it prints that key as a
/// `known_hosts` line only when its SHA-256 fingerprint is accepted, so ssh
/// verifies the key itself, on its own connection. (`ssh-keyscan` opened
/// connections that never authenticate, which OpenSSH 9.8+ penalizes: the
/// runner's address was then refused for every host of that server.)
/// Fingerprints other than `SHA256:` + base64 are left out; `None` when none
/// is left.
fn known_hosts_command(accepted: &[String]) -> Option<String> {
    let valid: Vec<&str> = accepted
        .iter()
        .map(|f| f.trim())
        .filter(|f| {
            f.strip_prefix("SHA256:").is_some_and(|b64| {
                !b64.is_empty()
                    && b64
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
            })
        })
        .collect();
    if valid.is_empty() {
        return None;
    }
    Some(format!(
        "case \"$4\" in\n  {}) printf '%s %s %s\\n' \"$1\" \"$2\" \"$3\" ;;\nesac\n",
        valid
            .iter()
            .map(|f| format!("'{f}'"))
            .collect::<Vec<_>>()
            .join("|")
    ))
}

/// `ansible.cfg`, the inventory, the playbook, its vars and the callback plugin.
fn write_run_files(
    dir: &RunDir,
    settings: &AnsibleSettings,
    prepared: Option<&Prepared>,
    play: Play,
    host_id: &str,
    host_vars: &Map<String, Value>,
) -> Result<Invocation, RegentError> {
    let join = |paths: Vec<PathBuf>| {
        paths
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(":")
    };
    let mut collections = prepared
        .map(Prepared::collections_paths)
        .unwrap_or_default();
    collections.push(PathBuf::from("~/.ansible/collections"));
    collections.push(PathBuf::from("/usr/share/ansible/collections"));
    let plugins = dir.path("callback_plugins");
    std::fs::create_dir(&plugins).map_err(io_error("callback plugin"))?;
    write_private(&plugins.join("regent.py"), callback::PLUGIN.as_bytes())
        .map_err(io_error("callback plugin"))?;
    let strategies = dir.path("strategy_plugins");
    std::fs::create_dir(&strategies).map_err(io_error("strategy plugin"))?;
    write_private(&strategies.join("regent.py"), callback::STRATEGY.as_bytes())
        .map_err(io_error("strategy plugin"))?;

    let cfg = format!(
        "[defaults]\n\
         stdout_callback = regent\n\
         callback_plugins = {plugins}\n\
         strategy_plugins = {strategies}\n\
         roles_path = {roles}\n\
         collections_path = {collections}\n\
         retry_files_enabled = False\n\
         interpreter_python = auto_silent\n\
         gathering = implicit\n\
         nocolor = True\n\
         local_tmp = {tmp}\n\
         [ssh_connection]\n\
         pipelining = True\n\
         control_path_dir = {cp}\n\
         ssh_args = -o ControlMaster=auto -o ControlPersist=30s\n",
        plugins = plugins.display(),
        strategies = strategies.display(),
        roles = match prepared {
            Some(prepared) => join(prepared.roles_paths()),
            // Ansible's defaults (a module call has no repository)
            None => "~/.ansible/roles:/usr/share/ansible/roles:/etc/ansible/roles".to_string(),
        },
        collections = join(collections),
        tmp = dir.path("tmp").display(),
        cp = dir.path("cp").display(),
    );
    let _ = settings;
    write_private(&dir.path("ansible.cfg"), cfg.as_bytes()).map_err(io_error("ansible.cfg"))?;

    // One host, named by its id (its `host_vars`, the repository inventory's
    // entry); the generated play runs on `all`, so any id works
    let inventory = json!({ "all": { "hosts": { host_id: host_vars } } });
    write_private(
        &dir.path("inventory.json"),
        inventory.to_string().as_bytes(),
    )
    .map_err(io_error("inventory"))?;
    write_private(&dir.path("limit"), format!("{host_id}\n").as_bytes())
        .map_err(io_error("limit"))?;

    let mut invocation = Invocation {
        inventory: None,
        playbook: dir.path("play.yml"),
        extra_vars: None,
        repository_playbook: false,
        vault_password: None,
    };
    if let Play::Playbook { path, vars } = play {
        if !vars.is_empty() {
            write_private(
                &dir.path("extra_vars.json"),
                Value::Object(vars).to_string().as_bytes(),
            )
            .map_err(io_error("extra vars"))?;
            invocation.extra_vars = Some(dir.path("extra_vars.json"));
        }
        invocation.playbook = path;
        invocation.repository_playbook = true;
        return Ok(invocation);
    }
    // The generated play stands in for a playbook of the content folder: its
    // `group_vars` / `host_vars` apply next to it
    if let Some(prepared) = prepared {
        for vars_dir in ["group_vars", "host_vars"] {
            let found = prepared.content.join(vars_dir);
            if found.is_dir() {
                std::os::unix::fs::symlink(&found, dir.path(vars_dir))
                    .map_err(io_error(vars_dir))?;
            }
        }
    }

    let mut play_body = json!({
        "name": "regent",
        "hosts": "all",
        "strategy": "regent",
        "gather_facts": true,
    });
    match play {
        Play::Roles { roles, vars } => {
            write_private(
                &dir.path("vars.json"),
                Value::Object(vars).to_string().as_bytes(),
            )
            .map_err(io_error("vars"))?;
            play_body["vars_files"] = json!([dir.path("vars.json").display().to_string()]);
            play_body["roles"] = Value::Array(roles);
        }
        Play::Task(task) => play_body["tasks"] = json!([task]),
        Play::Playbook { path: _, vars: _ } => unreachable!("returned above"),
    }
    let playbook = json!([play_body]);
    write_private(&dir.path("play.yml"), playbook.to_string().as_bytes())
        .map_err(io_error("playbook"))?;
    Ok(invocation)
}

fn signal_group(pgid: i32, signal: i32) {
    // SAFETY: killpg only sends a signal; a stale group id is harmless (ESRCH)
    unsafe {
        libc::killpg(pgid, signal);
    }
}

/// Kills the run's process group when the run ends, however it ends.
struct GroupGuard(Option<i32>);

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.0 {
            signal_group(pgid, libc::SIGKILL);
        }
    }
}

async fn execute(
    ctx: &mut RunContext<'_>,
    dir: &RunDir,
    settings: &AnsibleSettings,
    mode: Mode,
    invocation: &Invocation,
    redaction: &Redaction,
    live: Option<&LiveContext>,
) -> Result<ManagedHostStatus, RegentError> {
    let emit = |event| {
        if let Some(live) = live {
            live.emit(event);
        }
    };
    let playbook = program(settings, "ansible-playbook");
    let mut command = Command::new(&playbook);
    let mut shown = String::from("ansible-playbook");
    if let Some(inventory) = &invocation.inventory {
        command.arg("-i").arg(inventory);
        shown.push_str(&format!(" -i {}", inventory.display()));
    }
    command
        .arg("-i")
        .arg(dir.path("inventory.json"))
        .arg("--limit")
        .arg(format!("@{}", dir.path("limit").display()))
        .arg(&invocation.playbook)
        .arg("--diff");
    shown.push_str(" -i inventory.json --limit <host>");
    if let Some(extra_vars) = &invocation.extra_vars {
        command.arg("-e").arg(format!("@{}", extra_vars.display()));
    }
    if invocation.repository_playbook {
        shown.push_str(&format!(" {}", invocation.playbook.display()));
        if invocation.extra_vars.is_some() {
            shown.push_str(" -e @extra_vars.json");
        }
        command.env("ANSIBLE_STRATEGY", "regent");
    } else {
        shown.push_str(" play.yml");
    }
    shown.push_str(" --diff");
    if let Some(password) = &invocation.vault_password {
        command
            .arg("--vault-password-file")
            .arg(dir.path("vault-password"))
            .env("REGENT_VAULT_PASSWORD", password);
        shown.push_str(" --vault-password-file <script>");
    }
    if mode == Mode::Assess {
        command.arg("--check");
        shown.push_str(" --check");
    }
    command
        .current_dir(&dir.0)
        .env("ANSIBLE_CONFIG", dir.path("ansible.cfg"))
        .env("REGENT_CANCEL_FILE", dir.path("cancel"))
        .env("ANSIBLE_NOCOLOR", "1")
        .env("LC_ALL", "C.UTF-8")
        .env("ANSIBLE_FORCE_COLOR", "0")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);

    let exec_id = live.map(|live| live.next_exec_id()).unwrap_or(1);
    emit(LiveEvent::CommandStarted {
        exec_id,
        command: shown,
    });

    let mut child = command.spawn().map_err(|e| {
        RegentError::EngineUnavailable(format!("ansible: cannot run {}: {e}", playbook.display()))
    })?;
    let pgid = child.id().map(|pid| pid as i32);
    let _group = GroupGuard(pgid);
    let mut stdout = BufReader::new(child.stdout.take().expect("piped")).split(b'\n');
    let mut stderr = BufReader::new(child.stderr.take().expect("piped")).split(b'\n');
    let (mut stdout_open, mut stderr_open) = (true, true);

    let mut outcome = Outcome::default();
    let mut steps: HashMap<String, usize> = HashMap::new();
    let mut errors: Vec<String> = Vec::new();
    let mut exit: Option<std::process::ExitStatus> = None;
    let mut cancel_requested = false;
    let mut stopped_between_tasks = false;
    let mut interrupted = false;
    let mut lock_lost = false;
    let far = tokio::time::Instant::now() + std::time::Duration::from_secs(365 * 24 * 3600);
    let mut kill_at = far;
    let mut drain_until = far;
    let lock = &mut *ctx.lock;

    loop {
        if exit.is_some() && (!stdout_open && !stderr_open) {
            break;
        }
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled(), if !cancel_requested && exit.is_none() => {
                cancel_requested = true;
                if let Err(error) = write_private(&dir.path("cancel"), b"") {
                    warn!(%error, "Cannot ask ansible-playbook to stop between tasks");
                }
                emit(LiveEvent::Cancelled);
                kill_at = tokio::time::Instant::now() + settings.cancel_grace;
            }
            _ = lock.lost(), if !lock_lost && exit.is_none() => {
                lock_lost = true;
                warn!("Host lock lost: killing ansible-playbook");
                if let Some(pgid) = pgid {
                    signal_group(pgid, libc::SIGKILL);
                }
            }
            _ = tokio::time::sleep_until(kill_at), if exit.is_none() => {
                if let Some(pgid) = pgid {
                    if interrupted {
                        signal_group(pgid, libc::SIGKILL);
                    } else {
                        warn!("ansible-playbook did not stop in time: interrupting it");
                        signal_group(pgid, libc::SIGINT);
                    }
                }
                kill_at = if interrupted { far } else { tokio::time::Instant::now() + INTERRUPT_GRACE };
                interrupted = true;
            }
            _ = tokio::time::sleep_until(drain_until) => break,
            line = stdout.next_segment(), if stdout_open => match line {
                Ok(Some(bytes)) => {
                    let line = String::from_utf8_lossy(&bytes);
                    let line = line.trim_end_matches('\r');
                    match callback::parse_line(line) {
                        Some(Ok(Event::TaskStart { uuid, role, task, action: _ })) => {
                            let index = steps.len();
                            steps.entry(uuid).or_insert(index);
                            emit(LiveEvent::StepStarted {
                                index,
                                name: redaction.apply(&callback::step_name(role.as_deref(), &task)),
                            });
                        }
                        Some(Ok(Event::Result(result))) => {
                            let next = steps.len();
                            let index = *steps.entry(result.uuid.clone()).or_insert(next);
                            let step = Step::of(&result, mode, redaction, settings.diff_max_bytes);
                            outcome.add(&step);
                            emit(LiveEvent::StepFinished {
                                index,
                                status: step.status,
                                change: step.change.clone(),
                                outcome: step.outcome.clone(),
                            });
                        }
                        Some(Ok(Event::NoHosts)) => outcome.no_hosts = true,
                        Some(Ok(Event::Cancelled)) => stopped_between_tasks = true,
                        Some(Ok(Event::Stats { hosts: _ })) => {}
                        Some(Err(error)) => warn!(%error, "Unreadable event of the Ansible callback"),
                        None => emit(LiveEvent::Output {
                            exec_id,
                            stream: OutputStream::Stdout,
                            line: redaction.apply(line),
                        }),
                    }
                }
                _ => stdout_open = false,
            },
            line = stderr.next_segment(), if stderr_open => match line {
                Ok(Some(bytes)) => {
                    let line = redaction.apply(String::from_utf8_lossy(&bytes).trim_end_matches('\r'));
                    if !line.trim().is_empty() {
                        errors.push(line.clone());
                        if errors.len() > 40 {
                            errors.remove(0);
                        }
                    }
                    emit(LiveEvent::Output {
                        exec_id,
                        stream: OutputStream::Stderr,
                        line,
                    });
                }
                _ => stderr_open = false,
            },
            status = child.wait(), if exit.is_none() => {
                exit = Some(status.map_err(|e| RegentError::FailureToRunCommand(format!("ansible-playbook: {e}")))?);
                drain_until = tokio::time::Instant::now() + DRAIN;
            }
        }
    }
    let status = match exit {
        Some(status) => status,
        None => child
            .wait()
            .await
            .map_err(|e| RegentError::FailureToRunCommand(format!("ansible-playbook: {e}")))?,
    };
    emit(LiveEvent::CommandFinished {
        exec_id,
        return_code: status.code().map(i64::from),
    });

    if lock_lost {
        return Err(RegentError::HostLockUnavailable(
            "host lock lost during the run: ansible-playbook was killed".to_string(),
        ));
    }
    if interrupted || stopped_between_tasks {
        return Ok(outcome.cancelled());
    }
    if outcome.no_hosts {
        return Err(RegentError::InternalLogicError(
            "ansible-playbook matched no host".to_string(),
        ));
    }
    // A failure Ansible reported without any failed task (syntax error, role
    // not found…)
    if !status.success() && !outcome.has_failures() {
        return Err(RegentError::FailureToRunCommand(format!(
            "ansible-playbook exited with {status}: {}",
            errors.join("\n")
        )));
    }
    outcome.finish(mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known_hosts_lines(script: &str, offered_fingerprint: &str) -> String {
        static RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("regent-known-hosts-{}-{n}", std::process::id()));
        std::fs::write(&path, script).unwrap();
        let output = std::process::Command::new("/bin/sh")
            .arg(&path)
            .args([
                "[web-01]:2222",
                "ssh-ed25519",
                "AAAAC3Nza",
                offered_fingerprint,
            ])
            .output()
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    #[test]
    fn known_hosts_command_prints_accepted_keys_only() {
        let accepted = [
            " SHA256:abc+/DEF0123= ".to_string(),
            "SHA256:xyz'; touch /tmp/pwned; '".to_string(),
            "MD5:aa:bb".to_string(),
        ];
        let script = known_hosts_command(&accepted).unwrap();
        assert!(!script.contains("touch"));
        assert!(!script.contains("MD5"));
        assert_eq!(
            known_hosts_lines(&script, "SHA256:abc+/DEF0123="),
            "[web-01]:2222 ssh-ed25519 AAAAC3Nza\n"
        );
        assert_eq!(known_hosts_lines(&script, "SHA256:other"), "");
        assert!(known_hosts_command(&["MD5:aa:bb".to_string()]).is_none());
    }

    #[test]
    fn parses_core_versions() {
        let (version, numbers) =
            parse_version("ansible-playbook [core 2.19.2]\n  config file = None\n").unwrap();
        assert_eq!(version, "2.19.2");
        assert_eq!(numbers, (2, 19));
        assert_eq!(
            parse_version("ansible-playbook [core 2.20.0rc1]")
                .unwrap()
                .1,
            (2, 20)
        );
        assert!(parse_version("ansible-playbook 2.9.27").is_none());
    }
}
