//! A host whose tools are stand-ins, assessed or applied with and without the
//! answer pool.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use regent_sdk::hosts::live::LiveSink;
use regent_sdk::hosts::pool::AnswerPoolSettings;
use regent_sdk::hosts::transports::Handler;
use regent_sdk::task::Mode;
use regent_sdk::{DesiredState, ManagedHost};

use crate::common::{Shell, ssh_with_path};

pub struct Bench {
    pub host: ManagedHost,
    pub shell: Shell,
    pub directory: PathBuf,
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// `{dir}` in a tool stands for the bench's directory.
pub async fn bench(name: &str, stand_ins: &[(&str, &str)]) -> Bench {
    let directory =
        std::env::temp_dir().join(format!("regent-pooled-{name}-{}", std::process::id()));
    let tools = directory.join("bin");
    std::fs::create_dir_all(&tools).unwrap();
    for (tool, body) in stand_ins {
        let body = body.replace("{dir}", directory.to_str().unwrap());
        let file = tools.join(tool);
        std::fs::write(&file, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(
        directory.join("conf"),
        "# it's a header\nport 22\n-dash\nport 23\nlast\n",
    )
    .unwrap();
    let (transport, shell) = ssh_with_path(Some(tools.to_str().unwrap().to_string())).await;
    let vars = [("dir".to_string(), directory.to_str().unwrap().to_string())];
    let mut host = ManagedHost::new(
        "h1".to_string(),
        "test",
        Handler::Ssh2(transport),
        Some(vars.into_iter().collect()),
        None,
        None,
    );
    host.set_host_lock(None);
    Bench {
        host,
        shell,
        directory,
    }
}

pub fn state(attributes: &str) -> DesiredState {
    DesiredState::from_raw_yaml(attributes).unwrap()
}

pub fn attribute(r#become: &str, detail: &str) -> String {
    format!("  - Become: !{become}\n    Detail: {detail}\n", become = r#become)
}

impl Bench {
    /// Its result, its live view, and what the host was asked to run.
    pub async fn run(
        &mut self,
        mode: Mode,
        state: &DesiredState,
        pool: Option<AnswerPoolSettings>,
    ) -> (String, Vec<String>, Vec<String>) {
        self.host.set_answer_pool(pool);
        let (sink, mut updates) = LiveSink::channel(10_000);
        self.host.enable_live(Some(sink));
        self.shell.lines.lock().unwrap().clear();
        let result = match mode {
            Mode::Assess => self.host.assess_compliance(state, false).await,
            Mode::Apply => self.host.apply_desired_state(state).await,
        };
        let mut events = Vec::new();
        while let Ok(update) = updates.try_recv() {
            events.push(format!("{:?}", update.event));
        }
        let lines = self.shell.lines.lock().unwrap().clone();
        (format!("{result:?}"), events, lines)
    }
}
