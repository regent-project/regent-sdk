#![cfg(unix)]
//! `sudo` with a password over SSH, against a stand-in `sudo`: the password is
//! only on the standard input, the command never sees it, and what `sudo`
//! prints first is not taken for the command's output.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use common::{Shell, ssh_with_path};
use regent_sdk::hosts::pool::{AnswerPool, AnswerPoolSettings, PoolCommand};
use regent_sdk::hosts::privilege::Become;
use regent_sdk::hosts::transports::Transport;
use regent_sdk::hosts::transports::ssh2::Ssh2Transport;

/// The password of `common`'s user.
const PASSWORD: &str = "password";

/// `sudo` reads its password byte by byte, up to the end of the line.
const BY_LINE: &str = "IFS= read -r given || { echo 'no password was provided' >&2; exit 1; }";
/// `sudo-rs` takes all there is to read, and an empty input is a wrong password.
const BY_BLOCK: &str = "given=$(dd bs=4096 count=1 2>/dev/null)";

/// A `sudo -S` expecting `password`; `None`: it needs no password.
async fn host(name: &str, password: Option<&str>, read: &str) -> (Ssh2Transport, Shell) {
    let directory = std::env::temp_dir().join(format!("regent-sudo-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let asks = password.map_or(String::new(), |password| {
        format!(
            "for try in 1 2 3; do\n\
             printf '%s' \"$prompt\" >&2\n\
             {read}\n\
             [ \"$given\" = '{password}' ] && break\n\
             [ $try = 3 ] && {{ echo '3 incorrect password attempts' >&2; exit 1; }}\n\
             done\n"
        )
    });
    let sudo = directory.join("sudo");
    std::fs::write(
        &sudo,
        format!("#!/bin/sh\n[ \"$1\" = -S ] || exit 9\nshift\nprompt='password: '\n[ \"$1\" = -p ] && {{ prompt=$2; shift 2; }}\necho 'usual lecture' >&2\n{asks}exec \"$@\"\n"),
    )
    .unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
    ssh_with_path(Some(directory.to_str().unwrap().to_string())).await
}

async fn works(name: &str, password: Option<&str>, read: &str) {
    let (mut transport, shell) = host(name, password, read).await;
    let texts = [
        "echo out; echo err >&2; exit 3",
        "cat",
        "printf 'no newline'",
    ];
    let pool = AnswerPool::fill(
        &mut transport,
        texts
            .iter()
            .map(|text| PoolCommand::new(*text, &Become::Sudo))
            .collect(),
        &AnswerPoolSettings::default(),
    )
    .await;
    for (text, expected) in texts
        .iter()
        .zip([(3, "out\nerr\n"), (0, ""), (0, "no newline")])
    {
        let mut seen = Vec::new();
        let alone = transport
            .run_command_observed(text, &Become::Sudo, &mut |_, bytes| {
                seen.extend_from_slice(bytes)
            })
            .await
            .unwrap();
        assert_eq!((alone.return_code, alone.stdout.as_str()), expected);
        assert_eq!(seen, expected.1.as_bytes());
        let answer = pool.get(text, &Become::Sudo).unwrap();
        assert_eq!((answer.return_code, answer.stdout.as_str()), expected);
    }
    let lines = shell.lines.lock().unwrap();
    assert_eq!(lines.len(), 1 + texts.len());
    assert!(lines.iter().all(|line| !line.contains(PASSWORD)));
}

#[tokio::test]
async fn sudo_asking_for_the_password() {
    works("asks", Some(PASSWORD), BY_LINE).await;
    works("asks-block", Some(PASSWORD), BY_BLOCK).await;
}

#[tokio::test]
async fn sudo_needing_no_password() {
    works("open", None, BY_LINE).await;
}

#[tokio::test]
async fn a_wrong_password_is_reported_at_once() {
    for (name, read, reason) in [
        ("wrong", BY_LINE, "no password was provided"),
        ("wrong-block", BY_BLOCK, "3 incorrect password attempts"),
    ] {
        let (mut transport, _) = host(name, Some("another"), read).await;
        let result = transport.run_command("id", &Become::Sudo).await.unwrap();
        assert_eq!(result.return_code, 1);
        assert!(result.stdout.contains(reason), "{}", result.stdout);
        let settings = AnswerPoolSettings::default();
        let fill = AnswerPool::fill(
            &mut transport,
            vec![PoolCommand::new("id", &Become::Sudo)],
            &settings,
        );
        let pool = tokio::time::timeout(Duration::from_secs(5), fill)
            .await
            .expect("sudo waits for another password");
        assert!(pool.is_empty());
    }
}
