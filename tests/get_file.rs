#![cfg(unix)]
//! Files read from a host over SSH, with the real `scp`.

mod common;

use std::time::Duration;

use common::ssh_with_path;
use regent_sdk::RegentError;
use regent_sdk::hosts::transports::Transport;

#[tokio::test]
async fn a_file_is_read_whole() {
    let file = std::env::temp_dir().join(format!("regent-get-file-{}", std::process::id()));
    let (mut transport, _) = ssh_with_path(None).await;
    for size in [0, 1, 286, 644, 645, 200_000] {
        let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        std::fs::write(&file, &content).unwrap();
        let read = tokio::time::timeout(Duration::from_secs(10), transport.get_file(file.clone()))
            .await
            .unwrap_or_else(|_| panic!("{size} bytes: no answer"))
            .unwrap();
        assert!(read == content, "{size} bytes: {} read", read.len());
    }
    std::fs::remove_file(&file).unwrap();
    let missing = transport.get_file(file).await;
    assert!(matches!(missing, Err(RegentError::FailedToGetFile(_))));
}
