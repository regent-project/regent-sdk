#![cfg(unix)]
//! Applies with the answer pool: same result, same live view and same host
//! afterwards as without it. The stand-ins keep their state in files.

mod common;
#[path = "common/pooled.rs"]
mod pooled;

use std::path::Path;
use std::time::Duration;

use pooled::{Bench, attribute, bench, state};
use regent_sdk::hosts::pool::AnswerPoolSettings;
use regent_sdk::task::Mode;

/// Installing `web` also creates its service, its user and its configuration,
/// as a real package does.
const TOOLS: [(&str, &str); 6] = [
    (
        "apt-get",
        "for word; do package=$word; done\n\
         case \"$*\" in *install*) ;; *) exit 0 ;; esac\n\
         touch {dir}/host/package-$package\n\
         [ $package = web ] || exit 0\n\
         touch {dir}/host/active-web {dir}/host/enabled-web {dir}/host/user-www\n\
         echo 'port 80' > {dir}/host/web.conf",
    ),
    ("dpkg", "[ -e {dir}/host/package-$2 ]"),
    (
        "dpkg-query",
        "for word; do package=$word; done; [ -e {dir}/host/package-$package ] && printf 'ii \\n'",
    ),
    (
        "systemctl",
        "case $1 in\n\
         is-active) [ -e {dir}/host/active-$2 ] && echo active || { echo inactive; exit 3; } ;;\n\
         is-enabled) [ -e {dir}/host/enabled-$2 ] && echo enabled || { echo disabled; exit 1; } ;;\n\
         start) touch {dir}/host/active-$2 ;;\n\
         enable) touch {dir}/host/enabled-$2 ;;\n\
         restart) echo $2 >> {dir}/host/restarts ;;\n\
         esac",
    ),
    ("id", "[ -e {dir}/host/user-$1 ] && echo 'uid=1000'"),
    (
        "getent",
        "[ -e {dir}/host/user-$2 ] && echo \"$2:x:1000:50::/home/$2:/bin/sh\"",
    ),
];

fn package(name: &str) -> String {
    attribute(
        "None",
        &format!("!Apt {{ Package: {name}, State: Present }}"),
    )
}

fn service(name: &str) -> String {
    attribute(
        "None",
        &format!("!Service {{ Name: {name}, State: Started, Enabled: true }}"),
    )
}

fn line(text: &str) -> String {
    attribute(
        "None",
        &format!(
            "!LineInFile {{ FilePath: '{{{{ dir }}}}/host/web.conf', Line: !Raw '{text}', State: !Present {{ Create: true }} }}"
        ),
    )
}

const USER: &str = "!User { Name: www, State: !Present { Details: { Shell: /bin/sh } } }";

fn fresh(bench: &Bench, packages: &[&str]) {
    let host = bench.directory.join("host");
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir(&host).unwrap();
    for package in packages {
        std::fs::write(host.join(format!("package-{package}")), "").unwrap();
    }
}

fn files(directory: &Path) -> Vec<(String, String)> {
    let mut files: Vec<_> = std::fs::read_dir(directory.join("host"))
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            (name, std::fs::read_to_string(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// Applied with and without the pool, each on a fresh host: what both say, and
/// the command lines of the one with the pool.
async fn apply(name: &str, attributes: &str, packages: &[&str]) -> (String, Vec<String>) {
    let mut bench = bench(name, &TOOLS).await;
    let state = state(&format!("Attributes:\n{attributes}"));
    fresh(&bench, packages);
    let (alone, alone_live, alone_lines) = bench.run(Mode::Apply, &state, None).await;
    let alone_host = files(&bench.directory);
    fresh(&bench, packages);
    let (pooled, pooled_live, pooled_lines) = bench
        .run(Mode::Apply, &state, Some(AnswerPoolSettings::default()))
        .await;
    assert_eq!(without_dates(&pooled), without_dates(&alone));
    assert_eq!(
        without_durations(pooled_live),
        without_durations(alone_live)
    );
    assert_eq!(files(&bench.directory), alone_host);
    assert!(pooled_lines.len() <= alone_lines.len(), "{pooled_lines:?}");
    (pooled, pooled_lines)
}

fn without_dates(result: &str) -> &str {
    result.split("remediation_history").next().unwrap()
}

/// A probe's output says how long it took.
fn without_durations(mut events: Vec<String>) -> Vec<String> {
    events.retain(|event| !event.contains("regent-probe 0 "));
    events
}

fn changes(result: &str) -> usize {
    result.matches("Change {").count()
}

#[tokio::test]
async fn what_a_remediation_brings_is_seen() {
    let attributes = [
        package("web"),
        service("web"),
        attribute("None", USER),
        line("port 80"),
    ]
    .concat();
    let (result, _) = apply("brings", &attributes, &[]).await;
    assert_eq!(changes(&result), 1, "{result}");
}

#[tokio::test]
async fn what_a_check_of_the_user_writes_is_seen() {
    let write = "echo 'port 80' > {{ dir }}/host/web.conf";
    for check in [
        format!("!CommandCheck {{ Cmd: \"{write}\" }}"),
        format!("!ProbeCheck {{ AllOf: [!Command {{ Cmd: \"{write}\" }}] }}"),
    ] {
        let attributes = [package("other"), attribute("None", &check), line("port 80")].concat();
        let (result, lines) = apply("check", &attributes, &["other"]).await;
        assert_eq!(changes(&result), 0, "{result}");
        // One script before the check, one after
        assert_eq!(lines.len(), 3, "{lines:?}");
    }
}

#[tokio::test]
async fn what_came_while_waiting_is_seen() {
    let mut bench = bench("waiting", &TOOLS).await;
    fresh(&bench, &[]);
    let attributes = format!(
        "{}    Retries: 30\n    Delay: 100ms\n{}",
        service("web"),
        line("port 80")
    );
    let state = state(&format!("Attributes:\n{attributes}"));
    let host = bench.directory.join("host");
    let ((result, _, _), ()) = tokio::join!(
        bench.run(Mode::Apply, &state, Some(AnswerPoolSettings::default())),
        async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            std::fs::write(host.join("web.conf"), "port 80\n").unwrap();
            std::fs::write(host.join("enabled-web"), "").unwrap();
            std::fs::write(host.join("active-web"), "").unwrap();
        }
    );
    assert_eq!(changes(&result), 0, "{result}");
}

#[tokio::test]
async fn a_compliant_host_takes_one_script() {
    let attributes: String = (0..30).map(|n| package(&format!("p{n}"))).collect();
    let names: Vec<String> = (0..30).map(|n| format!("p{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let (result, lines) = apply("compliant", &attributes, &names).await;
    assert_eq!(changes(&result), 0, "{result}");
    assert_eq!(lines.len(), 1, "{lines:?}");
}

#[tokio::test]
async fn a_bare_host_gives_the_same_result() {
    let attributes = [
        &(0..8)
            .map(|n| package(&format!("p{n}")))
            .collect::<String>(),
        &service("a"),
        &line("one"),
        &line("two"),
        &service("b"),
    ]
    .map(String::as_str)
    .concat();
    let (result, _) = apply("bare", &attributes, &["p2", "p3", "p4", "p5", "p6"]).await;
    assert!(result.starts_with("Ok"), "{result}");
    assert!(changes(&result) >= 7, "{result}");
}

#[tokio::test]
async fn a_changed_file_restarts_its_service() {
    let attributes = format!(
        "  - Name: conf\n{}{}",
        line("port 81").replacen("  - Become", "    Become", 1),
        attribute(
            "None",
            "!Service { Name: web, State: Started, Enabled: true, RestartOn: [conf] }"
        )
    );
    let (result, _) = apply("restart", &format!("{}{attributes}", package("web")), &[]).await;
    assert!(result.contains("Restart service web"), "{result}");
}
