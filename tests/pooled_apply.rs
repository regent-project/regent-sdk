#![cfg(unix)]
//! Applies with the answer pool: same result, same live view and same host
//! afterwards as without it. The stand-ins keep their state in files.

mod common;
#[path = "common/pooled.rs"]
mod pooled;

use std::path::Path;
use std::time::Duration;

use pooled::{Bench, attribute, bench, state};
use regent_sdk::CancellationToken;
use regent_sdk::hosts::pool::AnswerPoolSettings;
use regent_sdk::task::Mode;

/// Installing `web` also creates its service, its user and its configuration,
/// as a real package does; removing it, or starting `a`, changes them too.
const TOOLS: [(&str, &str); 15] = [
    (
        "apt-get",
        "for word; do package=$word; done\n\
         case \"$*\" in\n\
         *install*) touch {dir}/host/package-$package\n\
           [ $package = web ] || exit 0\n\
           touch {dir}/host/active-web {dir}/host/enabled-web\n\
           echo /bin/sh > {dir}/host/user-www\n\
           echo 'port 80' > {dir}/host/web.conf ;;\n\
         *remove*) rm -f {dir}/host/package-$package\n\
           [ $package = web ] && rm -f {dir}/host/active-web {dir}/host/enabled-web {dir}/host/web.conf; exit 0 ;;\n\
         esac",
    ),
    ("dpkg", "[ -e {dir}/host/package-$2 ]"),
    (
        "dpkg-query",
        "for word; do package=$word; done; [ -e {dir}/host/package-$package ] && printf 'ii \\n'",
    ),
    (
        "systemctl",
        "[ $2 = stuck ] && exec sleep 30\n\
         case $1 in\n\
         is-active) [ -e {dir}/host/active-$2 ] && echo active || { echo inactive; exit 3; } ;;\n\
         is-enabled) [ -e {dir}/host/enabled-$2 ] && echo enabled || { echo disabled; exit 1; } ;;\n\
         start) touch {dir}/host/active-$2; [ $2 = a ] && echo 'port 81' >> {dir}/host/web.conf; exit 0 ;;\n\
         stop) rm -f {dir}/host/active-$2 ;;\n\
         enable) touch {dir}/host/enabled-$2 ;;\n\
         disable) rm -f {dir}/host/enabled-$2 ;;\n\
         restart | reload) echo $1 $2 >> {dir}/host/restarts ;;\n\
         esac",
    ),
    (
        "id",
        "for word; do user=$word; done\n\
         [ -e {dir}/host/user-$user ] || { echo 'no such user' >&2; exit 1; }\n\
         case $1 in\n\
         -gn) echo staff ;;\n\
         -Gn) printf staff; cd {dir}/host; for g in ops www; do [ -e member-$g-$user ] && printf ' %s' $g; done; echo ;;\n\
         *) echo 'uid=1000' ;;\n\
         esac",
    ),
    (
        "getent",
        "cd {dir}/host\n\
         case $1 in\n\
         passwd) [ -e user-$2 ] && echo \"$2:x:1000:50::/home/$2:$(cat user-$2)\" ;;\n\
         group) [ -e group-$2 ] || exit 2\n\
           members=; for user in www bob; do [ -e member-$2-$user ] && members=$members,$user; done\n\
           echo \"$2:x:1100:${members#,}\" ;;\n\
         esac",
    ),
    ("useradd", USERMOD),
    ("usermod", USERMOD),
    (
        "userdel",
        "for word; do user=$word; done; cd {dir}/host; rm -f user-$user member-*-$user",
    ),
    (
        "groupadd",
        "for word; do group=$word; done; touch {dir}/host/group-$group",
    ),
    ("groupdel", "cd {dir}/host; rm -f group-$1 member-$1-*"),
    ("gpasswd", "rm -f {dir}/host/member-$3-$2"),
    ("hostnamectl", "echo $2 > {dir}/host/hostname"),
    (
        "cat",
        "[ \"$1\" = /etc/hostname ] && exec /bin/cat {dir}/host/hostname; exec /bin/cat \"$@\"",
    ),
    (
        "sudo",
        "[ \"$1\" = -S ] && shift; [ \"$1\" = -p ] && shift 2; exec \"$@\"",
    ),
];

const USERMOD: &str = "cd {dir}/host; shell=; groups=; append=\n\
     while [ $# -gt 1 ]; do\n\
     case $1 in\n\
     -s) shell=$2; shift ;;\n\
     -aG) append=1; groups=$2; shift ;;\n\
     -G) groups=$2; [ $3 = -a ] && append=1; shift ;;\n\
     -[cdgpu]) shift ;;\n\
     esac; shift; done\n\
     [ -n \"$groups\" ] && [ -z \"$append\" ] && rm -f member-*-$1\n\
     [ -n \"$shell\" ] && echo $shell > user-$1\n\
     [ -e user-$1 ] || { [ ${0##*/} = useradd ] && echo /bin/sh > user-$1; } || exit 6\n\
     for group in $(echo $groups | tr , ' '); do touch member-$group-$1; done; exit 0";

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
    std::fs::write(host.join("hostname"), "web-01\n").unwrap();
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

async fn apply(name: &str, attributes: &str, packages: &[&str]) -> (String, Vec<String>) {
    compare(Mode::Apply, name, attributes, packages).await
}

/// Run with and without the pool, each on a fresh host: what both say, and
/// the command lines of the one with the pool.
async fn compare(
    mode: Mode,
    name: &str,
    attributes: &str,
    packages: &[&str],
) -> (String, Vec<String>) {
    let mut bench = bench(name, &TOOLS).await;
    let state = state(&format!("Attributes:\n{attributes}"));
    fresh(&bench, packages);
    let (alone, alone_live, alone_lines) = bench.run(mode, &state, None).await;
    let alone_host = files(&bench.directory);
    fresh(&bench, packages);
    let (pooled, pooled_live, pooled_lines) = bench
        .run(mode, &state, Some(AnswerPoolSettings::default()))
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
    events.iter().map(|event| without_times(event)).collect()
}

/// `failed in 12 ms`
fn without_times(text: &str) -> String {
    let mut words: Vec<&str> = text.split(' ').collect();
    for index in 1..words.len() {
        if words[index].starts_with("ms") {
            words[index - 1] = "…";
        }
    }
    words.join(" ")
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
        for mode in [Mode::Assess, Mode::Apply] {
            let (result, lines) = compare(mode, "check", &attributes, &["other"]).await;
            assert_eq!(changes(&result), 0, "{result}");
            // One script before the check, one after
            assert_eq!(lines.len(), 3, "{lines:?}");
        }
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

#[tokio::test]
async fn cancelling_does_not_wait_for_the_pool() {
    let mut bench = bench("cancel", &TOOLS).await;
    fresh(&bench, &[]);
    let before = files(&bench.directory);
    let state = state(&format!(
        "Attributes:\n{}{}",
        package("web"),
        service("stuck")
    ));
    bench
        .host
        .set_answer_pool(Some(AnswerPoolSettings::default()));
    let cancel = CancellationToken::new();
    let started = std::time::Instant::now();
    let (result, ()) = tokio::join!(
        bench.host.apply_desired_state_cancellable(&state, &cancel),
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            cancel.cancel();
        }
    );
    assert!(result.unwrap().is_cancelled());
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(files(&bench.directory), before);
}

/// The same numbers at every run, so that a failure can be replayed.
struct Draw(u64);

impl Draw {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % limit as u64) as usize
    }

    fn one_of<'a>(&mut self, choices: &[&'a str]) -> &'a str {
        choices[self.below(choices.len())]
    }

    fn detail(&mut self) -> String {
        let conf = "FilePath: '{{ dir }}/host/web.conf'";
        let presence = self.one_of(&["Present", "Present", "Absent"]);
        match self.below(9) {
            0 | 1 => format!(
                "!Apt {{ Package: {}, State: {presence} }}",
                self.one_of(&["web", "web", "p0", "p1"])
            ),
            2 => format!(
                "!Service {{ Name: {}, State: {}, Enabled: {} }}",
                self.one_of(&["web", "a"]),
                self.one_of(&["Started", "Started", "Stopped"]),
                self.one_of(&["true", "false"])
            ),
            3 => {
                let state = match presence {
                    "Present" => format!(
                        "!Present {{ Details: {{ Shell: {}, Groups: [{}], Append: {} }} }}",
                        self.one_of(&["/bin/sh", "/bin/bash"]),
                        self.one_of(&["ops", "www", "ops, www"]),
                        self.one_of(&["true", "false"])
                    ),
                    _ => "!Absent { remove_home: false }".to_string(),
                };
                format!(
                    "!User {{ Name: {}, State: {state} }}",
                    self.one_of(&["www", "bob"])
                )
            }
            4 => {
                let state = match presence {
                    "Present" => format!(
                        "!Present {{ Members: [{}] }}",
                        self.one_of(&["www", "bob", "www, bob"])
                    ),
                    _ => "!Absent".to_string(),
                };
                format!(
                    "!Group {{ Name: {}, State: {state} }}",
                    self.one_of(&["ops", "www"])
                )
            }
            5 => format!(
                "!Hostname {{ Name: {} }}",
                self.one_of(&["web-01", "web-02"])
            ),
            6 => format!(
                "!Template {{ Template: !InLine '{}', Destination: '{{{{ dir }}}}/host/web.conf' }}",
                self.one_of(&["port 80", "port 82"])
            ),
            7 => {
                let line = self.one_of(&["port 80", "port 81", "user www"]);
                let state = match presence {
                    "Present" => "!Present { Create: true }",
                    _ => "!Absent {}",
                };
                format!("!LineInFile {{ {conf}, Line: !Raw '{line}', State: {state} }}")
            }
            _ => {
                let writes = [
                    "true",
                    "false",
                    "echo 'port 81' > {{ dir }}/host/web.conf",
                    "rm -f {{ dir }}/host/active-web {{ dir }}/host/user-www",
                    "touch {{ dir }}/host/package-p0",
                ];
                format!("!CommandCheck {{ Cmd: \"{}\" }}", self.one_of(&writes))
            }
        }
    }

    fn attributes(&mut self) -> String {
        let mut attributes = String::new();
        for index in 0..3 + self.below(12) {
            let mut detail = self.detail();
            if detail.contains("State: Started") && index > 0 && self.below(2) == 0 {
                let after = self.below(index);
                detail = detail.replace(" }", &format!(", RestartOn: [n{after}] }}"));
            }
            let named = format!("  - Name: n{index}\n    Become");
            attributes += &attribute(self.one_of(&["None", "Sudo"]), &detail).replacen(
                "  - Become",
                &named,
                1,
            );
            if self.below(8) == 0 {
                attributes += "    Retries: 1\n    Delay: 10ms\n";
            }
        }
        attributes
    }
}

async fn random_states(mode: Mode, seeds: std::ops::Range<u64>) {
    let mut bench = bench(&format!("random-{mode:?}-{}", seeds.start), &TOOLS).await;
    for seed in seeds {
        let mut draw = Draw(seed);
        let packages: Vec<&str> = ["web", "p0", "p1"]
            .into_iter()
            .filter(|_| draw.below(2) == 0)
            .collect();
        let attributes = draw.attributes();
        let state = state(&format!("Attributes:\n{attributes}"));
        let mut seen = Vec::new();
        for pool in [None, Some(AnswerPoolSettings::default())] {
            fresh(&bench, &packages);
            let (result, live, _) = bench.run(mode, &state, pool).await;
            seen.push((
                without_times(without_dates(&result)),
                without_durations(live),
                files(&bench.directory),
            ));
        }
        let [alone, pooled] = &seen[..] else {
            unreachable!()
        };
        if pooled != alone {
            let first = pooled.1.iter().zip(&alone.1).find(|(a, b)| a != b);
            panic!(
                "seed {seed}, {packages:?}\n{attributes}\nfirst event to differ: {first:#?}\npooled: {}\n{:?}\nalone: {}\n{:?}",
                pooled.0, pooled.2, alone.0, alone.2
            );
        }
    }
}

#[tokio::test]
async fn random_states_assessed() {
    random_states(Mode::Assess, 0..10).await;
}

#[tokio::test]
async fn random_states_applied() {
    random_states(Mode::Apply, 1000..1010).await;
}

#[tokio::test]
async fn more_random_states_applied() {
    random_states(Mode::Apply, 2000..2010).await;
}

/// `REGENT_SEEDS=5000..5100 cargo test --test pooled_apply -- --ignored`
#[tokio::test]
#[ignore = "takes minutes"]
async fn many_random_states() {
    let seeds = std::env::var("REGENT_SEEDS").unwrap_or("5000..5050".to_string());
    let (first, last) = seeds.split_once("..").unwrap();
    let seeds = first.parse().unwrap()..last.parse().unwrap();
    random_states(Mode::Assess, seeds.clone()).await;
    random_states(Mode::Apply, seeds).await;
}
