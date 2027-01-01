#![cfg(unix)]
//! Assessments with the answer pool, over SSH, against stand-ins of the host's
//! tools: same verdicts, errors and live view as without it, and nothing sent
//! to the host beyond the pool's scripts.

mod common;
#[path = "common/pooled.rs"]
mod pooled;

use std::path::Path;
use std::time::{Duration, Instant};

use pooled::{attribute, bench, state};
use regent_sdk::hosts::pool::AnswerPoolSettings;
use regent_sdk::task::Mode;
use regent_sdk::{CancellationToken, DesiredState, ManagedHostBuilder};

const TOOLS: [(&str, &str); 12] = [
    ("apt-get", "exit 0"),
    ("dpkg", "[ \"$2\" = nginx ]"),
    (
        "dpkg-query",
        "case $3 in nginx) printf 'ii \\n' ;; purged) printf 'rc \\n' ;; *) echo 'no packages found' >&2; exit 1 ;; esac",
    ),
    ("dnf", "exit 0"),
    ("yum", "exit 0"),
    (
        "rpm",
        "case \"$*\" in '-q nginx' | '-q --whatprovides webserver') exit 0 ;; '-qa php*') echo php ;; *) exit 1 ;; esac",
    ),
    ("pacman", "[ \"$3\" = nginx ]"),
    (
        "systemctl",
        "case \"$1 $2\" in\n\
         'is-active nginx') echo active ;;\n\
         'is-enabled nginx') echo enabled ;;\n\
         'is-active missing' | 'is-enabled missing') echo unknown; exit 4 ;;\n\
         'is-active odd') echo odd >&2; exit 9 ;;\n\
         *' stuck') exec sleep 30 ;;\n\
         is-active*) echo inactive; exit 3 ;;\n\
         *) echo disabled; exit 1 ;;\n\
         esac",
    ),
    (
        "id",
        "case \"$*\" in\n\
         alice | broken) echo 'uid=1000' ;;\n\
         '-gn alice') echo staff ;;\n\
         '-Gn alice') echo 'staff ops adm' ;;\n\
         *) echo 'no such user' >&2; exit 1 ;;\n\
         esac",
    ),
    (
        "getent",
        "case \"$*\" in\n\
         'passwd alice') echo 'alice:x:1000:50:Alice:/home/alice:/bin/bash' ;;\n\
         'group ops') echo 'ops:x:1100:alice,bob' ;;\n\
         'group broken') echo odd ;;\n\
         *) exit 2 ;;\n\
         esac",
    ),
    (
        "cat",
        "[ \"$1\" = /etc/hostname ] && exec echo web-01; exec /bin/cat \"$@\"",
    ),
    (
        "sudo",
        "[ \"$1\" = -S ] && shift; [ \"$1\" = -p ] && shift 2; exec \"$@\"",
    ),
];

const DETAILS: [&str; 76] = [
    "!Apt { Package: nginx, State: Present }",
    "!Apt { Package: nginx, State: Absent }",
    "!Apt { Package: purged, State: Present }",
    "!Apt { Package: other, State: Present }",
    "!Apt { Package: other, State: Absent }",
    "!YumDnf { Package: nginx, State: Present }",
    "!YumDnf { Package: nginx, State: Absent }",
    "!YumDnf { Package: webserver, State: Present }",
    "!YumDnf { Package: webserver, State: Absent }",
    "!YumDnf { Package: other, State: Present }",
    "!YumDnf { Package: 'php*', State: Present }",
    "!YumDnf { Package: 'ruby*', State: Absent }",
    "!YumDnf SystemUpToDate",
    "!Pacman { Package: nginx, State: Present }",
    "!Pacman { Package: nginx, State: Absent }",
    "!Pacman { Package: other, State: Present }",
    "!Pacman { Package: other, State: Absent }",
    "!Pacman SystemUpgrade",
    "!Service { Name: nginx, State: Started, Enabled: true }",
    "!Service { Name: nginx, State: Stopped, Enabled: false }",
    "!Service { Name: nginx, Enabled: true }",
    "!Service { Name: cups, State: Started, Enabled: true }",
    "!Service { Name: cups, State: Stopped, Enabled: false }",
    "!Service { Name: missing, State: Started, Enabled: true }",
    "!Service { Name: missing, Enabled: true }",
    "!Service { Name: odd, State: Started, Enabled: true }",
    "!Template { Template: !InLine \"# it's a header\\nport 22\\n-dash\\nport 23\\nlast\", Destination: '{{ dir }}/conf' }",
    "!Template { Template: !InLine other, Destination: '{{ dir }}/conf' }",
    "!Template { Template: !InLine other, Destination: '{{ dir }}/none' }",
    "!Template { Template: !InLine other, Destination: /dev/zero }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'port 22', State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'port', State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw \"# it's a header\", State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw '-dash', State: !Absent {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'nothing', State: !Absent {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertAfter '^port' } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertAfter '^port', Firstmatch: true } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertAfter nowhere } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertAfter BOF } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertAfter '' } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertBefore '^port' } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertBefore EOF } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'new', State: !Present { Position: !InsertBefore BOF } }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Regexp '^port', State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Regexp '^port', State: !Absent {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Regexp nowhere, State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !SearchString last, State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !SearchString las, State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !SearchString las, State: !Absent {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !RegexpWithBackrefs { Regexp: '^port (.*)', ContentToInsert: 'Port \\1' }, State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/conf', Line: !RegexpWithBackrefs { Regexp: '^port (.*)', ContentToInsert: 'Port \\1' }, State: !Absent {} }",
    "!LineInFile { FilePath: '{{ dir }}/none', Line: !Raw 'new', State: !Present { Create: true } }",
    "!LineInFile { FilePath: '{{ dir }}/none', Line: !Raw 'new', State: !Present {} }",
    "!LineInFile { FilePath: '{{ dir }}/none', Line: !Raw 'new', State: !Absent {} }",
    "!LineInFile { FilePath: '{{ dir }}/none', Line: !Raw 'new', State: !Absent { FileMustExistAnyway: true } }",
    "!User { Name: alice, State: !Present { Details: { Uid: 1000, Group: staff, Groups: [ops], Append: true, Shell: /bin/bash, Home: /home/alice, Comment: Alice } } }",
    "!User { Name: alice, State: !Present { Details: { Uid: 1, Group: users, Groups: [ops, www], Append: true, Shell: /bin/sh, Home: /srv, Comment: Other } } }",
    "!User { Name: alice, State: !Present { Details: { Groups: [adm, ops], Append: false } } }",
    "!User { Name: alice, State: !Present { Details: { Groups: [ops], Append: false } } }",
    "!User { Name: alice, State: !Present { Details: { Group: staff } } }",
    "!User { Name: alice, State: !Present { Details: { Shell: /bin/bash } } }",
    "!User { Name: alice, State: !Present { Details: { Password: \"$6$hash\" } } }",
    "!User { Name: nobody-here, State: !Present { Details: { Uid: 1000, Group: staff, Groups: [ops], Append: true, Shell: /bin/bash, Home: /home/alice, Comment: Alice } } }",
    "!User { Name: broken, State: !Present { Details: { Shell: /bin/bash } } }",
    "!User { Name: alice, State: !Absent { remove_home: true } }",
    "!User { Name: nobody-here, State: !Absent { remove_home: true } }",
    "!Group { Name: ops, State: !Present {} }",
    "!Group { Name: ops, State: !Present { Gid: 1100, Members: [alice, bob] } }",
    "!Group { Name: ops, State: !Present { Gid: 1 } }",
    "!Group { Name: ops, State: !Present { Members: [alice, carol] } }",
    "!Group { Name: ops, State: !Absent }",
    "!Group { Name: none, State: !Present {} }",
    "!Group { Name: none, State: !Absent }",
    "!Group { Name: broken, State: !Present {} }",
    "!Hostname { Name: web-01 }",
    "!Hostname { Name: web-02 }",
];

#[tokio::test]
async fn an_adapted_attribute_sends_nothing_beyond_its_list() {
    nothing_beyond_the_lists("None").await;
}

#[tokio::test]
async fn an_adapted_attribute_sends_nothing_beyond_its_list_with_sudo() {
    nothing_beyond_the_lists("Sudo").await;
}

async fn nothing_beyond_the_lists(r#become: &str) {
    let mut bench = bench(&format!("each-{become}", become = r#become), &TOOLS).await;
    for detail in DETAILS {
        let state = state(&format!("Attributes:\n{}", attribute(r#become, detail)));
        let (alone, alone_live, alone_lines) = bench.run(Mode::Assess, &state, None).await;
        let (pooled, pooled_live, pooled_lines) = bench
            .run(Mode::Assess, &state, Some(AnswerPoolSettings::default()))
            .await;
        assert_eq!(pooled, alone, "{detail}");
        assert_eq!(pooled_live, alone_live, "{detail}");
        assert!(!alone_lines.is_empty(), "{detail}");
        let others: Vec<&String> = pooled_lines
            .iter()
            .filter(|line| !line.contains("sh -s"))
            .collect();
        assert!(others.is_empty(), "{detail}: {others:?}");
    }
}

#[tokio::test]
async fn a_whole_state_takes_one_script_per_become() {
    let mut bench = bench("whole", &TOOLS).await;
    let attributes: String = DETAILS
        .iter()
        // Each of these ends the assessment with an error
        .filter(|detail| !detail.contains("none', Line: !Raw 'new', State: !Present {}"))
        .filter(|detail| !detail.contains("FileMustExistAnyway"))
        .filter(|detail| !detail.contains("Name: broken"))
        .enumerate()
        .map(|(index, detail)| attribute(["None", "Sudo"][index % 2], detail))
        .collect();
    let state = state(&format!("Attributes:\n{attributes}"));
    let (alone, alone_live, _) = bench.run(Mode::Assess, &state, None).await;
    assert!(alone.starts_with("Ok"), "{alone}");
    let (pooled, pooled_live, lines) = bench
        .run(Mode::Assess, &state, Some(AnswerPoolSettings::default()))
        .await;
    assert_eq!(pooled, alone);
    assert_eq!(pooled_live, alone_live);
    assert_eq!(lines.len(), 2, "{lines:?}");
}

#[tokio::test]
async fn retries_read_the_host() {
    let mut bench = bench("retries", &TOOLS).await;
    let conf = bench.directory.join("conf");
    let state = state(&format!(
        "Attributes:\n{}    Retries: 20\n    Delay: 100ms\n",
        attribute(
            "None",
            "!LineInFile { FilePath: '{{ dir }}/conf', Line: !Raw 'late', State: !Present {} }"
        )
    ));
    let write = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        append(&conf, "late\n");
    };
    let ((result, _, _), ()) = tokio::join!(
        bench.run(Mode::Assess, &state, Some(AnswerPoolSettings::default())),
        write
    );
    assert!(result.contains("state: Compliant"), "{result}");
}

fn append(file: &Path, text: &str) {
    let content = std::fs::read_to_string(file).unwrap() + text;
    std::fs::write(file, content).unwrap();
}

fn stuck() -> DesiredState {
    state(&format!(
        "Attributes:\n{}{}    Timeout: 300ms\n",
        attribute("None", DETAILS[0]),
        attribute(
            "None",
            "!Service { Name: stuck, State: Started, Enabled: true }"
        ),
    ))
}

#[tokio::test]
async fn a_stuck_command_fails_its_own_attribute() {
    let mut bench = bench("stuck", &TOOLS).await;
    let (alone, alone_live, _) = bench.run(Mode::Assess, &stuck(), None).await;
    assert!(alone.contains("TimeOutReached"), "{alone}");
    let settings = AnswerPoolSettings {
        silence_timeout: Duration::from_millis(300),
        ..AnswerPoolSettings::default()
    };
    let (pooled, pooled_live, _) = bench.run(Mode::Assess, &stuck(), Some(settings)).await;
    assert_eq!(pooled, alone);
    assert_eq!(pooled_live, alone_live);
}

#[tokio::test]
async fn cancelling_does_not_wait_for_the_pool() {
    let mut bench = bench("cancel", &TOOLS).await;
    bench
        .host
        .set_answer_pool(Some(AnswerPoolSettings::default()));
    let cancel = CancellationToken::new();
    let started = Instant::now();
    let desired_state = stuck();
    let (result, ()) = tokio::join!(
        bench
            .host
            .assess_compliance_cancellable(&desired_state, false, &cancel),
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            cancel.cancel();
        }
    );
    assert!(result.unwrap().is_cancelled());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn settings_in_the_inventory() {
    let host =
        |pool: &str| ManagedHostBuilder::from_raw_yaml(&format!("Id: h1\nEndpoint: h1\n{pool}"));
    let default = host("").unwrap();
    assert_eq!(default.answer_pool(), Some(&AnswerPoolSettings::default()));
    assert!(
        !serde_json::to_string(&default)
            .unwrap()
            .contains("AnswerPool")
    );
    let off = serde_json::to_string(&host("AnswerPool: null").unwrap()).unwrap();
    let off = ManagedHostBuilder::from_raw_json(&off).unwrap();
    assert_eq!(off.answer_pool(), None);
    assert_eq!(
        host("AnswerPool: {}").unwrap().answer_pool(),
        Some(&AnswerPoolSettings::default())
    );
    let set = host("AnswerPool: { CommandsPerScript: 50, SilenceTimeout: 1m }").unwrap();
    let json = serde_json::to_string(&set).unwrap();
    let read = ManagedHostBuilder::from_raw_json(&json).unwrap();
    let settings = read.answer_pool().unwrap();
    assert_eq!(settings.commands_per_script.get(), 50);
    assert_eq!(settings.silence_timeout, Duration::from_secs(60));
    assert!(host("AnswerPool: { CommandsPerScript: 0 }").is_err());
}
