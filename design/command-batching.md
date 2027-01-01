# regent-sdk: grouping the commands of an assessment

2026-12-31 · **approved by the user, 2027-01-01** (decisions: section 9) ·
implemented in regent-sdk 0.38.0 (section 10). Written against 0.37.1.

An assessment sends its commands to the host one at a time and waits for
each answer. On a distant host, most of the time is spent waiting. This
document proposes sending the read-only commands of many attributes
together.

## 1. The problem, measured

Drift detection benchmark (`benchmarks/PROTOCOL.md`; 53 attributes, a
compliant host, reg 0.16.1; run of 2026-12-31, medians of 2 runs, a first
look):

| Network round trip | 1 ms | 10 ms | 50 ms |
|---|---|---|---|
| Regent | 2.0 s | 4.5 s | 15.7 s |
| Ansible + Mitogen | 11.3 s | 13.0 s | 15.6 s |

Each extra ms of round trip costs Regent about 0.28 s: some 280 round trips
in a row. They are explained by the SSH sessions counted on the host (sshd
log) for one assessment:

| | |
|---|---|
| SSH sessions | 135: 134 commands and the host lock |
| Round trips per command | 2: open the channel, then run the command (`Ssh2Transport::run_command_observed`) |
| Commands run through `sudo` | 55 |
| Distinct commands | 90 of 134 |

Where the 134 commands come from:

| Attribute | Number | Commands each | Total |
|---|---|---|---|
| `Apt` | 15 | 3: `command -v apt-get`, `command -v dpkg`, the query | 45 |
| `Template` | 14 | 2: `test -f`, `cat` | 28 |
| `Service` | 9 | 3: `command -v systemctl`, `is-active`, `is-enabled` | 27 |
| `LineInFile` | 5 | 3: `command -v sed`, `test -f`, `grep` | 15 |
| `User` | 4 | 2 to 4: `id`, `getent`, `id -gn`, `id -Gn` | 13 |
| `Group`, `Hostname` | 3 | 1 | 3 |
| `CommandCheck`, `HttpCheck` | 3 | 1 | 3 |

44 of them only ask whether a tool exists, for 4 different tools.

### A failure, not only slowness

An attribute's timeout covers its network round trips. `LineInFile` has 1 s
by default for 3 commands, so 6 round trips. In the lab, with the same
compliant host:

| Round trip | Result |
|---|---|
| 100 ms | compliant, 29.7 s |
| 150 ms | compliant, 43.7 s |
| 180 ms | **the whole assessment fails**: `TimeOutReached`, 1000 ms |
| 250 ms | same failure |

A host on another continent can be in that range.

## 2. Goals

- The time of an assessment depends little on the network's latency.
- Reports, errors, live view and logs stay per attribute, unchanged. No
  change to YAML, serde types or protobuf.
- An attribute that is not adapted keeps working as today.
- Nothing to install on the host: a POSIX `sh`, as today.

Not in scope: remediations (they change the host, their order matters),
runbooks, raw commands, Ansible, Windows (section 7).

## 3. Options

Tested with a throwaway prototype: the 134 real commands, replayed over one
OpenSSH connection. It starts one `ssh` process per session, which costs
more than the SDK does (3.5 s one by one at 1 ms, against 2.0 s for reg):
compare its rows with each other, not with section 1.

| Option | 1 ms | 10 ms | 50 ms | Host CPU, 1 ms |
|---|---|---|---|---|
| Today: one by one | 3.5 s | – | – | 2.3 s |
| A. Each distinct command once | 2.6 s | 4.2 s | 11.7 s | 1.7 s |
| B. 8 commands in parallel | 0.9 s | – | 2.7 s | – |
| **C. Grouped in scripts** | **0.75 s** | **0.9 s** | **1.75 s** | **0.7 s** |

- **A. Remember the answers** (tools present, for instance). Simple, but the
  time still grows with the number of attributes.
- **B. Several channels at once.** Every command still costs a session and
  often a `sudo`, on a busier host. OpenSSH allows 10 sessions per
  connection by default (`MaxSessions`) and the host lock holds one. The
  transport takes `&mut self`, so attributes would have to share it.
- **C. One script per group of commands.** Few round trips, one `sudo`, a
  third of the host's CPU time. Includes A.
- **D. An agent program sent to the host** (Mitogen's way). Fastest in
  theory, but a program to build per platform, send and trust. Not
  justified, given C's figures.

Chosen: C.

In the prototype, the grouped commands gave the same exit codes and the
same output, byte for byte, as one by one.

## 4. Proposal: an answer pool

Before assessing, the SDK builds a pool of answers from the host, specific
to the desired state:

1. **Ask.** Each attribute lists the commands its assessment will probably
   run.
2. **Fill.** The SDK runs them all together on the host (section 4.3) and
   keeps the answers.
3. **Assess.** Each attribute takes what it needs from the pool. What it does
   not find there, it runs on the host, as today.

```
today      attr 1: cmd, cmd, cmd → attr 2: cmd, cmd → …     (2 round trips per cmd)

proposed   every attribute's commands → host → answer pool
           attr 1, attr 2, … ← answer pool
                             ← host, for a command not in the pool
```

**The pool holds raw answers, not facts.** An entry is a command, its
`Become`, its exit code and its output: `systemctl is-active nginx`, none →
`0`, `active`. Each attribute interprets them with today's code, so its
assessment is not rewritten. Attributes asking for the same command share
one entry. This is not `HostFacts` (OS, hostname, init system), which is
gathered separately and does not depend on the desired state.

**The pool is valid as long as the host does not change:** a whole Assess, or
until the first remediation of an Apply (section 5).

### 4.1 What an attribute lists

A method with an empty default: an attribute that is not adapted lists
nothing and runs its commands on the host.

```rust
trait PoolCommands {
    /// Read-only commands the assessment will probably run.
    fn pool_commands(&self, facts: &Option<HostFacts>, r#become: &Become) -> Vec<PoolCommand> {
        Vec::new()
    }
}

struct PoolCommand {
    command: String,
    r#become: Become,
}
```

- The list does not have to be exact. Too long: a little wasted work. Too
  short: the missing commands go to the host. Neither changes the verdict.
- Commands that depend on an earlier answer are listed too: `Template` lists
  `test -f` and `cat`; `cat` simply fails when the file is missing.
- **Only commands that change nothing and end quickly.** Never listed:
  `apt-get update` (`Apt: !SystemUpToDate`), the users' own commands
  (`CommandCheck`), network checks (`HttpCheck`, `TcpCheck`, `Liveness`).
- Commands holding a secret are not listed in the first version.
- The text is built by the function the assessment uses, never written
  twice.

First attributes: `Apt`, `YumDnf`, `Pacman`, `Service`, `Template`,
`LineInFile`, `User`, `Group`, `Hostname`. In the benchmark's desired state,
131 of the 134 commands are answered by the pool.

### 4.2 How an attribute reads the pool

Through the transport it already receives. A `PooledTransport` sits between
`LiveHandler` and the real one:

```
attribute → LiveHandler → PooledTransport → Ssh2 / Sshoq / Localhost
```

`run_command` and `is_this_command_available` look in the pool for the same
command with the same `Become`; when it is not there, they run it on the
host. `LiveHandler` sits above, so the live view, the run log and redaction
see the same commands and output, under the same attribute.

### 4.3 How the pool is filled

One script per `Become` value in use (one or two in practice), read by
`sudo -n sh -s` or `sh -s` on its standard input: no 128 KiB limit on
arguments, and the commands do not show in the host's process list.

```sh
printf '\n<nonce> start\n'
exec 2>/dev/null
sh -c 'test -f /etc/motd' 2>&1 </dev/null
printf '\n<nonce> 0 %d\n' "$?"
sh -c 'cat /etc/motd' 2>&1 </dev/null
printf '\n<nonce> 1 %d\n' "$?"
exit 0
```

- The nonce is random for each script: a file's content cannot pass for the
  end of a command.
- Each command has its own `sh -c` and an empty input: it can neither stop
  the script, nor read it, nor break it with a syntax error.
- What sudo prints before the start marker belongs to no command.
- Without `Become`, `2>&1` goes inside the quotes: today, only the last
  command of a pipe has its errors in the output.
- A command killed by a signal gets no answer: run alone, it is an error, not
  an exit code.
- Output is read as bytes, then converted as today.
- Each distinct command appears once.
- Large states are cut into scripts of at most `CommandsPerScript` commands.
- Sudo with a password reads it from the standard input (`sudo -S`). The
  script is sent once sudo has started the shell, which costs one more round
  trip per script: `sudo-rs` (plain `sudo` on recent Ubuntu) reads its input
  in blocks and would swallow a script sent with the password. Asked twice,
  the password is wrong: the script is given up at once.
- `su` with a password takes the standard input: no grouping there.

`Transport` gains `run_script(script, become, silence_timeout, on_output)`;
its default answers "not supported", which means no grouping.

### 4.4 Settings

Per host, like `HostLock`; `null` turns the pool off.

```yaml
AnswerPool:
  CommandsPerScript: 200   # default; at least 1
  SilenceTimeout: 30s      # default; more than 0
```

## 5. Behaviour that must not change

**Errors.** A command's failure is its exit code, kept with its answer. If
the script itself fails (sudo refused, connection lost, unreadable answer),
the answers already received stay in the pool and the attributes run the
remaining commands themselves: the attribute concerned reports the error it
reports today.

**Timeouts.** One stuck command (`cat` on a dead NFS mount) would block the
following ones. The script has its own limit, `SilenceTimeout` without any
output; then it is abandoned and the rest runs one by one, so the stuck
attribute reaches its own timeout, alone. The abandoned command may go on
on the host, as after today's timeouts.

**Cancellation.** During the script, an Assess stops at once, as today. The
host lock is taken before the script and held to the end, as today.

**Retries** (`Retries` / `Delay`). Only the first attempt uses the pool;
the next ones go to the host.

**Age of the answers.** All answers are read at the start: a photograph of the
host, taken in less time than today. A `CommandCheck` may be long, and its
command may write: the pool is emptied after it, and filled again for the
attributes that follow.

**Apply.** A remediation can change what later attributes read (a package
creates files, a service, a user). So:

1. Fill the pool for every attribute.
2. As soon as a remediation runs, **the pool is emptied**, whatever its
   outcome.
3. The re-check reads the host.
4. Before the next attribute, the pool is filled again, for it alone; then
   for 2 attributes, 4, 8… as long as nothing changes.

Filling it again for all the attributes left would make the first Apply of a
host, where nearly everything is remediated, read the whole host dozens of
times. Never a stale answer.

**What changes for the host's administrator:** sudo logs one `sh -s` line
instead of one line per command. The commands stay in Regent's run log. The
sudo rights needed are the same (`sudo sh` already).

## 6. Expected result

From the prototype, for the benchmark's desired state:

| | Today | Expected |
|---|---|---|
| SSH sessions | 135 | 6: the lock, 2 scripts, 3 checks |
| Round trips in a row, once connected | 270 | about 12 |
| Time at 1 ms | 2.0 s | below 1 s |
| Time at 50 ms | 15.7 s | below 2 s |
| Host CPU | 1.9 s | below 1 s |

These are targets, to be confirmed by the same benchmark, before and after.
The 10-drift series matters too: it must find the same 10 items.

`Localhost` (regops) has no network to save, but also starts one `sudo` or
`sh` for all instead of one per command.

## 7. Limits

- **Windows:** each command starts `cmd` or PowerShell; grouping would help
  even more, but needs another script form and a Windows host to test on.
- **SSHOQ:** same proposal; its round trips per command were not measured.
- **GPU, AI and container attributes** read a lot in sequence, each answer
  deciding the next question. They keep today's behaviour and can be adapted
  one by one.
- A list that no longer matches the assessment is slow, not wrong, so
  nobody would notice: section 8's test is what prevents it.

## 8. Steps

1. **Done** (section 10). `run_script` on SSH, SSHOQ and localhost, with the script's form and its
   reader. Tests: output without a final newline, binary, empty, holding a
   false marker; a command reading its input, calling `exit`, not ending.
2. **Done** (section 10). `PooledTransport`, in Assess only, with `Apt`, `Service`, `Template`,
   `LineInFile`.
   **Test for each adapted attribute, compliant and drifted: the assessment
   sends nothing to the host beyond its list, and gives the same verdict
   with and without the pool.**
3. **Done** (section 10). Benchmark, compared with today's figures.
4. **Done** (section 10). The other attributes of section 4.1, then Apply, and
   on by default.

`AnswerPool: null` turns the pool off, to compare and to work around a
problem.

The change adds API and breaks none: a minor version. Consumers get it by
moving to that version.

### Independent of this proposal

`LineInFile`'s 1 s default is too short for a distant host whatever happens
here: retries, re-checks and remediations still pay the network. Raised to
5 s, like `User` and `Group` (2026-12-31, after 0.37.1): the same host is
compliant at 180 and 250 ms.

## 9. Decisions (user, 2027-01-01)

| # | Question | Decision |
|---|---|---|
| 1 | Which option | C, grouped scripts, filling an answer pool (sections 3, 4) |
| 2 | Users' own commands (`CommandCheck`) in the group | no: they may be slow or write |
| 3 | Apply | in the same release, after Assess is proven |
| 4 | After a `CommandCheck` | empty the pool, in an Apply and in an Assess (first decided for an Apply only, see "Further tests") |
| 5 | Limits | set by the user; defaults 200 commands per script, 30 s without output |
| 6 | Sudo logs one line per script | accepted, documented |
| 7 | Default | on, with a switch |

## 10. Implementation notes

### Step 1 (2027-01-01)

- `hosts::pool`: `AnswerPool::{fill, get}`, `PoolCommand`,
  `AnswerPoolSettings`, `ScriptEnd`. Nothing uses it yet; `AnswerPool` is not
  yet a key of `ManagedHostBuilder` (step 2).
- The script ends with `exit 0`: no transport has to signal the end of its
  input.
- `fill` never fails. After a stuck script or a lost connection, it stops;
  after a refused `sudo`, it goes on with the other `Become` values.
- Localhost: the output includes errors, as over SSH; `run_command` keeps
  them apart.
- SSHOQ: an abandoned script's session is dropped, not closed: closing it
  ends the whole connection.
- `tests/answer_pool.rs`: a real `sh`, on localhost and over SSH, compared
  with the same commands run alone. Checked by hand on the benchmark's host
  (Debian 13, `dash`): SSH with a key, SSHOQ, and the `sudo` cases below.

### Step 2 (2027-01-01)

- `AnswerPool` is a key of `ManagedHostBuilder`, with `set_answer_pool` there
  and on `ManagedHost`. Until step 4, an absent key means off.
- An Assess renders every attribute first (Tera), asks them for their
  commands, fills the pool, then goes through them as before.
- `Transport::forget_answers`: called before each of `Retries`' further
  attempts, which so run on the host.
- `Template` reads its destination with `test -f … && cat …`: in the pool,
  `cat` runs whether the file exists or not, and reading a device would never
  end.
- A list may be longer than what the assessment asks. Listed with the
  attribute's `Become`, `command -v` also answers on localhost, where it
  runs as the current user without the pool.
- `tests/pooled_assess.rs`: 42 cases, with and without `sudo`, over SSH: same
  verdict, error and live view with and without the pool, nothing sent beyond
  its scripts.
- On the benchmark's host (its desired state, debug build of the SDK,
  assessment alone):

| | Without | With |
|---|---|---|
| SSH sessions | 135 | 22 |
| Compliant | 2.2 s | 0.7 s |
| 50 ms of latency | 16.1 s | 3.2 s |
| 10 drifts, found | 1.9 s, 10 | 0.7 s, 10 |

  The 22 sessions: the lock, 2 scripts, 3 network checks, and 16 commands of
  `User`, `Group` and `Hostname`, adapted next (below).

### `User`, `Group`, `Hostname` (2027-01-01)

Adapted before step 3, so that the benchmark runs once. `tests/pooled_assess.rs`
now has 63 cases. On the benchmark's host (`reg` 0.16.1 built against this
SDK, release build without LTO, whole command, medians of 2 to 4 runs, CPU
governor left at `schedutil`: a first look, not step 3's figures):

| | Without | With |
|---|---|---|
| SSH sessions | 134 | 6 |
| No drift, 1 ms network | 2.2 s | 0.7 s |
| 10 drifts, 1 ms network | 2.2 s | 0.7 s |
| No drift, 10 ms network | 4.9 s | 0.9 s |
| No drift, 50 ms network | 16.6 s | 1.8 s |
| CPU time on the host (1 ms) | 2.1 s | 0.7 s |

### Step 4 (2027-01-01)

- `YumDnf` and `Pacman` adapted.
- On by default, `AnswerPool: null` turns it off. An absent key is not written
  back: older SDKs still read the hosts serialized by this one.
- An Apply renders every attribute first, like an Assess.
- `RunPool` decides what to ask and when. The answers are dropped:
  - before an attribute's remediations, so these and the re-check read the host;
  - after a check that runs the user's commands: `CommandCheck`, and
    `ProbeCheck` or `Liveness` with a `!Command`. Nothing is asked beyond it;
  - after an attribute that waited with `Retries`: the host changed meanwhile.
- A script stuck or failed is the last one of an Apply: the rest runs one by
  one.
- `tests/pooled_apply.rs`: stand-ins that keep their state, one package
  bringing its service, user and configuration. Same result, live view and
  host as without the pool.
- On the benchmark's host, `reg` built as above, 1 to 3 runs, same changes
  made and an Assess compliant afterwards:

| Apply | Without | With |
|---|---|---|
| Compliant, 1 ms network | 1.9 s | 0.7 s |
| Compliant, 50 ms network | 16.7 s | 2.2 s |
| 10 drifts, 1 ms network | 9.9 to 10.5 s | 9.2 to 9.5 s |
| 10 drifts, 50 ms network | 30.1 s | 22.3 s |
| Bare host, 1 ms network | 80.5, 81.5 s | 92.9, 79.5 s |

  On the bare host, package installations take 72 to 85 s and make the
  difference; the rest takes 7.7 to 7.9 s in all four runs.

### Further tests (2027-01-01)

Each time, the same run with and without the pool, each on a fresh host:

- Random desired states (`tests/pooled_apply.rs`), with stand-ins whose
  installations and starts change what other attributes read: same result, live
  view and host. 30 in the suite, 740 once. Replay or extend them with
  `REGENT_SEEDS=5000..5100 cargo test --test pooled_apply -- --ignored`.
- Fedora 43, Arch and Ubuntu 26.04 (`sudo-rs`) in containers, over SSH and on
  localhost: Assess, Apply (18 to 24 changes), Assess.
- SSHOQ with `sshoq` 0.1.3, Assess: same results (187 attributes: 4.2 s, then
  0.6 s), same error when a file is larger than what it can receive.
- Cancelling an Apply while the pool is filled.
- The consumers' own tests, built against this SDK: reg, regops, regshell, and
  regency with its integration tests. regops on the benchmark's host: compliant,
  the 10 drifts found, fixed by its Apply, compliant again.

The containers showed one difference: in an Assess, when a `CommandCheck` wrote,
the later attributes did not see it, and the Assess could fail. An Assess now uses
`RunPool` too, like an Apply: one more script per such check that other pooled
attributes follow. The random states cover it (216 more, no difference).
Cost on the benchmark's desired state (two checks in a row, so the pool is
filled once more; medians of 5): 0.65 → 0.74 s at 1 ms, 0.81 → 0.94 s at 10 ms,
1.69 → 2.03 s at 50 ms.

### Step 3: benchmark (2027-01-01)

`benchmarks/results/2027-01-01-1101`, medians of 5 runs, CPU governor at
`performance`, before an Assess emptied the pool after a `CommandCheck` (see
"Further tests" for the time it adds):

| | With | Without | Ansible + Mitogen |
|---|---|---|---|
| No drift, 1 ms network | 0.7 s | 2.0 s | 13.8 s |
| 10 drifts, 1 ms network | 0.7 s | 2.0 s | 13.8 s |
| No drift, 10 ms network | 0.8 s | 4.5 s | 13.5 s |
| No drift, 50 ms network | 1.7 s | 15.7 s | 15.2 s |
| CPU time on the host (1 ms) | 0.7 s | 1.9 s | 6.6 s |

### `sudo` with a password (2027-01-01)

Until now the password was in the command line, which every user of the host
can read (`ps`), and in a helper script in `/tmp`, which fails when `/tmp` is
mounted `noexec`. Over SSH, commands now get it on their standard input, as
localhost already did, then an empty input. What sudo prints before the
command (prompt, lecture) is no longer part of its output.

- `tests/sudo_password.rs`: a stand-in `sudo`, reading by line and by block.
- Checked by hand on the benchmark's host, its `/tmp` being `noexec`, with
  sudo 1.9.16 and sudo-rs 0.2.5, over SSH and on localhost: password asked and
  wrong password; over SSH, no password needed. The password was in no command
  line of the host (watched from `nobody`).
- SSHOQ: scripts work the same way (checked with both, password asked);
  `run_command` still uses the helper script.
- With a wrong password, `sudo-rs` counts three attempts per command, `sudo`
  one.

### Found on the way

- **`sshoq` 0.1.3 cannot receive a message of 256 bytes or more:**
  `read_varint` (three copies in `wire.rs`) does not shift the first byte of
  the length. `run_command` fails (`UnsupportedMessage`) on such outputs,
  with or without the pool. The SSHOQ checks above were made on a copy with
  the shift added.
- Over SSHOQ, `sudo` with a password still puts it in the command line and
  fails when `/tmp` is `noexec`. Left, with the bug above, for later work on
  sshoq.
- **`get_file` over SSH hung** (fixed, `tests/get_file.rs`): it took the file's
  permissions (`0644`) for its size. `gather_facts` uses it, so it never ended
  on a Linux host reached over SSH.
