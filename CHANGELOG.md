# Release v0.38.0

## What's Changed

Assessments are much faster, above all on distant hosts, and a sudo password
no longer shows on the managed host. **Upgrade if you use `sudo` with a
password over SSH.**

### Security

- **SSH: the sudo password was in the command line**, which every user of the
  host can read (`ps`), and in a helper script in `/tmp`. It is now sent on the
  command's standard input. `sudo` with a password also works when `/tmp` is
  mounted `noexec`. Hosts reached over SSHOQ still get it the former way.

### Added

- **Answer pool:** the read-only commands of an Assess or an Apply are sent to
  the host together instead of one by one. Same verdicts, reports and live view.
  Time to assess a compliant host with 53 attributes:

  | Network round trip | Without | With |
  |---|---|---|
  | 1 ms | 2.3 s | 0.7 s |
  | 10 ms | 4.6 s | 0.9 s |
  | 50 ms | 15.7 s | 2.0 s |

  - Used by `Apt`, `YumDnf`, `Pacman`, `Service`, `Template`, `LineInFile`,
    `User`, `Group` and `Hostname`, on localhost, SSH and SSHOQ. Other
    attributes, and Windows hosts, work as before.
  - The host is read again after each remediation, and after a check that runs
    your own command.
  - On by default. Per host: `AnswerPool: { CommandsPerScript: 200,
    SilenceTimeout: 30s }` (the defaults), or `AnswerPool: null` to turn it off;
    `set_answer_pool` in Rust.
  - On the host, sudo logs one `sh -s` line for a group of commands. Each command
    stays in Regent's run log.

### Fixed

- **`Service` with `Enabled: false`** never worked on a service that was enabled:
  it was disabled, then enabled again.
- **`gather_facts` never ended on a Linux host reached over SSH**
  (`get_file` waited for bytes that never came).
- `LineInFile`: default `Timeout` 5 seconds (was 1). On a slow network, it failed
  the whole Assess.
- SSH: what sudo prints before a command (prompt, lecture) is no longer part of
  its output, and a character cut between two packets is kept.
