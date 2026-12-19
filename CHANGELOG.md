# Release v0.31.2

## What's Changed

### `Apt` `SystemUpToDate` lists the packages to upgrade

Its assessment's remediation now carries the packages it found upgradable
(`AptOperation::packages()`, protobuf field `AptOperation.packages = 3`),
shown as "Upgrade 4 package(s): dpkg, login, perl-base, passwd" (the first
20, then "and N more"). An Assess is enough to see what an Apply would
upgrade. Reports of 0.31.1 and older carry no list and still read as
"Upgrade".

### Fixes

- `Apt` with `SystemUpToDate`: the assessment ran `apt-get update` as the
  login user, ignoring the attribute's `Become`, so it failed with
  "Permission denied" on `/var/lib/apt/lists/lock` unless the login user
  was root. It now runs with the attribute's `Become`, like the upgrade
  itself.
- `Become: Sudo` / `SudoRs` on hosts reached over SSH or SSHOQ with a
  password: every privileged command failed, because sudo was called with
  `-n`, which refuses before the password is asked to the askpass helper
  ("sudo: a password is required", unless sudoers sets
  `noninteractive_auth`). Attributes then reported misleading errors, e.g.
  `Service`: "Service management commands (systemctl) are not available".
  The password is now given. Hosts reached with an SSH key still need
  passwordless sudo.
- Checking whether a command exists on a host no longer reports a failure
  of the check itself as a missing command: when sudo refuses (no
  passwordless sudo for an SSH key login, for instance), attributes now
  fail with sudo's own message, e.g. "could not check whether systemctl is
  available (exit 1): sudo: interactive authentication is required",
  instead of "Service management commands (systemctl) are not available".
  Applies to `Service`, `Docker`, `Podman`, `Dhcp`, `Storage`, `Cron`,
  `LineInFile`, `Pacman` and `YumDnf`; such a failure no longer panics
  in `Cron`, `LineInFile`, `Pacman` and `YumDnf`.
- Assessments that ignored the attribute's `Become` while its remediation
  used it now read with the same privileges as they write:
  - `LineInFile`: the file was searched as the login user. On a file only
    root can read (e.g. mode 0600, or under `/root`), the line was never
    found: never compliant, and every Apply appended it again (duplicate
    lines).
  - `Cron`: the crontab was read as the login user, while Apply edits the
    crontab of `Become`'s user (root with `Become: !Sudo`) and the one of
    another user needs privileges (`crontab -l -u`): never compliant,
    rewritten at every Apply.
  - `AptRepo`, `DnfRepo`: a repository file only root can read was taken
    as missing (a `DnfRepo` upsert then rewrote the file with its section
    alone, dropping the others).
  - `Ollama`: its systemd override was read as the login user (with a
    restrictive umask, rewritten and Ollama restarted at every Apply).
  - `Onnx`: the installed version and providers were probed as the login
    user, while `pip install` runs with `Become` (another Python
    environment could be checked than the one installed into).
- `AptRepo` now manages `/etc/apt/sources.list.d/<Filename>.list` (`Repo`)
  or `.sources` (deb822), as documented. It used `Filename` as the path
  itself, so `Filename: docker` wrote a file `docker` in the login user's
  home directory, never read by apt. Also:
  - `Present` removes the same name with the other extension (switching
    formats left both, and apt read the repository twice); `Absent`
    removes both.
  - `CacheUpToDate: true` runs `apt-get update` only after the file is
    written or removed; it ran at every assessment, so the attribute was
    never compliant.
  - The content is written as a quoted argument (a `'` in it broke the
    command).
  - Names apt ignores (other than letters, digits, `_`, `-`, `.`, or
    starting with `.`), names ending in `.list` / `.sources`, and
    `Present` without `Format` (a panic) are refused when the state is
    loaded.
  - The YAML example in the documentation used `UpdateCache`; the field is
    `CacheUpToDate`.
