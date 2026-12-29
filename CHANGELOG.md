# Release v0.37.1

## What's Changed

Package checks that could pass on a host missing the package. **Upgrade if
you manage Fedora, Debian or Ubuntu packages**: the next Assess may report
hosts that were wrongly compliant.

### Fixed

- **`YumDnf` on Fedora 41 and later (dnf5):** a package that was only
  available passed as installed, so `Present` was compliant without it and
  `Absent` never was. The check now asks the rpm database, which also works
  without network access. `Present` accepts a name another package provides
  (`dnf-automatic` on Fedora), as `dnf install` does.
- **`Apt`:** a package removed but not purged, or half installed, passed as
  installed.
- **`Alloy` and `FluentBit` on Debian 12 and later:** never compliant without
  `/etc/apt/sources.list`.
- `Apt`, `YumDnf` and `Pacman` return an error instead of panicking when the
  connection to the host is lost.

### Changed

- **Default `Timeout`** of `Apt`, `YumDnf` and `Pacman`: 10 minutes for a
  package (was 1), 30 for a full upgrade (was 5). An install cut off by the
  timeout went on alone on the host and held the package manager's lock.
- `FluentBit` installs `gnupg` (Debian, Ubuntu) and `NodeExporter` installs
  `tar` when they are missing.
