# Release v0.28.2

## What's Changed

### Fixes

- Ansible engine: hosts whose SSH host key is pinned by fingerprints no
  longer get the controller's address penalized by their sshd. The engine
  built its `known_hosts` with `ssh-keyscan`, whose connections never
  authenticate; OpenSSH 9.8+ (`PerSourcePenalties`, on by default) then
  refuses the controller for a while, so every SSH task of the runner
  toward that server failed, embedded ones included. ssh now checks the
  pinned fingerprints itself, through a generated `KnownHostsCommand`, on
  the run's own connection. Needs OpenSSH 8.5 or later on the controller.
