# Release v0.37.0

## What's Changed

### Runbooks run existing scripts, unchanged

A `Script` action names a file and the ones it needs, instead of holding
its text:

```yaml
Detail: !Script
  Interpreter: Bash
  Entrypoint: tools/purge.sh
  Include: ['tools/lib/**', 'tools/config/*.txt']
  Exclude: ['*_test.sh']
  Args: ['--days', '{{ inputs.days }}']
  StopOnError: false
```

- **`Entrypoint`** replaces `File` (**breaking**, YAML and API). It starts in
  the root of its files; `WorkingDirectory` changes it.
- **`Include` / `Exclude`**: wildcards, `**` for subfolders. An `Include`
  matching nothing is an error.
- **`Args`**: one element = one argument, never split by a shell. `Secret`
  inputs are refused there (arguments show in `ps`).
- **`StopOnError: false`** runs a script as written; its exit code decides.
- **`Interpreter: !Other { Program: perl }`** for any other language
  (`Interpreter` is no longer `Copy`).
- **`REGENT_RUN_DIR`**: a directory shared by a run's actions.
- `Source` / `Ref` name a Git source, for control planes such as regency.
- API: `ScriptAction::{inline, entrypoint, with_args, select, resolve}`,
  `ScriptFile`, `runbook::files::select`, `Runbook::{scripts, is_resolved}`.

### Runbooks hold their documentation

- `Description`, `RunbookUrl` (an existing procedure, as Prometheus'
  `runbook_url`) and `Guide` (Markdown) on a runbook, `Guide` on each action.
  All optional in YAML; new fields for code building a `Runbook` or a
  `RunbookAction` literally. They never run and are not sent with tasks
  (`Runbook::without_documentation`).

### Changed

- Scripts are written to a private temporary directory, then run: their
  environment is no longer in the command line.
- The live view shows the script itself, not the command wrapping it.
- Scripts run with the user's own umask instead of `077`: files they create
  get the usual permissions.

### Fixed

- Scripts of 128 KB or more failed on Linux (`Argument list too long`), and
  of a few KB on Windows.
- PowerShell scripts starting with `param(...)` failed.
- An input value holding `"` or `\` broke the runbook action using it, or
  could add keys to it.
