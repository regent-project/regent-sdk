# Release v0.36.0

## What's Changed

### Runbook inputs: a default, or required

As CloudFormation parameters: an input either has a `Default` or must be
given. A run missing one is refused before anything runs.

- `InputDecl::required` is gone (`InputDecl::is_required()` = no default).
  In YAML, `Required` is accepted and ignored, never written.
- **Changed behaviour:** an input with neither `Required: true` nor a
  `Default` used to be left unset; it is now required. Give it a `Default`
  (e.g. `''`) to keep it optional.

### Fixed

- Programs calling `RegentTask::run` with several features enabled no longer
  fail to compile with `queries overflow the depth limit!`.
