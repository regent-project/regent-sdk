# Release v0.26.0

## What's Changed

### Protobuf (features `proto` / `grpc`)

- `ReporterInfo` (who produced an outcome, `Reporting.ReportOutcome`) gains, all
  optional: `labels` (the host's labels, from the agent's configuration),
  `source_repo`, `source_branch`, `source_path` (where the applied expected state
  comes from) and `expected_state_json` (the applied `ExpectedState`, serde JSON).
  Additive: older readers ignore them, older agents leave them empty.
