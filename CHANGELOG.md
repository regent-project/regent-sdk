# Release v0.32.0

## What's Changed

### Raw commands through the agent channel: `RawDone`

`Reporting.Channel` gains `AgentMessage.raw_done` (field 6), message
`RawDone { key, result }`: an agent sends it after the last `RawOutput` of a
raw command (`RunRaw`) to say how the command ended. `result` is the
existing `RawResult` message (exit status or signal, time limit or cancel,
output size, terminal refused), converted with `RawResult::to_proto` /
`RawResult::from_proto`. A raw command's result is not sent through
`ReportRun`: the collector builds its report from `RawDone`.

Additive: agents and collectors of 0.31.x ignore the new message (an agent
that cannot send it refuses `RunRaw`).
