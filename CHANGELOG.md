# Release v0.26.1

## What's Changed

### Fixes

- `LineInFile`: a line starting with `-` (e.g. an iptables rule such as
  `-A INPUT -m conntrack --ctstate INVALID -j DROP`) was passed to `grep` as an
  option, so it was never found: the attribute was always reported not
  compliant and each Reach appended the line again. A line or pattern holding
  a single quote broke the command the same way. Lines and patterns are now
  passed quoted, after `-e`, and the file after `--`. Same API.
