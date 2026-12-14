# Release v0.31.1

## What's Changed

### Fixes

- `LineInFile` with `State: !Absent` (`Raw` or `SearchString` lines): a
  line deleted from anywhere but the end of its file was reported as a
  failed remediation ("post-verification failed"), although it was
  deleted. The check required the deleted line numbers to be gone from the
  file, while the lines below simply move up. It now compares the file
  with its content before the change, less the deleted lines. Windows
  hosts were not affected.
