# Release v0.28.1

## What's Changed

### Fixes

- Ansible engine: a repository's content can be prepared again after it
  moves on. The content cache's Git mirror fetched later commits without a
  refspec, so every revision after the first one cached for a repository
  failed with `ContentUnavailable` ("Cannot perform a meaningful fetch
  operation without any configured ref-specs"). The mirror now fetches its
  branches (`+refs/heads/*:refs/heads/*`).
