---
id: L-status-from-memory-is-not-a-status
title: A status written from memory said something false
source: internal harness lessons (two production projects)
---

**What happened.** A status report written from recollection claimed work that the repository did not show.

**Do instead.** Read live state (`git fetch`, `git log`, the ticket file, the PR) immediately before and after every claim about merged, open, deployed or done.
