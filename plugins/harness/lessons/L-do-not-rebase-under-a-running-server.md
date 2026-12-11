---
id: L-do-not-rebase-under-a-running-server
title: Do not rebase or switch a worktree a dev server or agent is using
source: internal harness lessons (two production projects)
---

**What happened.** A rebase stopped on a conflict while a worker took screenshots from that tree's dev server; the compiler built conflict markers and every page returned 500.

**Do instead.** Before rebasing, resetting or switching branches, check nothing is running from that tree. Resolve conflicts before the server sees them.
