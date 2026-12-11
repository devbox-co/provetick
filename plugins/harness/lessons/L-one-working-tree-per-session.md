---
id: L-one-working-tree-per-session
title: Sessions must not share one working tree and index
source: internal harness lessons (two production projects)
---

**What happened.** Several sessions edited one tree and one git index: a reviewed diff was a moving snapshot, a "flaky" test read a file mid-edit, HEAD moved under planned commits, two sessions picked the same ticket.

**Do instead.** Give each session its own git worktree and branch. Review a commit or a branch, not a shared uncommitted diff. Claim a ticket in its state file before starting.
