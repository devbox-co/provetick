---
id: L-check-stash-and-all-refs-before-concluding-lost
title: Check the stash and other refs before concluding work is lost
source: internal harness lessons (two production projects)
---

**What happened.** Two sessions of work were missing from the tree; they sat in someone else's stash.

**Do instead.** Run `git stash list` and `git log --all` before concluding work is missing. Restore only what is yours. Prefer a WIP commit on your own branch to `git stash`, which every worktree shares.
