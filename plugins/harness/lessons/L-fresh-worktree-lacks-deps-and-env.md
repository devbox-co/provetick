---
id: L-fresh-worktree-lacks-deps-and-env
title: A fresh worktree lacks dependencies and env files
source: internal harness lessons (two production projects)
---

**What happened.** A new or symlinked worktree failed to run the app: lock file mismatch, wrong dependency versions, no `.env.local`.

**Do instead.** Install dependencies in the worktree to match the lock file. Ship env files into worktrees with a `.worktreeinclude` entry. A worktree's ticket may be attested only from the checkout whose root the tools read.
