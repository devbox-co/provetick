---
id: L-20260301-stash-shared-across-worktrees
title: "Stash is shared by every worktree of a repository"
status: open
scope: project
ticket: T-11
created: 2026-03-01
---

# Stash is shared by every worktree of a repository

**What happened.** An agent ran `git stash` in one worktree to park half-done work, and another
session ran `git stash pop` in a second worktree of the same repository. The parked changes landed
in the wrong checkout and the first session's work looked lost.

**Do instead.** Commit work in progress on its own branch instead of stashing. Before you pop,
run `git stash list` and check which branch each entry came from.
