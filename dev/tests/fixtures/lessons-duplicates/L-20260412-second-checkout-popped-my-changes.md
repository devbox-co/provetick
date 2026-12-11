---
id: L-20260412-second-checkout-popped-my-changes
title: "Popping in a second checkout took my parked changes"
status: open
scope: project
ticket: T-37
created: 2026-04-12
---

# Popping in a second checkout took my parked changes

**What happened.** Half-done changes were parked with `git stash` in worktree A. A parallel session
in worktree B ran `git stash pop`, because the stash list is shared by every worktree of the
repository, and the changes were applied to the wrong branch.

**Do instead.** Never stash to park work when other worktrees exist: commit work in progress on a
branch. Read `git stash list` (it shows the branch of each entry) before any pop.
