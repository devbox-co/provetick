---
id: L-20260320-rebase-rewrote-a-shared-branch
title: "Rebasing a branch someone else had pulled"
status: open
scope: project
ticket: T-19
created: 2026-03-20
---

# Rebasing a branch someone else had pulled

**What happened.** A feature branch was rebased onto main and force-pushed while a teammate had
already pulled it. Their next push brought the old commits back and the history showed every
change twice.

**Do instead.** Rebase only branches nobody else has fetched. On a shared branch, merge main in,
and ask before any force-push.
