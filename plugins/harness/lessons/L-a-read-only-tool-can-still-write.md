---
id: L-a-read-only-tool-can-still-write
title: A read-only tool or flag can still write
source: internal harness lessons (two production projects)
---

**What happened.** A tool presented as read-only wrote through an argument, and one swallowed unknown flags and ran something different from what was asked.

**Do instead.** Read what a command can actually do before running it on a shared or production system. Reject unknown flags rather than ignoring them.
