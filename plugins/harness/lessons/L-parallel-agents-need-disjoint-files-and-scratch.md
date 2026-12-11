---
id: L-parallel-agents-need-disjoint-files-and-scratch
title: Parallel agents need disjoint files, private scratch and a done list
source: internal harness lessons (two production projects)
---

**What happened.** Two verifiers wrote the same evidence filename; one killed others' processes with `pkill`; two agents were given the same work; cut-off workers left partial edits.

**Do instead.** One owner per file. Each agent writes only under its own evidence folder. Kill only a PID you started. After a cut-off, re-read every file and keep a done / not-done list per file; never assume a partial edit is complete.
