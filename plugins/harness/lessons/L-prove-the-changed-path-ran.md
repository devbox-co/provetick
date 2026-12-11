---
id: L-prove-the-changed-path-ran
title: Verified needs proof that the changed path ran
source: internal harness lessons (two production projects)
---

**What happened.** A live test took a different path than the one fixed and a silent fallback hid it; a careful static read said a feature worked while live behaviour disagreed.

**Do instead.** Prove the changed path executed (a log line, a row it writes, a replay). When a careful read says it works but live behaviour disagrees, inspect the live state with read-only means instead of re-reading code.
