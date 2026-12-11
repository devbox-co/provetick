---
id: L-replacement-strings-and-dollar-signs
title: `$$` and `$1` in replacement strings corrupt SQL and regexes
source: internal harness lessons (two production projects)
---

**What happened.** A search-and-replace with `$$` in the replacement broke SQL placeholders and dollar-quoted bodies.

**Do instead.** Use a function replacement or escape `$`. Re-read the changed file after any scripted replace.
