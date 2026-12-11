---
id: L-merge-is-not-deploy
title: Merge is not deploy
source: internal harness lessons (two production projects)
---

**What happened.** After a merge a service kept running the old build; "merged" was reported as "live".

**Do instead.** Never write deployed, applied or live without the owner's confirmation. Name which pieces (functions, migrations, frontend, workers) publish separately.
