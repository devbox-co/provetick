---
id: L-independent-verifier-catches-author-blind-spots
title: An independent adversarial verifier finds what the author's tests miss
source: internal harness lessons (two production projects)
---

**What happened.** Fix agents repeatedly over-claimed done; fresh verifiers found a stuck spinner, a claim kept after failed sends, integer overflow 500s, and a guard bypass the author's tests passed.

**Do instead.** The author never verifies. For guards and security changes require a hostile-input or bypass corpus and a main-versus-branch zero-regression comparison.
