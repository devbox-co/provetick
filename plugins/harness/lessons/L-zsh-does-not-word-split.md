---
id: L-zsh-does-not-word-split
title: zsh does not word-split unquoted variables
source: internal harness lessons (two production projects)
---

**What happened.** A loop passed an unquoted variable expecting several arguments; zsh sent one and the check reported a false FAILED.

**Do instead.** Use arrays, or `${=var}` in zsh. Before reporting a check failed, re-run one case by hand with literal arguments.
