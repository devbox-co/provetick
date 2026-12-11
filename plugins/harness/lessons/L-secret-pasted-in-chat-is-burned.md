---
id: L-secret-pasted-in-chat-is-burned
title: A secret pasted into chat or printed is burned
source: internal harness lessons (two production projects)
---

**What happened.** A secret pasted into a session and a shell snippet that printed a connection string's password both exposed real credentials.

**Do instead.** Put the value in `.env.local` and refer to it by name. Print names and shapes only, never values. Treat anything pasted or printed as burned: its owner rotates it.
