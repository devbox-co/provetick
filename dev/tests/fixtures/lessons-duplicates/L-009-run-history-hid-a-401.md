# L-009 — A green run history hid a 401 from the endpoint

- **ID:** L-009
- **Date:** 2026-06-14
- **Area:** jobs
- **What happened:** the run history of the nightly sync job was green, yet the endpoint it posts to
  rejected every request with 401 after a key rotation; the scheduler records only that the webhook
  request was sent, not its response status code.
- **Incorrect assumption or failure:** a succeeded run in the scheduler was read as proof the sync
  worked.
- **Impact:** data stopped syncing for nine days.
- **How it was detected:** the webhook response log.
- **Correct behaviour:** check the webhook response status code (and its body) for each scheduled
  run; the scheduler's succeeded flag says nothing about it.
- **Permanent prevention:** none yet.
- **Related Brain documents:** none
- **Status:** OPEN
