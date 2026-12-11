# L-007 — The scheduler runs in UTC, so the nightly job moved by an hour

- **ID:** L-007
- **Date:** 2026-05-20
- **Area:** jobs
- **What happened:** the nightly sync job was set for 02:00 local time, but the scheduler reads
  every expression in UTC, so after the clock change the job ran an hour early, during backups.
- **Incorrect assumption or failure:** that the scheduler uses the server's local timezone.
- **Impact:** a slow backup window.
- **How it was detected:** the run history timestamps.
- **Correct behaviour:** write schedule expressions in UTC and note the local time beside them.
- **Permanent prevention:** none.
- **Related Brain documents:** none
- **Status:** OPEN
