# L-005 — The scheduler marked the job succeeded while its webhook call failed

- **ID:** L-005
- **Date:** 2026-05-02
- **Area:** jobs
- **What happened:** the nightly sync job showed "succeeded" in the scheduler for a week, but the
  webhook it calls answered 401 every night: the scheduler only records that the request was sent.
- **Incorrect assumption or failure:** that a succeeded scheduler run means the webhook worked.
- **Impact:** a week of missing syncs.
- **How it was detected:** the webhook's own response log showed the 401 status codes.
- **Correct behaviour:** after a scheduled run, read the webhook response status code and body in
  the response log, not the scheduler's succeeded flag.
- **Permanent prevention:** a check that fails on a non-2xx webhook response.
- **Related Brain documents:** none
- **Status:** OPEN
