---
id: L-20260501-zero-rows-from-a-filter
title: "Zero rows came from a wrong filter, not from empty data"
status: open
scope: project
ticket: T-44
created: 2026-05-01
---

# Zero rows came from a wrong filter, not from empty data

**What happened.** A report query returned no rows and the summary said the table was empty; the
filter compared a text column with a number.

**Do instead.** When a query returns zero rows, run it without the filter and count first.
