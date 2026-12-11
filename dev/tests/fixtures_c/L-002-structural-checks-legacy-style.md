# L-002 — Structural checks on Markdown must be fence-aware

- **ID:** L-002
- **Date:** 2026-09-18
- **Area:** tooling
- **What happened:** a heading counter counted bash comments inside code fences as headings.
- **Correct behaviour:** structural checks skip fenced blocks.
- **Status:** PROMOTED
