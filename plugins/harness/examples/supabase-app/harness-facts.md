# Harness facts: example-app (a web app on a hosted Supabase project)

Names only, never values. Read by agents before they work. Replace every line with your project's own facts.

- **Which backend the dev server reaches.** Say whether `.env.local` points at a local, staging or production Supabase project, and which tools may reach it (`scripts/tools/dbq.py`, `scripts/tools/ui-check`, the dev server on port 3000).
- **Read-only by default.** `dbq.py` read commands only. Never `--allow-write-rpc` or `--allow-unlisted-rpc` without the owner's word.
- **Writes only in the developer's own test workspace**, the one `QA_WORKSPACE_ID` names in their `.env.local`. `ui-check ... --allow-write` only there, for a scenario that declares writes.
- **No real contact.** Never send email, SMS, calls or chat messages to real contacts; never move money; never `curl -X POST` a `*.supabase.co` function.
- **Deploys come from the main branch** (`release`). Merge is not deploy: if agents cannot see deploy state, anything needing a deployed function is NOT AVAILABLE.
- **Verify:** `python3 scripts/tools/verify.py --harness|--app|--db --ticket T-n`; the app tier wraps `scripts/tools/check-changed.py`. Never plain `tsc --noEmit` (it checks no files in this layout).
- **Schema:** confirm tables and columns against the project's schema before writing SQL.
- **CLI grants:** only the project's grant tool writes `~/.config/example-app/cli-grants/`; never write, copy, link or remove a grant by hand.
- **Migrations:** `supabase/migrations/` only, with a real rollback. Agents never apply them.
- **Docs:** new docs only in `docs/current`.
- **Env:** agents read `.env.local` through `harness-env` (names only); in a worktree the main checkout's copy is used.
- **Target branch:** PRs go to `release`; agents never merge.
