# Admin guide: roll the harness out to everyone

For the office admin. Goal: every employee gets the `harness` plugin on every project (VS Code,
terminal, desktop app) and cannot switch it off. You do it once, with **managed settings**.
Each setting name below links to the official doc that states it.

Managed settings = a policy file that sits above every user and project setting. Nothing in a
person's own files or `--settings` overrides it
([settings precedence](https://code.claude.com/docs/en/settings.md#settings-precedence)).
VS Code and the desktop app read the same files ([settings](https://code.claude.com/docs/en/settings.md)).

## 1. Where the file goes

Save it as `managed-settings.json` in the system folder
([managed-settings](https://code.claude.com/docs/en/managed-settings.md#deploy-a-managed-settings-file)):

| OS | Path |
|---|---|
| macOS | `/Library/Application Support/ClaudeCode/managed-settings.json` |
| Linux and WSL | `/etc/claude-code/managed-settings.json` |
| Windows | `C:\Program Files\ClaudeCode\managed-settings.json` |

Optional: a `managed-settings.d/` folder beside it. MDM and claude.ai "server-managed settings"
(Teams/Enterprise, Owner role) also work
([org plugins](https://code.claude.com/docs/en/plugins/org.md#choose-a-delivery-mechanism)).
Check on one laptop: run `/status`; the `Setting sources` line should say
`Enterprise managed settings (file)`.

## 2. The keys

- `extraKnownMarketplaces`: registers the marketplace; `"autoUpdate": true` keeps it and its
  plugins refreshing, and a managed value cannot be toggled off by users.
- `enabledPlugins`: `"harness@provetick-marketplace": true` force-enables the plugin; users
  disabling it at their own scope does not stop it loading.
  Both: [plugins/org](https://code.claude.com/docs/en/plugins/org.md#require-a-marketplace-and-its-plugins).
- `permissions.defaultMode`: scope is "Any file", value `"auto"` is allowed; `auto` and
  `bypassPermissions` are ignored from project or local files, so use user or managed
  ([settings-reference](https://code.claude.com/docs/en/settings-reference.md)). Users can still
  change it per session with `--permission-mode` or `Shift+Tab`
  ([managed-settings](https://code.claude.com/docs/en/managed-settings.md#what-a-developer-can-change)).
  `permissions.disableBypassPermissionsMode` blocks bypass mode (value not checked here). Whether
  your plan allows auto mode: not confirmed.
- `autoMode`: scope "User or managed". Arrays `environment`, `allow`, `soft_deny`, `hard_deny`;
  put `"$defaults"` in each array you set so you add to the built-in rules
  ([settings-reference](https://code.claude.com/docs/en/settings-reference.md)).
- `viewMode`: `"default"`, `"verbose"` or `"focus"`; scope "Any file", so managed works.
  `--verbose` overrides for one session (same page).
- `statusLine`: `{"type":"command","command":"..."}`; scope "Any file"; when
  `allowManagedHooksOnly` is on, only the managed value runs (same page).

## 3. The marketplace repo

The marketplace repo is `devbox-co/provetick`, a public GitHub repo. Claude Code clones a git
marketplace with git on the person's machine
([plugins/org](https://code.claude.com/docs/en/plugins/org.md#require-a-marketplace-and-its-plugins)),
so a public repo needs no invite and no sign-in to install or update.
Check: `git ls-remote https://github.com/devbox-co/provetick` runs without a prompt.
If you host your own fork privately, each person needs read access to it, then `gh auth login` and
`gh auth setup-git` once, so git can fetch it without a prompt.

## 4. Stop people disabling it

Yes, partly. A managed `enabledPlugins` `true` wins over every other scope, so a person cannot
turn it off; if they try, `/plugin` shows "Disabled in ... but still loads"
([plugins/org](https://code.claude.com/docs/en/plugins/org.md#troubleshoot-policy),
[plugins/loading](https://code.claude.com/docs/en/plugins/loading.md#find-where-a-plugin-is-enabled)).
Optional lockdown, all managed-only: `strictKnownMarketplaces` (allowlist of marketplace sources;
`[]` blocks everything, including the official one) and `disableSideloadFlags`
([control matrix](https://code.claude.com/docs/en/plugins/org.md#control-matrix)).
Limit: a person with admin rights on their own machine can edit the file itself; redeploy it on a
schedule (MDM) ([managed-settings](https://code.claude.com/docs/en/managed-settings.md#what-a-developer-can-change)).
Version pinning: a `github` source takes `"ref"` (a branch, tag or commit SHA), so
`"source": { "source": "github", "repo": "devbox-co/provetick", "ref": "v0.3.0" }`
keeps everyone on one release until the admin moves the ref; pin CI to the same ref so the gate and
the developers run the same code. With a pinned ref, `autoUpdate` only re-reads that ref
([marketplace sources](https://code.claude.com/docs/en/settings-reference.md#allowed-source-types)).

## 5. Ready-to-copy example

```json
{
  "extraKnownMarketplaces": {
    "provetick-marketplace": {
      "source": { "source": "github", "repo": "devbox-co/provetick" },
      "autoUpdate": true
    }
  },
  "enabledPlugins": {
    "harness@provetick-marketplace": true,
    "harness-panel@provetick-marketplace": true
  },
  "permissions": { "defaultMode": "auto" },
  "viewMode": "default",
  "strictKnownMarketplaces": [
    { "source": "github", "repo": "devbox-co/provetick" },
    { "source": "github", "repo": "anthropics/claude-plugins-official" },
    { "source": "skills-dir" }
  ],
  "disableSideloadFlags": true
}
```

Strict JSON (no comments). Drop the last two keys to let people add other
marketplaces. The marketplace key must equal `name` in the repo's `marketplace.json`.
`statusLine` and `autoMode` are left out: `harness-setup --write` sets them per person.

## 6. What NOT to put in it

No secrets: no API keys, tokens (`GITHUB_TOKEN`), passwords, or private keys. The file is readable
on every laptop. Do not set `ANTHROPIC_API_KEY` there. Never put a private key anywhere. No `bypassPermissions` default.

## 7. Cost and tokens per person
Not from the plugin. Use the Claude admin console if your plan has one; or OpenTelemetry
(`CLAUDE_CODE_ENABLE_TELEMETRY`; metrics `claude_code.cost.usage`, `claude_code.token.usage`,
with `user.email`) to your own collector
([monitoring-usage](https://code.claude.com/docs/en/monitoring-usage.md)). That page describes no
built-in per-person cost dashboard. An OTel auth header is a secret: keep it out of the file.

## Stats

This public build ships no stats key, so the encrypted usage report is off. Crash issues and
developer feedback, sent only after each person's consent, arrive as `harness-bug` and
`harness-feedback` issues in the plugin repo (see [REPORTING.md](REPORTING.md)).
