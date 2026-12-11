# harness-panel

A control panel beside the chat to watch and steer the [`harness`](../harness/README.md) plugin:
which guards are on, what you are working on, what broke and how the week went. Install it next to
`harness`.

```
claude plugin install harness-panel@provetick-marketplace --scope project
```

Or enable `harness-panel@provetick-marketplace` next to `harness` in the repo's `.claude/settings.json`
or the admin's managed settings ([../harness/docs/SETUP.md](../harness/docs/SETUP.md)).

<img src="../harness/assets/panel.svg" width="440" alt="Illustrated harness control panel for a demo project, acme-app: header with version and Autonomy off; all eight safety switches on; six workflow switches with on/ask/deny/off buttons; two open tickets; no hook errors; lessons; last-7-days stats; reports consent yes; the local switches file it writes.">

<sub>An illustration with demo data, not a screenshot. Animated version and the full guide:
[harness README, Control panel](../harness/README.md#control-panel).</sub>

## Opening it

Type `/harness-panel`. It also opens by itself when a session starts in a repo with
`.claude/harness-profile.json`. While open it refreshes every 15 seconds, after each click, and when
you press Refresh.

## What it shows

| Part | What it tells you |
|---|---|
| Header | Project, plugin version against `minVersion`, Autonomy on or off, last refresh; a red `⚠ safety off` line when a safety switch is off |
| SAFETY, WORKFLOW | Every switch: the lit button is the value in force, the label under it where it came from (`local`, `local·main`, `team`, `default`; wide pane only) |
| MY TICKETS | Your open tickets (or ones with no owner yet): phase, mode, verify result, next step |
| HARNESS HEALTH | The newest lines of the hook error log |
| LESSONS | Project and shared lesson counts, the newest titles |
| MY STATS | The last 7 days from this machine's stats log, this project beside all projects |
| Reports | Last sent, admin key, consent (`stale` means run `harness-report consent` once) |

## Switches

A click writes only your own `.claude/switches.local.json` (gitignored; in a worktree with no file
of its own, the main checkout's copy). The team's `.claude/switches.json` is never touched. `on` is
the guard's normal action, `ask` stops for your OK, `deny` blocks, `off` turns it off. Turn a safety
switch back on unless you know why it is off. With `HARNESS_SWITCHES=defaults` set, switches are
locked and drawn as text. The SAFETY group also lists the group switches (`prod_db`, `prod_remote`,
`deploys`, `sends_money`, `secret_files`): on or off, one built-in family each; agents cannot flip them.

## What it reads and writes

It reads files only: the profile, the switch files, the ticket files, the error log and the stats log.
It sends nothing anywhere: reports are separate, encrypted and opt-in. It writes your switches file
when you press a button, plus one count line in your local stats log while `stats` is on.

Versioned on its own (see its `plugin.json`); a new `harness` version does not need a new panel.
