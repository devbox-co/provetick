import { expect, mock, test } from 'claude-code/testing'
import type { On } from 'claude-code'

const PANE = {
  plugin: 'harness-panel',
  component: 'Pane',
  requestId: 'harness-panel',
  props: {
    title: 'Harness',
    isFocused: false,
    bodyColumns: 72,
    placement: 'dock',
    scroll: { offset: 0, bodyRows: 60 },
    view: {},
  },
} as const

const HOME = '/tmp/fake-home'
const PLUGINS = `${HOME}/.claude/plugins`
const INSTALL = `${PLUGINS}/cache/mk/harness/0.1.0`

// The panel's two shell helpers, copied here on purpose (not imported): a change to either,
// such as dropping `umask 077`, fails the tests until it is copied again.
const APPEND_SCRIPT = 'umask 077 && mkdir -p "$1" && printf \'%s\\n\' "$3" >> "$2"'
const REPLACE_SCRIPT = [
  'umask 077',
  'f=$1',
  '[ -L "$f" ] && exit 4',
  'if [ "$2" = absent ]; then [ -e "$f" ] && exit 3; else printf \'%s\' "$3" | cmp -s - "$f" || exit 3; fi',
  'mkdir -p "${f%/*}" || exit 1',
  't="$f.panel-$$.tmp"',
  'printf \'%s\' "$4" > "$t" && mv -f "$t" "$f" && exit 0',
  'rm -f "$t"',
  'exit 1',
].join('\n')

const ticket = (id: string, owner: string, status: string, title: string) =>
  ['---', `id: ${id}`, `title: ${title}`, `owner: ${owner}`, `status: ${status}`, 'phase: implement',
    'mode: standard', 'verify_result: PASS', 'next_action: run verify', '---', '', '# body'].join('\n')

const STATS = `${PLUGINS}/data/harness-mk/stats`
const ev = (at: string, kind: string, project: string, fields: Record<string, unknown> = {}) =>
  JSON.stringify({ at, kind, project, ...fields })

// The vocabularies are stats.KINDS': decision ask|deny|block, result PASSED|FAILED|INCOMPLETE,
// ticket events created|mode|retry|escalate|done|reopened|done_check_fail|…, lesson added|search_hit.
// The fake clock is 2026-12-04 12:00 UTC: the week reaches back into November, and the 28 days
// before it (the session cost baseline) into October.
const statsFiles = (): Record<string, string> => ({
  [`${STATS}/events-2026-12.jsonl`]: [
    ev('2026-12-01T09:00:00Z', 'hook_decision', 'demo', { hook: 'guard-bash', rule: 'main-push', decision: 'deny' }),
    ev('2026-12-01T09:05:00Z', 'hook_decision', 'demo', { hook: 'guard-bash', rule: 'main-push', decision: 'ask' }),
    ev('2026-12-01T09:10:00Z', 'hook_decision', 'demo', { hook: 'guard-bash', rule: 'deploy', decision: 'block' }),
    ev('2026-12-01T09:20:00Z', 'hook_decision', 'other', { hook: 'guard-sql', rule: 'prod-write', decision: 'deny' }),
    '{not json',
    'null',
    '[1, 2]',
    ev('2026-12-02T09:55:00Z', 'verify_run', 'demo', { tier: 'app', result: 'FAILED', seconds: 30 }),
    ev('2026-12-02T10:05:00Z', 'verify_run', 'demo', { tier: 'app', result: 'PASSED', seconds: 29 }),
    ev('2026-12-02T10:10:00Z', 'verify_run', 'demo', { tier: 'harness', result: 'INCOMPLETE', seconds: 3 }),
    ev('2026-12-02T10:15:00Z', 'verify_run', 'demo', { tier: 'harness', result: 'PASSED', seconds: 3 }),
    ev('2026-12-02T10:20:00Z', 'verify_run', 'demo', { tier: 'harness', result: 'PASSED', seconds: 3 }),
    ev('2026-12-02T11:00:00Z', 'ticket_event', 'demo', { event: 'retry', mode: 'standard', reason: 'verify' }),
    ev('2026-12-02T11:05:00Z', 'ticket_event', 'demo', { event: 'escalate', mode: 'standard' }),
    ev('2026-12-02T11:10:00Z', 'ticket_event', 'demo', { event: 'done', mode: 'standard' }),
    ev('2026-12-02T11:15:00Z', 'ticket_event', 'demo', { event: 'done', mode: 'quick' }),
    ev('2026-12-02T11:16:00Z', 'ticket_event', 'demo', { event: 'done_check_fail', mode: 'standard' }),
    ev('2026-12-02T11:17:00Z', 'ticket_event', 'demo', { event: 'reopened', mode: 'standard' }),
    ev('2026-12-02T11:18:00Z', 'ticket_event', 'demo', { event: 'created', mode: 'standard' }),
    ev('2026-12-02T11:20:00Z', 'ticket_event', 'other', { event: 'done', mode: 'standard' }),
    ev('2026-12-02T12:00:00Z', 'session_cost', 'demo', { usd: 2.1, session: 's4' }),
    ev('2026-12-03T08:00:00Z', 'agent_run', 'demo', { agent_type: 'scout' }),
    ev('2026-12-03T08:05:00Z', 'agent_run', 'demo', { agent_type: 'worker', model: 'opus' }),
    ev('2026-12-03T08:10:00Z', 'agent_run', 'other', { agent_type: 'scout' }),
    ev('2026-12-03T09:00:00Z', 'session_cost', 'demo', { usd: 1.0, session: 's1' }),
    ev('2026-12-03T09:30:00Z', 'session_cost', 'demo', { usd: 1.5, session: 's1' }),
    ev('2026-12-03T09:35:00Z', 'session_cost', 'demo', { usd: 1.5, session: 's3' }),
    ev('2026-12-03T09:40:00Z', 'session_cost', 'other', { usd: 2.25, session: 's2' }),
    ev('2026-12-03T10:00:00Z', 'hook_crash', 'other', { component: 'guard-bash', error: 'KeyError' }),
    ev('2026-12-03T10:05:00Z', 'lesson', 'demo', { event: 'added', scope: 'project' }),
    ev('2026-12-03T10:06:00Z', 'lesson', 'demo', { event: 'search_hit', scope: 'shared' }),
    ev('2026-12-03T10:07:00Z', 'lesson', 'other', { event: 'search_hit', scope: 'project' }),
    ev('2026-12-03T10:10:00Z', 'session_start', 'demo', { version: '0.2.0', outdated: false }),
    ev('2026-12-03T10:11:00Z', 'session_start', 'demo', { version: '0.2.0', outdated: false }),
    ev('2026-12-03T10:12:00Z', 'session_start', 'other', { version: '0.2.0', outdated: true }),
    ev('2026-12-03T10:13:00Z', 'ticket_event', 'demo', { event: 'reproduced', mode: 'standard' }),
    ev('2026-12-03T10:14:00Z', 'ticket_event', 'demo', { event: 'grilled', mode: 'standard' }),
    ev('2026-12-03T10:15:00Z', 'ticket_event', 'other', { event: 'grilled', mode: 'standard' }),
    // written last but timed 10:00: summarize sorts by time, so it follows the 09:55 failure
    // (no first try) instead of the 10:05 pass (a first try)
    ev('2026-12-02T10:00:00Z', 'verify_run', 'demo', { tier: 'app', result: 'FAILED', seconds: 31 }),
  ].join('\n') + '\n',
  [`${STATS}/events-2026-11.jsonl`]: [
    ev('2026-11-20T10:00:00Z', 'hook_crash', 'demo', { component: 'too-old', error: 'OldError' }),
    ev('2026-11-20T11:00:00Z', 'session_cost', 'demo', { usd: 1.0, session: 's3' }),
    ev('2026-11-30T10:00:00Z', 'agent_run', 'demo', { agent_type: 'verifier' }),
  ].join('\n') + '\n',
  [`${STATS}/events-2026-10.jsonl`]: [
    ev('2026-10-31T10:00:00Z', 'session_cost', 'demo', { usd: 2.0, session: 's4' }),
  ].join('\n') + '\n',
  [`${STATS}/report-state.json`]: JSON.stringify({ last_sent: '2026-11-28T09:00:00Z', last_until: '2026-11-28T00:00:00Z' }),
})

// A project on disk, in memory: the test has no file system, so these hooks
// stand for the engine beneath the plugin.
function seed(root: string, extra: Record<string, string> = {}): Map<string, string> {
  return new Map<string, string>(Object.entries({
    [`${root}/.claude/harness-profile.json`]: JSON.stringify({ project: 'demo', minVersion: '0.2.0' }),
    [`${root}/.claude/switches.json`]: JSON.stringify({ _readme: ['team'], git_write_prompts: 'on', supabase_cli: 'on' }),
    [`${root}/docs/work/active/T-1.md`]: ticket('T-1', 'casey', 'open', 'Mine and open'),
    [`${root}/docs/work/active/T-2.md`]: ticket('T-2', 'bob', 'open', 'Someone else'),
    [`${root}/docs/work/active/T-3.md`]: ticket('T-3', 'casey', 'done', 'Finished'),
    [`${root}/docs/work/active/T-4.md`]: '---\nid: T-4\ntitle: Nobody owns this\nstatus: open\n---\n',
    [`${root}/docs/brain/lessons/L-project-one.md`]: '---\ntitle: Project lesson one\n---\n',
    [`${PLUGINS}/installed_plugins.json`]: JSON.stringify({
      plugins: { 'harness@mk': [{ scope: 'user', version: '0.1.0', installPath: INSTALL }] },
    }),
    [`${INSTALL}/lessons/INDEX.md`]: '# index',
    [`${INSTALL}/lessons/L-merge.md`]: '---\ntitle: Merge is not deploy\n---\n',
    [`${PLUGINS}/data/harness-mk/errors.jsonl`]: [
      JSON.stringify({ at: '2026-12-04T10:00:00Z', component: 'guard-bash', error: 'KeyError', where: 'guard-bash.py:12' }),
      JSON.stringify({ at: '2026-12-04T11:00:00Z', component: 'guard-files', error: 'ValueError', where: 'guard-files.py:40' }),
    ].join('\n') + '\n',
    ...extra,
  }))
}

type Disk = {
  files: Map<string, string>
  // runs once inside the next REPLACE, before its compare: another writer getting there first
  beforeReplace?: () => void
  // held reads: a path here is read at once, then answered only once its promise resolves;
  // `held` is called as the read is held
  holds?: Map<string, Promise<void>>
  held?: () => void
  scripts?: string[]
  // what `python3 <plugin>/bin/harness-report status` prints (absent: nothing, so the file reads
  // stand); each such run is pushed to `statusRuns`
  status?: string
  statusRuns?: { argv: readonly string[]; cwd?: string; env?: Record<string, string> }[]
}

const ok = (exitCode: number) => ({ value: { exitCode, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } })

// `disk.files` may be swapped between mounts: hooks beneath the plugin are
// registered once, before the test's first call on `$`.
function fakeDisk(on: On, disk: Disk, root: string, commonDir: string, env: Record<string, string> = {}) {
  const files = {
    get: (k: string) => disk.files.get(k),
    has: (k: string) => disk.files.has(k),
    keys: () => disk.files.keys(),
    set: (k: string, v: string) => {
      disk.files.set(k, v)
      versions.set(k, (versions.get(k) ?? 0) + 1)
    },
  }
  const versions = new Map<string, number>()
  mock.env(on, { HOME, ...env })
  const clock = mock.clock(on, { now: Date.UTC(2026, 11, 4, 12, 0, 0) })
  on('session.root', () => ({ value: root }))
  on('fs.exists', (_, e) => ({ value: files.has(e.path) || [...files.keys()].some(k => k.startsWith(`${e.path}/`)) }))
  on('fs.read', async (_, e) => {
    const text = files.get(e.path)
    const hold = disk.holds?.get(e.path)
    if (hold !== undefined) {
      disk.holds?.delete(e.path)
      disk.held?.()
      await hold
    }
    if (text === undefined) return { deny: 'ENOENT' }
    const start = e.offset ?? 0
    return { value: text.slice(start, e.length === undefined ? undefined : start + e.length) }
  })
  on('fs.stat', (_, e) => {
    const text = files.get(e.path)
    if (text === undefined) return { deny: 'ENOENT' }
    return { value: { kind: 'file', size: text.length, mtimeMs: 1000, isLink: false, version: versions.get(e.path) ?? 1 } }
  })
  on('fs.list', (_, e) => {
    const prefix = `${e.path}/`
    const names = new Map<string, 'file' | 'dir'>()
    for (const key of files.keys()) {
      if (!key.startsWith(prefix)) continue
      const rest = key.slice(prefix.length)
      const name = rest.split('/')[0] ?? rest
      names.set(name, rest.includes('/') ? 'dir' : 'file')
    }
    if (names.size === 0) return { deny: 'ENOENT' }
    return {
      value: [...names].map(([name, kind]) => ({
        name, kind, size: files.get(prefix + name)?.length ?? 0, mtimeMs: name.includes('merge') ? 2000 : 1000, isLink: false,
      })),
    }
  })
  on('fs.write', () => ({ deny: 'the panel writes through its shell helpers only' }))
  on('process.run', (_, e) => {
    if (e.argv[0] === '/bin/sh') {
      const script = e.argv[2] ?? ''
      disk.scripts?.push(script)
      // /bin/sh -c APPEND sh <dir> <file> <line>
      if (e.argv[1] === '-c' && script === APPEND_SCRIPT) {
        const [file, line] = [e.argv[5] ?? '', e.argv[6] ?? '']
        files.set(file, `${files.get(file) ?? ''}${line}\n`)
        return ok(0)
      }
      // /bin/sh -c REPLACE sh <file> <absent|present> <text read> <new text>
      if (e.argv[1] === '-c' && script === REPLACE_SCRIPT) {
        const [file, state, before, text] = [e.argv[4] ?? '', e.argv[5] ?? '', e.argv[6] ?? '', e.argv[7] ?? '']
        const race = disk.beforeReplace
        disk.beforeReplace = undefined
        race?.()
        if (state === 'absent' ? files.has(file) : files.get(file) !== before) return ok(3)
        files.set(file, text)
        return ok(0)
      }
      return { deny: 'unexpected shell script' }
    }
    const args = e.argv.join(' ')
    if (e.argv[0] === 'python3' && (e.argv[1] ?? '').endsWith('/bin/harness-report')) {
      disk.statusRuns?.push({ argv: e.argv, cwd: e.init?.cwd, env: e.init?.env })
      return { value: { exitCode: 0, stdout: disk.status ?? '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
    }
    const stdout = args.includes('--git-common-dir')
      ? `${commonDir}\n`
      : args.includes('config') ? 'user.name Casey\nuser.email casey@example.com\n' : ''
    return { value: { exitCode: 0, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
  })
  return clock
}

test('the pane shows the switches and a press writes switches.local.json, on terminal, vscode and desktop', async ($, on) => {
  const disk: Disk = { files: new Map<string, string>(), scripts: [] }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  for (const surface of ['terminal', 'vscode', 'desktop'] as const) {
    const files = seed('/proj', {
      '/proj/.claude/switches.local.json': JSON.stringify({ ticket_owner: 'casey', autonomy: 'on' }),
    })
    disk.files = files
    const ui = await $.ui.mount({ ...PANE, surface })
    await ui.press({ key: 'refresh' })

    expect(await ui.find({ type: 'Text', text: /egress_guard/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /hard_stops/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /docs_location/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /AUTONOMY ON/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /v0\.1\.0 < min 0\.2\.0/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /Mine and open/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /Someone else/ })).toBeUndefined()
    expect(await ui.find({ type: 'Text', text: /Finished/ })).toBeUndefined()
    // a blank owner counts as mine; its empty verify and next fields draw nothing
    expect(await ui.find({ type: 'Text', text: /Nobody owns this/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /2 errors/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /guard-files/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /Merge is not deploy/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /1 project · 1 shared/ })).toBeDefined()
    // ask is offered only where the hook reads it
    expect(await ui.find({ type: 'Button', key: 'sw:egress_guard:ask' })).toBeDefined()
    expect(await ui.find({ type: 'Button', key: 'sw:prompt_secrets:ask' })).toBeUndefined()

    await ui.press({ key: 'sw:egress_guard:off' })

    const written = JSON.parse(files.get('/proj/.claude/switches.local.json') ?? '{}')
    expect(written).toEqual({ ticket_owner: 'casey', autonomy: 'on', egress_guard: 'off' })
    expect(files.get('/proj/.claude/switches.local.json')?.endsWith('}\n')).toBe(true)
    expect(await ui.find({ type: 'Text', text: /safety off: egress_guard/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /egress_guard = off/ })).toBeDefined()
    await ui.unmount()
  }
  // every write went through the two helpers, each under umask 077
  expect(disk.scripts?.length).toBeGreaterThan(0)
  expect(disk.scripts?.every(s => s.startsWith('umask 077'))).toBe(true)
})

test('in a worktree with no local file, the write goes to the main checkout', async ($, on) => {
  const files = seed('/wt')
  fakeDisk(on, { files }, '/wt', '/main/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  expect(await ui.find({ type: 'Text', text: /main checkout/ })).toBeDefined()

  await ui.press({ key: 'sw:git_write_prompts:off' })

  expect(JSON.parse(files.get('/main/.claude/switches.local.json') ?? '{}')).toEqual({ git_write_prompts: 'off' })
  expect(files.has('/wt/.claude/switches.local.json')).toBe(false)
  await ui.unmount()
})

test('a local file that is not a JSON object is left alone', async ($, on) => {
  const files = seed('/proj', { '/proj/.claude/switches.local.json': '{ broken' })
  fakeDisk(on, { files }, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  await ui.press({ key: 'sw:hard_stops:ask' })

  expect(files.get('/proj/.claude/switches.local.json')).toBe('{ broken')
  expect(await ui.find({ type: 'Text', text: /not a JSON object/ })).toBeDefined()
  await ui.unmount()
})

test('a key another writer adds while a press writes is kept: the write retries on the new file', async ($, on) => {
  const path = '/proj/.claude/switches.local.json'
  const disk: Disk = { files: seed('/proj', { [path]: JSON.stringify({ autonomy: 'on' }) }) }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  // a hook (or an editor) writes the file between the panel's read and its replace
  disk.beforeReplace = () => disk.files.set(path, JSON.stringify({ autonomy: 'on', docs_location: 'off' }))

  await ui.press({ key: 'sw:egress_guard:ask' })

  expect(JSON.parse(disk.files.get(path) ?? '{}')).toEqual({ autonomy: 'on', docs_location: 'off', egress_guard: 'ask' })
  expect(await ui.find({ type: 'Text', text: /egress_guard = ask/ })).toBeDefined()
  await ui.unmount()
})

test('two quick presses both land: neither drops the other one\'s key', async ($, on) => {
  const path = '/proj/.claude/switches.local.json'
  const disk: Disk = { files: seed('/proj', { [path]: JSON.stringify({ autonomy: 'on' }) }) }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })

  await Promise.all([ui.press({ key: 'sw:egress_guard:off' }), ui.press({ key: 'sw:docs_location:off' })])

  expect(JSON.parse(disk.files.get(path) ?? '{}')).toEqual({ autonomy: 'on', egress_guard: 'off', docs_location: 'off' })
  await ui.unmount()
})

test('a refresh that started first and ends last does not draw over the newer one', async ($, on) => {
  const profile = '/proj/.claude/harness-profile.json'
  let release = () => {}
  const disk: Disk = { files: seed('/proj'), holds: new Map() }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  expect(await ui.find({ type: 'Text', text: /^demo$/ })).toBeDefined()

  // the older refresh reads the profile while it still says "old-name", then waits there
  disk.files.set(profile, JSON.stringify({ project: 'old-name' }))
  disk.holds?.set(profile, new Promise<void>(resolve => { release = resolve }))
  const isHeld = new Promise<void>(resolve => { disk.held = resolve })
  const older = ui.press({ key: 'refresh' })
  await isHeld
  // the newer one starts after it and finishes first, reading "new-name"
  disk.files.set(profile, JSON.stringify({ project: 'new-name' }))
  await ui.press({ key: 'refresh' })
  expect(await ui.find({ type: 'Text', text: /^new-name$/ })).toBeDefined()

  release()
  await older
  expect(await ui.find({ type: 'Text', text: /^new-name$/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /^old-name$/ })).toBeUndefined()
  await ui.unmount()
})

test('a value the switch has no button for is shown, and counts as the hook reads it', async ($, on) => {
  const files = seed('/proj', {
    '/proj/.claude/switches.local.json': JSON.stringify({ prompt_secrets: 'ask', completion_gate: 'deny', autonomy: 'ask' }),
  })
  fakeDisk(on, { files }, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })

  expect((await ui.find({ key: 'sw:prompt_secrets:value' }))?.text).toBe(' ask ')
  expect(await ui.find({ type: 'Text', text: /"ask" acts as on here/ })).toBeDefined()
  expect((await ui.find({ key: 'sw:completion_gate:value' }))?.text).toBe(' deny ')
  // autonomy is read as == "on": ask there is off
  expect((await ui.find({ key: 'sw:autonomy:value' }))?.text).toBe(' ask ')
  expect(await ui.find({ type: 'Text', text: /"ask" acts as off here/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /AUTONOMY off/ })).toBeDefined()
  // the safety tally: all thirteen on (ask is on; the five group switches default on); workflow:
  // git_write_prompts (team on), completion_gate (deny acts as on), verifier_format, docs_location,
  // stats = 5 of 6 (autonomy is off by default)
  expect(await ui.find({ type: 'Text', text: /^13\/13 on$/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /^5\/6 on$/ })).toBeDefined()
  // a group switch has on and off only (the hooks read it as == "off")
  expect(await ui.find({ type: 'Button', key: 'sw:prod_db:off' })).toBeDefined()
  expect(await ui.find({ type: 'Button', key: 'sw:prod_db:ask' })).toBeUndefined()
  expect(await ui.find({ type: 'Text', text: /safety off/ })).toBeUndefined()
  // the buttons are still the switch's own two
  expect(await ui.find({ type: 'Button', key: 'sw:prompt_secrets:on' })).toBeDefined()
  expect(await ui.find({ type: 'Button', key: 'sw:prompt_secrets:ask' })).toBeUndefined()
  await ui.unmount()
})

test('with HARNESS_SWITCHES=defaults the switches are locked, and nothing is written', async ($, on) => {
  const files = seed('/proj', { '/proj/.claude/switches.local.json': JSON.stringify({ egress_guard: 'off' }) })
  const disk: Disk = { files, scripts: [] }
  fakeDisk(on, disk, '/proj', '/proj/.git', { HARNESS_SWITCHES: 'defaults' })
  for (const surface of ['terminal', 'desktop'] as const) {
    const ui = await $.ui.mount({ ...PANE, surface })
    await ui.press({ key: 'refresh' })
    expect(await ui.find({ type: 'Text', text: /Switches locked: HARNESS_SWITCHES=defaults/ })).toBeDefined()
    expect(await ui.find({ type: 'Button', key: 'sw:hard_stops:on' })).toBeUndefined()
    expect(await ui.find({ type: 'Button', key: 'sw:egress_guard:off' })).toBeUndefined()
    expect(await ui.find({ key: 'sw:hard_stops:on:locked' })).toBeDefined()
    // the hooks ignore the local file, so the value drawn is the default
    expect(await ui.find({ type: 'Text', text: /safety off/ })).toBeUndefined()
    await ui.unmount()
  }
  expect(disk.scripts).toEqual([])
})

test('profile paths that leave the project are refused, and text from files is drawn clean', async ($, on) => {
  const files = seed('/proj', {
    '/proj/.claude/harness-profile.json': JSON.stringify({ project: 'demo', paths: { work: '../elsewhere', lessons: '/etc/lessons' } }),
    '/elsewhere/active/T-9.md': ticket('T-9', 'casey', 'open', 'Outside the project'),
    '/etc/lessons/L-x.md': '---\ntitle: Outside lesson\n---\n',
    '/proj/docs/work/active/T-5.md': ticket('T-5', 'casey', 'open', 'Bell\u0007 and \u001b[31mred\u001b[0m'),
    [`${PLUGINS}/data/harness-mk/errors.jsonl`]:
      JSON.stringify({ at: '2026-12-04T10:00:00Z', component: 'guard\u001b]0;x\u0007-bash', error: 'Key‮Error', where: 'w' }) + '\n',
  })
  fakeDisk(on, { files }, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })

  expect(await ui.find({ type: 'Text', text: /paths\.work leaves the project \(\.\.\): docs\/work used/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /paths\.lessons is outside the project: docs\/brain\/lessons used/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /Outside the project/ })).toBeUndefined()
  expect(await ui.find({ type: 'Text', text: /Outside lesson/ })).toBeUndefined()
  expect(await ui.find({ type: 'Text', text: /Bell and \[31mred\[0m/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /guard\]0;x-bash/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /^KeyError/ })).toBeDefined()
  expect(await ui.findAll({ type: 'Text', text: /[\u0000-\u001f\u007f-\u009f‮]/ })).toEqual([])
  await ui.unmount()
})

test('narrow, widget and auto-opened inline seats draw on every surface', async ($, on) => {
  const files = seed('/proj', { ...statsFiles(), '/proj/.claude/switches.local.json': JSON.stringify({ egress_guard: 'off' }) })
  const clock = fakeDisk(on, { files }, '/proj', '/proj/.git')
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('command.register', () => ({ value: { command: 'harness-panel' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  for (const surface of ['terminal', 'vscode', 'desktop'] as const) {
    const narrow = await $.ui.mount({ ...PANE, surface, props: { ...PANE.props, bodyColumns: 40 } })
    await narrow.press({ key: 'refresh' })
    expect(await narrow.find({ type: 'Text', text: /secret_scan_commits/ })).toBeDefined()
    expect(await narrow.find({ type: 'Button', key: 'sw:secret_scan_commits:off' })).toBeDefined()
    expect(await narrow.find({ type: 'Text', text: /safety off: egress_guard/ })).toBeDefined()
    expect((await narrow.find({ key: 'stat:cost:all' }))?.text).toBe('$4.35')
    expect((await narrow.find({ key: 'stat:verify:project' }))?.text).toBe('33%')
    await narrow.unmount()

    const widget = await $.ui.mount({ ...PANE, surface, props: { ...PANE.props, placement: 'widget' } })
    expect(await widget.find({ type: 'Text', text: /1 guard off/ })).toBeDefined()
    expect(await widget.find({ type: 'Button', key: 'sw:hard_stops:on' })).toBeUndefined()
    await widget.unmount()
  }

  // opened by itself at session start and seated inline: a glance, not the full tree
  await $.session.start({ cwd: '/proj', surface: 'terminal', isInteractive: true })
  await clock.settle()
  const inline = { ...PANE, surface: 'terminal', props: { ...PANE.props, placement: 'inline' } } as const
  const glance = await $.ui.mount(inline)
  expect(await glance.find({ type: 'Text', text: /harness-panel for all/ })).toBeDefined()
  expect(await glance.find({ type: 'Button', key: 'sw:hard_stops:on' })).toBeUndefined()
  await glance.unmount()

  // asked for with /harness-panel: the full tree, inline too
  await $.command.run({
    command: 'harness-panel',
    args: '',
    origin: { kind: 'composer' },
    presentation: { isFullscreen: false, columns: 120 },
  })
  const full = await $.ui.mount(inline)
  expect(await full.find({ type: 'Button', key: 'sw:hard_stops:on' })).toBeDefined()
  await full.unmount()
})

test('my stats: the last 7 days for this project and all, on terminal and vscode', async ($, on) => {
  const disk: Disk = { files: new Map<string, string>() }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  for (const surface of ['terminal', 'vscode'] as const) {
    disk.files = seed('/proj', statsFiles())
    const ui = await $.ui.mount({ ...PANE, surface })
    await ui.press({ key: 'refresh' })

    expect(await ui.find({ type: 'Text', text: /MY STATS · last 7 days/ })).toBeDefined()
    // 43 lines read: 3 bad ones, and 3 before the week (2 of them the cost baseline)
    expect(await ui.find({ type: 'Text', text: /^37 events$/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /Hard stops fired/ })).toBeDefined()
    const stat = async (id: string, scope: 'project' | 'all') => (await ui.find({ key: `stat:${id}:${scope}` }))?.text
    // deny, ask and block in demo: each a stop; prod-write is another project's
    expect([await stat('stops', 'project'), await stat('stops', 'all')]).toEqual(['3', '4'])
    expect(await ui.find({ type: 'Text', text: /main-push 2 · deploy 1$/ })).toBeDefined()
    // by time: app 09:55 FAILED (first try), 10:00 FAILED, 10:05 PASSED (both after a failure);
    // harness INCOMPLETE (first try), PASSED (after it), PASSED (first try) = 1 of 3
    expect(await stat('verify', 'project')).toBe('33% (1/3)')
    expect([await stat('retries', 'project'), await stat('retries', 'all')]).toEqual(['1 · 1', '1 · 1'])
    // done_check_fail, reopened and created are not done
    expect([await stat('done', 'project'), await stat('done', 'all')]).toEqual(['2', '3'])
    expect(await ui.find({ type: 'Text', text: /quick 1 · standard 1/ })).toBeDefined()
    // two in December and one on 30 November
    expect([await stat('agents', 'project'), await stat('agents', 'all')]).toEqual(['3', '4'])
    // each line adds its rise over the session's earlier highest, the 28 days before the
    // week included: s1 1.00 + 0.50, s3 1.50 - 1.00 (20 Nov), s4 2.10 - 2.00 (31 Oct) = 2.10;
    // all adds s2 2.25
    expect([await stat('cost', 'project'), await stat('cost', 'all')]).toEqual(['$2.10', '$4.35'])
    // the 20 November crash is outside the week; the bad lines are skipped
    expect([await stat('crashes', 'project'), await stat('crashes', 'all')]).toEqual(['0', '1'])
    // a search_hit is a lesson reused, not added
    expect([await stat('lessons', 'project'), await stat('lessons', 'all')]).toEqual(['1 · 1', '1 · 2'])
    // created, done_check_fail, reproduced, grilled, session_start; reopened is not shown
    expect([await stat('created', 'project'), await stat('created', 'all')]).toEqual(['1', '1'])
    expect([await stat('dcf', 'project'), await stat('dcf', 'all')]).toEqual(['1', '1'])
    expect([await stat('process', 'project'), await stat('process', 'all')]).toEqual(['reproduced 1 · grilled 1', '1 · 2'])
    expect([await stat('sessions', 'project'), await stat('sessions', 'all')]).toEqual(['2', '3'])
    expect(await ui.find({ type: 'Text', text: /reopened/i })).toBeUndefined()
    // no keys/stats-admin.pub in the plugin: nothing leaves the machine
    expect(await ui.find({ type: 'Text', text: /Reports: last sent .*key missing/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /2026-11-28T09:00:00Z/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /consent no/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /harness-report consent/ })).toBeDefined()
    expect(await ui.find({ type: 'Button', key: 'sw:stats:off' })).toBeDefined()
    await ui.unmount()
  }

  // consent.json with consented_at, and the admin key in the plugin
  disk.files = seed('/proj', {
    ...statsFiles(),
    [`${STATS}/consent.json`]: JSON.stringify({ consented_at: '2026-11-01T00:00:00Z' }),
    [`${INSTALL}/keys/stats-admin.pub`]: '-----BEGIN PUBLIC KEY-----\n',
  })
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  expect(await ui.find({ type: 'Text', text: /consent yes/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /harness-report consent/ })).toBeUndefined()
  expect(await ui.find({ type: 'Text', text: /key ok/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /key missing/ })).toBeUndefined()
  await ui.unmount()

  // a consent file whose consented_at is empty is no consent (harness-report reads it so)
  disk.files = seed('/proj', { ...statsFiles(), [`${STATS}/consent.json`]: JSON.stringify({ consented_at: '' }) })
  const again = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await again.press({ key: 'refresh' })
  expect(await again.find({ type: 'Text', text: /consent no/ })).toBeDefined()
  await again.unmount()
})

test('the Reports line is harness-report status when it runs, the files otherwise', async ($, on) => {
  const disk: Disk = { files: new Map<string, string>(), statusRuns: [] }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  const tool = `${INSTALL}/bin/harness-report`
  // the files say consent yes and key ok; harness-report knows better (the key changed)
  disk.files = seed('/proj', {
    ...statsFiles(),
    [`${STATS}/consent.json`]: JSON.stringify({ consented_at: '2026-11-01T00:00:00Z' }),
    [`${INSTALL}/keys/stats-admin.pub`]: '-----BEGIN PUBLIC KEY-----\n',
    [tool]: '#!/usr/bin/env python3\n',
  })
  disk.status = 'harness stats: consent stale, last sent 2026-11-28, key mismatch\n'
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  expect(await ui.find({ type: 'Text', text: /last sent 2026-11-28 · key mismatch · consent stale/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /harness-report consent/ })).toBeDefined()
  const run = disk.statusRuns?.at(-1)
  expect(run?.argv).toEqual(['python3', tool, 'status'])
  expect(run?.cwd).toBe('/proj')
  expect(run?.env).toEqual({ CLAUDE_PLUGIN_DATA: `${PLUGINS}/data/harness-mk` })
  await ui.unmount()

  // a line it does not know: the file reads stand
  disk.status = 'harness stats: status unavailable\n'
  const again = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await again.press({ key: 'refresh' })
  expect(await again.find({ type: 'Text', text: /key ok · consent yes/ })).toBeDefined()
  await again.unmount()

  // consent yes, key ok from harness-report: no hint
  disk.status = 'harness stats: consent yes, last sent never, key ok\n'
  const yes = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await yes.press({ key: 'refresh' })
  expect(await yes.find({ type: 'Text', text: /last sent never · key ok · consent yes/ })).toBeDefined()
  expect(await yes.find({ type: 'Text', text: /harness-report consent/ })).toBeUndefined()
  await yes.unmount()
})

test('no stats files: the section says so and the report line reads never', async ($, on) => {
  fakeDisk(on, { files: seed('/proj') }, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  expect(await ui.find({ type: 'Text', text: /No stats recorded yet/ })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: /last sent never · key missing · consent no/ })).toBeDefined()
  await ui.unmount()
})

test('a switch press appends one switch_change line; none while stats is off', async ($, on) => {
  const files = seed('/proj', statsFiles())
  fakeDisk(on, { files }, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  const file = `${STATS}/events-2026-12.jsonl`
  const before = files.get(file) ?? ''

  await ui.press({ key: 'sw:completion_gate:off' })

  const added = (files.get(file) ?? '').slice(before.length)
  expect(added.endsWith('\n')).toBe(true)
  expect(added.trim().split('\n')).toHaveLength(1)
  // stats.py writes its keys sorted
  expect(added).toBe(
    '{"at":"2026-12-04T12:00:00Z","kind":"switch_change","project":"demo","source":"panel","switch":"completion_gate","value":"off"}\n',
  )

  // turning stats off records nothing, and nothing after it either
  await ui.press({ key: 'sw:stats:off' })
  await ui.press({ key: 'sw:docs_location:off' })
  expect(files.get(file)).toBe(before + added)
  expect(await ui.find({ type: 'Text', text: /recording off/ })).toBeDefined()

  // back on: recorded again
  await ui.press({ key: 'sw:stats:on' })
  const last = (files.get(file) ?? '').trim().split('\n').pop() ?? ''
  expect(JSON.parse(last)).toMatchObject({ kind: 'switch_change', switch: 'stats', value: 'on', source: 'panel' })
  await ui.unmount()
})

test('with no stats folder yet, the first press creates the month file in the data dir', async ($, on) => {
  const files = seed('/proj')
  const disk: Disk = { files, scripts: [] }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  await ui.press({ key: 'refresh' })
  await ui.press({ key: 'sw:hard_stops:ask' })
  expect(JSON.parse(files.get(`${STATS}/events-2026-12.jsonl`) ?? '{}')).toMatchObject({ switch: 'hard_stops', value: 'ask' })
  // created under umask 077 (dir 0700, file 0600), as stats.py creates them
  expect(disk.scripts).toContain(APPEND_SCRIPT)
  await ui.unmount()
})

test('a project name with spaces or other characters is written and matched as stats.py names it', async ($, on) => {
  const disk: Disk = { files: new Map<string, string>() }
  fakeDisk(on, disk, '/proj', '/proj/.git')
  for (const [raw, name] of [
    ['my demo', 'my-demo'],
    // one '-' per code point, as Python counts them: the rocket is one, not two
    ['  café 🚀 x  ', 'caf----x'],
    ['a'.repeat(70), 'a'.repeat(64)],
    ['***', 'unknown'],
  ] as const) {
    const files = seed('/proj', {
      ...statsFiles(),
      '/proj/.claude/harness-profile.json': JSON.stringify({ project: raw }),
      [`${STATS}/events-2026-11.jsonl`]: [
        ev('2026-12-01T09:00:00Z', 'hook_decision', name, { hook: 'guard-bash', rule: 'main-push', decision: 'deny' }),
        ev('2026-12-01T09:00:00Z', 'hook_decision', raw, { hook: 'guard-bash', rule: 'main-push', decision: 'deny' }),
      ].join('\n') + '\n',
    })
    disk.files = files
    const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
    await ui.press({ key: 'refresh' })
    // only the line under the sanitised name is this project's
    expect((await ui.find({ key: 'stat:stops:project' }))?.text).toBe('1')
    const file = `${STATS}/events-2026-12.jsonl`
    const before = files.get(file) ?? ''
    await ui.press({ key: 'sw:verifier_format:off' })
    expect(JSON.parse((files.get(file) ?? '').slice(before.length))).toMatchObject({ project: name, switch: 'verifier_format' })
    await ui.unmount()
  }
})
