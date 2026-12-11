import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type {
  HarnessPanelError,
  HarnessPanelLevel,
  HarnessPanelNotice,
  HarnessPanelSnapshot,
  HarnessPanelStats,
  HarnessPanelStatsSide,
  HarnessPanelSwitch,
  HarnessPanelTicket,
} from '../types'

type $ = EngineInterface

const PANE = 'harness-panel'
const TITLE = 'Harness'
const REFRESH_MS = 15000

// Change the tag when the snapshot's fields change: a reload then declines what
// the older code stored instead of drawing it with missing fields.
const snapshot = atom({ plugin: 'harness-panel', key: 'snapshot' } as const, null, {
  shape: 'snap-4',
})
const notice = atom({ plugin: 'harness-panel', key: 'notice' } as const, null)
// Set when the pane opened by itself at session start: seated inline above the
// prompt (a terminal outside fullscreen) it then draws a glance, not ~60 rows.
const autoOpened = atom({ plugin: 'harness-panel', key: 'autoOpened' } as const, false)

// ---------------------------------------------------------------------------
// The switches the harness reads (harness_lib/hookio.py DEFAULT_SWITCHES).
// `levels` are the values the hook that reads the switch acts on: a switch read
// through `level_decision` takes ask and deny; one read as `== "off"` (or, for
// autonomy, `== "on"`) only knows on and off, so ask would do nothing there.
// ---------------------------------------------------------------------------

type SwitchSpec = Omit<HarnessPanelSwitch, 'value' | 'acts' | 'source'> & { fallback: HarnessPanelLevel }

const FOUR: HarnessPanelLevel[] = ['on', 'ask', 'deny', 'off']
const TWO: HarnessPanelLevel[] = ['on', 'off']

const SWITCHES: SwitchSpec[] = [
  { name: 'hard_stops', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Main switch for the production, deploy and send groups' },
  { name: 'prod_db', group: 'safety', fallback: 'on', levels: TWO,
    description: 'Production database: ask before prod writes, destructive SQL, other DB hosts' },
  { name: 'prod_remote', group: 'safety', fallback: 'on', levels: TWO,
    description: 'Production servers: profile rules for ssh, remote docker, cloud CLIs' },
  { name: 'deploys', group: 'safety', fallback: 'on', levels: TWO,
    description: 'Deploys: ask before pushes/merges to main and releases to users' },
  { name: 'sends_money', group: 'safety', fallback: 'on', levels: TWO,
    description: 'Real sends & money: ask before email, SMS, chat and payment calls' },
  { name: 'secret_files', group: 'safety', fallback: 'on', levels: TWO,
    description: 'Secret files: block reading read-protected files' },
  { name: 'git_destructive', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Block stash, reset --hard, clean -f and force push' },
  { name: 'install_guard', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Ask before installing packages or plugins' },
  { name: 'egress_guard', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Block secrets or the env file in outgoing requests' },
  { name: 'prompt_secrets', group: 'safety', fallback: 'on', levels: TWO,
    description: 'Block a prompt that holds a pasted secret' },
  { name: 'self_protect', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Ask before shell writes to harness control files' },
  { name: 'secret_scan_writes', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Refuse a file write or command holding a secret' },
  { name: 'secret_scan_commits', group: 'safety', fallback: 'on', levels: FOUR,
    description: 'Refuse a commit whose staged diff holds a secret' },
  { name: 'autonomy', group: 'workflow', fallback: 'off', levels: TWO,
    description: 'Owner pre-approves routine work (read by Claude)' },
  { name: 'git_write_prompts', group: 'workflow', fallback: 'off', levels: FOUR,
    description: 'Ask before git add/commit/push/branch, gh pr create' },
  { name: 'completion_gate', group: 'workflow', fallback: 'on', levels: TWO,
    description: 'Stop a "done" reply while the done-check fails' },
  { name: 'verifier_format', group: 'workflow', fallback: 'on', levels: TWO,
    description: "Hold the verifier's report to its five headings" },
  { name: 'docs_location', group: 'workflow', fallback: 'on', levels: TWO,
    description: 'Refuse new .md files outside the allowed places' },
  { name: 'stats', group: 'workflow', fallback: 'on', levels: TWO,
    description: 'Count harness events locally (no prompts, code or paths)' },
]

const LEVELS = new Set<string>(['on', 'off', 'ask', 'deny'])
const CLOSED = new Set(['done', 'archived', 'closed', 'cancelled', 'canceled'])
const FM_LINE = /^([a-z_]+):(?: (.*))?$/
const MAX_TICKET_FILES = 30
const MAX_TICKETS = 8
const ERROR_TAIL_BYTES = 65536
const STATS_TAIL_BYTES = 1048576
const STATS_MAX_LINES = 5000
const STATS_WINDOW_MS = 7 * 24 * 60 * 60 * 1000
// stats.summarize: session_cost lines this far before the window set each session's baseline
const STATS_BASELINE_MS = 28 * 24 * 60 * 60 * 1000
const WRITE_TRIES = 3

// ---------------------------------------------------------------------------
// Small readers. Every `$` call is caught: a file that is missing or refused
// reads as absent, so the panel draws what it could read.
// ---------------------------------------------------------------------------

const join = (...parts: string[]) =>
  parts
    .filter(p => p !== '')
    .join('/')
    .replace(/\/{2,}/g, '/')

const dirname = (path: string) => {
  const cut = path.replace(/\/+$/, '').lastIndexOf('/')
  return cut <= 0 ? '/' : path.slice(0, cut)
}

const basename = (path: string) => path.replace(/\/+$/, '').split('/').pop() ?? path

async function readText($: $, path: string, length?: number): Promise<string | null> {
  try {
    const got = await (length === undefined ? $.fs.read(path) : $.fs.read(path, { length }))
    return typeof got === 'string' ? got : null
  } catch {
    return null
  }
}

async function readJson($: $, path: string): Promise<Record<string, unknown> | null> {
  const text = await readText($, path)
  if (text === null) return null
  try {
    const data: unknown = JSON.parse(text)
    return data !== null && typeof data === 'object' && !Array.isArray(data)
      ? (data as Record<string, unknown>)
      : null
  } catch {
    return null
  }
}

async function exists($: $, path: string): Promise<boolean> {
  try {
    return await $.fs.exists(path)
  } catch {
    return false
  }
}

async function list($: $, path: string) {
  try {
    return await $.fs.list(path)
  } catch {
    return []
  }
}

async function git($: $, root: string, args: string[]): Promise<string | null> {
  try {
    const ran = await $.process.run(['git', '-C', root, ...args], { timeoutMs: 3000 })
    return ran.exitCode === 0 ? ran.stdout.trim() : null
  } catch {
    return null
  }
}

const str = (value: unknown) => (typeof value === 'string' ? value : '')

// Text read from files is drawn without its control characters (C0, DEL, C1) or bidi
// overrides: a ticket title or a log line cannot move the cursor or recolour the pane.
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g
const clean = (value: unknown) => str(value).replace(/[\t\n\r]+/g, ' ').replace(CONTROL, '')

// Python's truthiness, for the JSON values stats.py and harness-report test with `or` / bool().
function pyTruthy(value: unknown): boolean {
  if (value === null || value === undefined || value === false || value === 0 || value === '') return false
  if (Array.isArray(value)) return value.length > 0
  if (typeof value === 'object') return Object.keys(value).length > 0
  return true
}

// stats.project_name: the profile's "project" when truthy (Python's str() of it), else the
// folder name; every character outside [A-Za-z0-9_.:-] becomes '-' (per code point, as Python
// counts them), cut to 64, '-' stripped from both ends, 'unknown' when nothing is left.
function projectName(raw: unknown, root: string): string {
  const named =
    typeof raw === 'string' ? raw
    : typeof raw === 'boolean' ? (raw ? 'True' : '')
    : typeof raw === 'number' && Number.isFinite(raw) && raw !== 0 ? String(raw)
    : ''
  const name = (named || basename(root))
    .replace(/[^A-Za-z0-9_.:-]/gu, '-')
    .slice(0, 64)
    .replace(/^-+|-+$/g, '')
  return name || 'unknown'
}

// A folder named in the profile, relative to the project root. An absolute path inside the
// root is made relative; one outside it, a `..` segment or a control character is refused
// and the default is used, with the reason drawn as a profile problem.
function profileRel(raw: unknown, fallback: string, root: string): { rel: string; problem: string | null } {
  let text = str(raw).trim()
  if (text === '') return { rel: fallback, problem: null }
  if (/[\u0000-\u001f\u007f-\u009f]/.test(text)) return { rel: fallback, problem: 'holds a control character' }
  if (text.startsWith('/')) {
    const base = root === '/' ? '/' : `${root}/`
    if (!text.startsWith(base)) return { rel: fallback, problem: 'is outside the project' }
    text = text.slice(base.length)
  }
  const parts = text.split('/').filter(p => p !== '' && p !== '.')
  if (parts.includes('..')) return { rel: fallback, problem: 'leaves the project (..)' }
  return { rel: parts.length === 0 ? fallback : parts.join('/'), problem: null }
}
const obj = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

function versionTuple(v: string): number[] {
  const out = String(v)
    .split('.')
    .slice(0, 3)
    .map(part => {
      const digits = part.replace(/\D/g, '')
      return digits === '' ? 0 : Number(digits)
    })
  while (out.length < 3) out.push(0)
  return out
}

function isOlder(have: string, want: string): boolean {
  const a = versionTuple(have)
  const b = versionTuple(want)
  for (let i = 0; i < 3; i++) {
    const x = a[i] ?? 0
    const y = b[i] ?? 0
    if (x !== y) return x < y
  }
  return false
}

// hookio.main_checkout_file: this checkout's file when it exists, else the main
// checkout's (dirname of git's common dir) in a worktree. For a write, the same
// rule with "exists" dropped for the main copy: hookio reads it once it is there.
type LocalFile = { path: string; note: string | null; isMain: boolean; exists: boolean }

async function localSwitchesFile($: $, root: string): Promise<LocalFile> {
  const own = join(root, '.claude', 'switches.local.json')
  if (await exists($, own)) return { path: own, note: null, isMain: false, exists: true }
  const common = await git($, root, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  if (common === null || common === '') {
    return {
      path: own,
      note: 'git could not name the main checkout: writes go in the project root',
      isMain: false,
      exists: false,
    }
  }
  const absolute = common.startsWith('/') ? common : join(root, common)
  const main = dirname(absolute)
  if (main === root.replace(/\/+$/, '')) {
    return { path: own, note: null, isMain: false, exists: false }
  }
  const path = join(main, '.claude', 'switches.local.json')
  return {
    path,
    note: 'worktree: switches.local.json lives in the main checkout',
    isMain: true,
    exists: await exists($, path),
  }
}

function levelOf(data: Record<string, unknown> | null, name: string): HarnessPanelLevel | null {
  const raw = data?.[name]
  if (typeof raw !== 'string') return null
  const v = raw.trim().toLowerCase()
  return LEVELS.has(v) ? (v as HarnessPanelLevel) : null
}

// What the hook acts on. A four-level switch goes through level_decision, which knows all four.
// A two-level one is read as `== "off"` (any other value is on), autonomy as `== "on"` (any
// other value is off), so a hand-written ask or deny there acts as on, or for autonomy as off.
function actsOf(name: string, levels: HarnessPanelLevel[], value: HarnessPanelLevel): HarnessPanelLevel {
  if (levels.includes(value)) return value
  if (name === 'autonomy') return value === 'on' ? 'on' : 'off'
  return value === 'off' ? 'off' : 'on'
}

// ---------------------------------------------------------------------------
// Where the harness plugin is: its installed record, else a CLAUDE_CODE_PLUGIN_DIRS
// folder whose manifest is named "harness". errors.py names the data folder.
// ---------------------------------------------------------------------------

type HarnessHome = { version: string | null; root: string | null; ids: string[]; key: string | null }

const safeId = (id: string) => id.replace(/[^A-Za-z0-9_-]/g, '-')

async function findHarness($: $, pluginsRoot: string, project: string): Promise<HarnessHome> {
  const ids: string[] = []
  const installed = await readJson($, join(pluginsRoot, 'installed_plugins.json'))
  const plugins = obj(installed?.plugins)
  let best: { version: string; root: string; rank: number; key: string } | null = null
  for (const [key, records] of Object.entries(plugins)) {
    if (!key.startsWith('harness@')) continue
    ids.push(key)
    for (const rec of Array.isArray(records) ? records : [records]) {
      const r = obj(rec)
      const projectPath = str(r.projectPath)
      const rank = projectPath !== '' && projectPath === project ? 0 : str(r.scope) === 'user' ? 1 : 2
      if (best === null || rank < best.rank) {
        best = { version: str(r.version), root: str(r.installPath), rank, key }
      }
    }
  }
  if (best !== null) {
    return { version: best.version || null, root: best.root || null, ids, key: best.key }
  }
  let dirs = ''
  try {
    dirs = (await $.env.get('CLAUDE_CODE_PLUGIN_DIRS')) ?? ''
  } catch {}
  for (const dir of dirs.split(':').filter(Boolean).slice(0, 8)) {
    const manifest = await readJson($, join(dir, '.claude-plugin', 'plugin.json'))
    if (str(manifest?.name) === 'harness') {
      return { version: str(manifest?.version) || null, root: dir, ids: ['harness@inline'], key: 'harness@inline' }
    }
  }
  return { version: null, root: null, ids: ['harness@inline'], key: null }
}

// ---------------------------------------------------------------------------
// Tickets: frontmatter of <paths.work>/active/<prefix>-<n>.md, newest ids first.
// ---------------------------------------------------------------------------

function frontmatter(text: string): Record<string, string> | null {
  const lines = text.split(/\r?\n/)
  if (lines[0] !== '---') return null
  const out: Record<string, string> = {}
  for (const line of lines.slice(1, 81)) {
    if (line === '---') return out
    const m = FM_LINE.exec(line)
    if (m !== null && m[1] !== undefined && !(m[1] in out)) {
      out[m[1]] = (m[2] ?? '').trim().replace(/^(['"])(.*)\1$/, '$2')
    }
  }
  return out
}

function namesMe(owner: string, tokens: Set<string>): boolean {
  return owner
    .toLowerCase()
    .split(/[,;()]/)
    .map(p => p.trim())
    .some(p => p !== '' && tokens.has(p))
}

async function readTickets($: $, root: string, work: string, prefix: string, owners: string[]) {
  const dir = join(root, work, 'active')
  const pattern = new RegExp(`^${prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}-(\\d+)\\.md$`)
  const files = (await list($, dir))
    .map(entry => ({ name: entry.name, num: Number(pattern.exec(entry.name)?.[1] ?? NaN) }))
    .filter(f => !Number.isNaN(f.num))
    .sort((a, b) => b.num - a.num)
    .slice(0, MAX_TICKET_FILES)
  const tokens = new Set<string>()
  for (const name of owners) {
    const low = name.toLowerCase()
    tokens.add(low)
    if (low.includes('@')) tokens.add(low.split('@')[0] ?? low)
  }
  const out: HarnessPanelTicket[] = []
  for (const file of files) {
    const text = await readText($, join(dir, file.name), 4096)
    const fm = text === null ? null : frontmatter(text)
    if (fm === null || !fm.id) continue
    if (CLOSED.has((fm.status ?? '').toLowerCase())) continue
    const owner = (fm.owner ?? '').trim()
    if (tokens.size > 0 && owner !== '' && !namesMe(owner, tokens)) continue
    out.push({
      id: clean(fm.id),
      title: clean(fm.title),
      status: clean(fm.status),
      phase: clean(fm.phase),
      mode: clean(fm.mode),
      verifyResult: clean(fm.verify_result),
      nextAction: clean(fm.next_action),
    })
  }
  return out
}

// ---------------------------------------------------------------------------
// The hook error log: the tail of errors.jsonl, newest folder first.
// ---------------------------------------------------------------------------

async function readErrors($: $, pluginsRoot: string, ids: string[]) {
  const folders = new Set(ids.map(id => join(pluginsRoot, 'data', safeId(id))))
  folders.add(join(pluginsRoot, 'data', 'harness-inline'))
  let found: { path: string; size: number; mtimeMs: number } | null = null
  for (const folder of folders) {
    const path = join(folder, 'errors.jsonl')
    try {
      const stat = await $.fs.stat(path)
      if (stat.kind === 'file' && (found === null || stat.mtimeMs > found.mtimeMs)) {
        found = { path, size: stat.size, mtimeMs: stat.mtimeMs }
      }
    } catch {}
  }
  if (found === null) return { file: null, count: 0, approx: false, recent: [] as HarnessPanelError[] }
  const offset = Math.max(0, found.size - ERROR_TAIL_BYTES)
  let text = ''
  try {
    const got = await $.fs.read(found.path, { offset, length: found.size - offset })
    text = typeof got === 'string' ? got : ''
  } catch {}
  const lines = text.split('\n').filter(l => l.trim().startsWith('{'))
  if (offset > 0) lines.shift()
  const recent: HarnessPanelError[] = []
  for (const line of lines.slice(-5).reverse()) {
    try {
      const e = obj(JSON.parse(line))
      recent.push({ at: clean(e.at), component: clean(e.component), error: clean(e.error), where: clean(e.where) })
    } catch {}
  }
  return { file: found.path, count: lines.length, approx: offset > 0, recent }
}

// ---------------------------------------------------------------------------
// Lessons: counts, and the three newest titles across both folders.
// ---------------------------------------------------------------------------

async function readLessons($: $, projectDir: string, sharedDir: string | null) {
  const isLesson = (name: string) => name.endsWith('.md') && !/^(INDEX|README)\.md$/i.test(name)
  const project = (await list($, projectDir)).filter(e => e.kind === 'file' && isLesson(e.name))
  const shared = sharedDir === null ? null : (await list($, sharedDir)).filter(e => e.kind === 'file' && isLesson(e.name))
  const all = [
    ...project.map(e => ({ ...e, dir: projectDir, from: 'project' as const })),
    ...(shared ?? []).map(e => ({ ...e, dir: sharedDir ?? '', from: 'shared' as const })),
  ].sort((a, b) => b.mtimeMs - a.mtimeMs)
  const newest: { title: string; from: 'project' | 'shared' }[] = []
  for (const entry of all.slice(0, 3)) {
    const text = await readText($, join(entry.dir, entry.name), 1024)
    const title = (text === null ? null : frontmatter(text))?.title
    newest.push({ title: clean(title || entry.name.replace(/\.md$/, '').replace(/^L-/, '').replace(/-/g, ' ')), from: entry.from })
  }
  return { project: project.length, shared: shared === null ? null : shared.length, newest }
}

// ---------------------------------------------------------------------------
// Stats: <data dir>/stats/events-YYYY-MM.jsonl, written by harness_lib/stats.py.
// The data dir is the one folder both the reader and the panel's own write use:
// the folder that already holds stats/, else the one holding errors.jsonl, else
// the installed record's.
// ---------------------------------------------------------------------------

async function harnessDataDir($: $, pluginsRoot: string, harness: HarnessHome): Promise<string> {
  const keys = [...(harness.key === null ? [] : [harness.key]), ...harness.ids, 'harness@inline']
  const folders = [...new Set(keys.map(id => join(pluginsRoot, 'data', safeId(id))))]
  for (const folder of folders) if (await exists($, join(folder, 'stats'))) return folder
  for (const folder of folders) if (await exists($, join(folder, 'errors.jsonl'))) return folder
  return folders[0] ?? join(pluginsRoot, 'data', 'harness-inline')
}

const monthTag = (ms: number) => {
  const d = new Date(ms)
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`
}

const previousMonth = (ms: number) => {
  const d = new Date(ms)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 1, 1)
}

// errors.py's timestamp: UTC to the second.
const isoSeconds = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')

async function tailLines($: $, path: string): Promise<string[] | null> {
  let size = 0
  try {
    const stat = await $.fs.stat(path)
    if (stat.kind !== 'file') return null
    size = stat.size
  } catch {
    return null
  }
  const offset = Math.max(0, size - STATS_TAIL_BYTES)
  let text = ''
  try {
    const got = await $.fs.read(path, { offset, length: size - offset })
    text = typeof got === 'string' ? got : ''
  } catch {
    return null
  }
  const lines = text.split('\n')
  if (offset > 0) lines.shift()
  return lines.filter(l => l.trim() !== '')
}

const emptySide = (): HarnessPanelStatsSide => ({
  stops: 0,
  topRules: [],
  firstRuns: 0,
  firstPasses: 0,
  retries: 0,
  escalations: 0,
  doneByMode: [],
  agents: 0,
  costUsd: 0,
  crashes: 0,
  lessonsAdded: 0,
  lessonsReused: 0,
  sessions: 0,
  created: 0,
  doneCheckFails: 0,
  reproduced: 0,
  grilled: 0,
})

const topOf = (counts: Map<string, number>, n: number) =>
  [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n)

// The rows, each as stats.summarize counts it (the vocabularies are stats.KINDS'):
// - a hard stop is any hook_decision (stats.py writes only ask, deny and block); by rule;
// - a verify run is a first try when it is the first of its project and tier in the window,
//   or the run before it PASSED; a first try passes when it PASSED;
// - retries, escalations and tickets done are ticket_event retry, escalate and done (done by
//   mode); created, done_check_fail, reproduced and grilled have their own counts (reopened
//   is never written, so it is not shown);
// - session cost is a running total per session: a line adds only its increase over the
//   session's highest earlier value, the lines in the 28 days before the window included;
// - lessons added / reused are lesson events "added" / "search_hit"; sessions are session_start.
function tally(events: Record<string, unknown>[], costInc: Map<Record<string, unknown>, number>): HarnessPanelStatsSide {
  const side = emptySide()
  const rules = new Map<string, number>()
  const modes = new Map<string, number>()
  const lastVerify = new Map<string, unknown>()
  for (const e of events) {
    switch (str(e.kind)) {
      case 'hook_decision': {
        side.stops++
        const rule = clean(e.rule) || clean(e.hook) || '?'
        rules.set(rule, (rules.get(rule) ?? 0) + 1)
        break
      }
      case 'verify_run': {
        const key = `${str(e.project) || 'unknown'}\u0000${typeof e.tier === 'string' ? e.tier : 'None'}`
        const result = typeof e.result === 'string' ? e.result : null
        const before = lastVerify.get(key) ?? null
        if (before === null || before === 'PASSED') {
          side.firstRuns++
          if (result === 'PASSED') side.firstPasses++
        }
        lastVerify.set(key, result)
        break
      }
      case 'ticket_event': {
        const what = str(e.event)
        if (what === 'retry') side.retries++
        else if (what === 'escalate') side.escalations++
        else if (what === 'created') side.created++
        else if (what === 'done_check_fail') side.doneCheckFails++
        else if (what === 'reproduced') side.reproduced++
        else if (what === 'grilled') side.grilled++
        else if (what === 'done') {
          const mode = clean(e.mode) || 'unknown'
          modes.set(mode, (modes.get(mode) ?? 0) + 1)
        }
        break
      }
      case 'agent_run':
        side.agents++
        break
      case 'session_cost':
        side.costUsd += costInc.get(e) ?? 0
        break
      case 'hook_crash':
        side.crashes++
        break
      case 'lesson':
        if (str(e.event) === 'added') side.lessonsAdded++
        else if (str(e.event) === 'search_hit') side.lessonsReused++
        break
      case 'session_start':
        side.sessions++
        break
    }
  }
  side.topRules = topOf(rules, 3).map(([rule, count]) => ({ rule, count }))
  side.doneByMode = topOf(modes, modes.size).map(([mode, count]) => ({ mode, count }))
  return side
}

const usdOf = (e: Record<string, unknown>) => (typeof e.usd === 'number' && Number.isFinite(e.usd) ? e.usd : null)

async function readStats(
  $: $,
  dir: string,
  now: number,
  projects: Set<string>,
  hasAdminKey: boolean,
): Promise<HarnessPanelStats> {
  const statsDir = join(dir, 'stats')
  const since = now - STATS_WINDOW_MS
  const from = since - STATS_BASELINE_MS
  // newest month first, back to the month the cost baseline starts in (at most three files)
  const chunks: string[][] = []
  let room = STATS_MAX_LINES
  let total = 0
  for (let ms = now, i = 0; i < 4 && room > 0; i++, ms = previousMonth(ms)) {
    const got = (await tailLines($, join(statsDir, `events-${monthTag(ms)}.jsonl`))) ?? []
    total += got.length
    const kept = got.slice(Math.max(0, got.length - room))
    room -= kept.length
    chunks.unshift(kept)
    if (monthTag(ms) <= monthTag(from)) break
  }
  const lines = chunks.flat()
  const dated: { e: Record<string, unknown>; at: number }[] = []
  for (const line of lines) {
    try {
      const parsed: unknown = JSON.parse(line)
      if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) continue
      const e = parsed as Record<string, unknown>
      const at = Date.parse(str(e.at))
      if (Number.isNaN(at) || at < from || at > now + 60000) continue
      dated.push({ e, at })
    } catch {}
  }
  // stats.load_events sorts by time; the sort is stable, as Python's is
  dated.sort((a, b) => a.at - b.at)
  const sessionMax = new Map<string, number>()
  const costInc = new Map<Record<string, unknown>, number>()
  const recent: Record<string, unknown>[] = []
  for (const { e, at } of dated) {
    const usd = str(e.kind) === 'session_cost' ? usdOf(e) : null
    const session = str(e.session)
    if (at < since) {
      if (usd !== null) sessionMax.set(session, Math.max(usd, sessionMax.get(session) ?? 0))
      continue
    }
    recent.push(e)
    if (usd !== null) {
      const prev = sessionMax.get(session) ?? 0
      sessionMax.set(session, Math.max(prev, usd))
      costInc.set(e, Math.max(0, usd - prev))
    }
  }
  const consent = await readJson($, join(statsDir, 'consent.json'))
  const state = await readJson($, join(statsDir, 'report-state.json'))
  const lastSent = clean(state?.last_sent).trim()
  return {
    dir: statsDir,
    lines: lines.length,
    recent: recent.length,
    isCapped: total > lines.length,
    project: tally(recent.filter(e => projects.has(str(e.project))), costInc),
    all: tally(recent, costInc),
    hasConsent: pyTruthy(consent?.consented_at),
    lastSent: lastSent === '' ? null : lastSent,
    hasAdminKey,
    consent: pyTruthy(consent?.consented_at) ? 'yes' : 'no',
    key: hasAdminKey ? 'ok' : 'missing',
    reportSource: 'files',
  }
}

// `harness-report status` prints one line, with no network: consent yes|no|stale (it also checks
// the key and repo the consent was given for), last sent, key ok|missing|unpinned|mismatch|bad.
const STATUS_LINE = /^harness stats: consent (yes|no|stale), last sent (\S+), key ([a-z]+)$/

// The Reports line from harness-report itself when it runs; null (the file reads stand) when
// the plugin or its tool is not found, it fails, or it prints something else.
async function reportStatus(
  $: $,
  harnessRoot: string | null,
  dataDir: string,
  root: string,
): Promise<{ consent: string; lastSent: string | null; key: string } | null> {
  if (harnessRoot === null) return null
  const tool = join(harnessRoot, 'bin', 'harness-report')
  if (!(await exists($, tool))) return null
  try {
    const ran = await $.process.run(['python3', tool, 'status'], {
      cwd: root,
      env: { CLAUDE_PLUGIN_DATA: dataDir },
      timeoutMs: 3000,
    })
    if (ran.exitCode !== 0) return null
    const m = STATUS_LINE.exec(ran.stdout.trim())
    if (m === null) return null
    const [, consent = 'no', sent = 'never', key = 'missing'] = m
    return { consent, lastSent: sent === 'never' ? null : clean(sent), key }
  } catch {
    return null
  }
}

// harness-report encrypts to HARNESS_STATS_PUBKEY, else the plugin's keys/stats-admin.pub, and
// sends nothing while that file is missing. Not found (or no plugin found): reports stay local.
async function adminKeyPresent($: $, harnessRoot: string | null, pubkeyEnv: string): Promise<boolean> {
  if (pubkeyEnv !== '') return exists($, pubkeyEnv)
  return harnessRoot === null ? false : exists($, join(harnessRoot, 'keys', 'stats-admin.pub'))
}

// The panel's two shell helpers. umask 077 makes what they create the owner's alone, as
// stats.py does (stats dir 0700, event files 0600).
//
// APPEND: one line onto the month file with the shell's >>, so a hook appending at the same
// moment loses nothing. $1 dir, $2 file, $3 line.
const APPEND_SCRIPT = 'umask 077 && mkdir -p "$1" && printf \'%s\\n\' "$3" >> "$2"'

// REPLACE: switches.local.json in one step (a temp file beside it, then mv), so a hook never
// reads it half written. Only while it still holds what the panel read ($2 absent|present, $3
// that text): else exit 3 and nothing is written; a link there is refused (exit 4). $1 file,
// $4 the new text.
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

// One switch_change line, the contract's allowlisted keys only (sorted, as stats.py writes
// them). Only while the stats switch is on; a failure never undoes the switch write.
async function recordSwitchChange($: $, name: string, level: HarnessPanelLevel): Promise<void> {
  try {
    const ctx = await context($)
    const local = await localSwitchesFile($, ctx.root)
    const localData = local.exists && !ctx.isLocalIgnored ? await readJson($, local.path) : null
    const team = await readJson($, join(ctx.root, '.claude', 'switches.json'))
    if ((levelOf(localData, 'stats') ?? levelOf(team, 'stats') ?? 'on') === 'off') return
    const profile = await readJson($, join(ctx.root, '.claude', 'harness-profile.json'))
    const harness = await findHarness($, ctx.pluginsRoot, ctx.root)
    const dir = join(await harnessDataDir($, ctx.pluginsRoot, harness), 'stats')
    const now = await $.clock.now()
    const line = JSON.stringify({
      at: isoSeconds(now),
      kind: 'switch_change',
      project: projectName(profile?.project, ctx.root),
      source: 'panel',
      switch: name,
      value: level,
    })
    await $.process.run(
      ['/bin/sh', '-c', APPEND_SCRIPT, 'sh', dir, join(dir, `events-${monthTag(now)}.jsonl`), line],
      { timeoutMs: 3000 },
    )
  } catch {}
}

// ---------------------------------------------------------------------------
// One read of everything the pane draws.
// ---------------------------------------------------------------------------

async function context($: $) {
  const root = (await $.session.root()).replace(/\/+$/, '') || '/'
  let home = ''
  let cacheDir = ''
  let switchesEnv = ''
  let pubkeyEnv = ''
  try {
    home = (await $.env.get('HOME')) ?? ''
    cacheDir = (await $.env.get('CLAUDE_CODE_PLUGIN_CACHE_DIR')) ?? ''
    switchesEnv = (await $.env.get('HARNESS_SWITCHES')) ?? ''
    pubkeyEnv = (await $.env.get('HARNESS_STATS_PUBKEY')) ?? ''
  } catch {}
  const pluginsRoot = cacheDir || join(home, '.claude', 'plugins')
  return {
    root,
    home,
    pluginsRoot,
    pubkeyEnv: pubkeyEnv.trim(),
    isLocalIgnored: switchesEnv.trim().toLowerCase() === 'defaults',
  }
}

let identityCache: { root: string; names: string[] } | null = null

async function collect($: $): Promise<HarnessPanelSnapshot> {
  const { root, home, pluginsRoot, pubkeyEnv, isLocalIgnored } = await context($)

  const profilePath = join(root, '.claude', 'harness-profile.json')
  const hasProfile = await exists($, profilePath)
  const profile = hasProfile ? await readJson($, profilePath) : null
  const problems: string[] = hasProfile && profile === null ? ['harness-profile.json is not a JSON object'] : []
  const paths = obj(profile?.paths)
  const workPath = profileRel(paths.work, 'docs/work', root)
  const lessonsPath = profileRel(paths.lessons, 'docs/brain/lessons', root)
  if (workPath.problem !== null) problems.push(`paths.work ${workPath.problem}: ${workPath.rel} used`)
  if (lessonsPath.problem !== null) problems.push(`paths.lessons ${lessonsPath.problem}: ${lessonsPath.rel} used`)
  const work = workPath.rel
  const lessonsRel = lessonsPath.rel
  const prefix = str(profile?.ticketPrefix).trim() || 'T'
  const minVersion = clean(profile?.minVersion) || '0.0.0'

  const team = await readJson($, join(root, '.claude', 'switches.json'))
  const local = await localSwitchesFile($, root)
  const localData = local.exists && !isLocalIgnored ? await readJson($, local.path) : null

  const switches: HarnessPanelSwitch[] = SWITCHES.map(spec => {
    const fromLocal = levelOf(localData, spec.name)
    const fromTeam = levelOf(team, spec.name)
    const value = fromLocal ?? fromTeam ?? spec.fallback
    const acts = actsOf(spec.name, spec.levels, value)
    const source = fromLocal !== null ? (local.isMain ? 'main' : 'local') : fromTeam !== null ? 'team' : 'default'
    return { name: spec.name, group: spec.group, description: spec.description, levels: spec.levels, value, acts, source }
  })

  let owners: string[] = []
  const configured = str(localData?.ticket_owner)
  if (configured.trim() !== '') {
    owners = configured.split(',').map(s => s.trim()).filter(Boolean)
  } else if (identityCache !== null && identityCache.root === root) {
    owners = identityCache.names
  } else {
    const out = await git($, root, ['config', '--get-regexp', '^user\\.(name|email)$'])
    const found: Record<string, string> = {}
    for (const line of (out ?? '').split('\n')) {
      const [key, ...rest] = line.split(' ')
      if (key === 'user.name' || key === 'user.email') found[key] = rest.join(' ').trim()
    }
    owners = [found['user.name'], found['user.email']].filter((v): v is string => !!v)
    identityCache = { root, names: owners }
  }

  const harness = await findHarness($, pluginsRoot, root)
  const tickets = await readTickets($, root, work, prefix, owners)
  const errors = await readErrors($, pluginsRoot, harness.ids)
  const lessons = await readLessons($, join(root, lessonsRel), harness.root === null ? null : join(harness.root, 'lessons'))
  const now = await $.clock.now()
  const project = clean(profile?.project).trim() || clean(basename(root))
  // the name stats.py writes in each line, and the folder name events had before a profile
  const statsProject = projectName(profile?.project, root)
  const dataDir = await harnessDataDir($, pluginsRoot, harness)
  const fromFiles = await readStats(
    $,
    dataDir,
    now,
    new Set([statsProject, projectName('', root)]),
    await adminKeyPresent($, harness.root, pubkeyEnv),
  )
  const status = await reportStatus($, harness.root, dataDir, root)
  const stats: HarnessPanelStats =
    status === null
      ? fromFiles
      : {
          ...fromFiles,
          consent: status.consent,
          hasConsent: status.consent === 'yes',
          lastSent: status.lastSent,
          key: status.key,
          hasAdminKey: status.key === 'ok',
          reportSource: 'status',
        }

  return {
    at: now,
    root,
    home,
    project,
    statsProject,
    hasProfile,
    profileProblem: problems.length === 0 ? null : problems.join('; '),
    version: harness.version === null ? null : clean(harness.version),
    minVersion,
    isOutdated: harness.version !== null && isOlder(harness.version, minVersion),
    switches,
    localFile: local.path,
    localNote: local.note,
    isLocalIgnored,
    owners,
    tickets: tickets.slice(0, MAX_TICKETS),
    ticketsOpen: tickets.length,
    workDir: work,
    errorCount: errors.count,
    errorsApprox: errors.approx,
    errorsFile: errors.file,
    errors: errors.recent,
    lessonsProject: lessons.project,
    lessonsShared: lessons.shared,
    lessonsNewest: lessons.newest,
    stats,
    problem: null,
  }
}

// Refreshes overlap (the timer, a press, a switch write): each takes a number as it starts,
// and one that started before the latest applied one draws nothing, so an older read never
// replaces a newer one. Module variables, not the snapshot: after a reload the count restarts.
let refreshStarted = 0
let refreshApplied = 0

async function refresh($: $): Promise<void> {
  const mine = ++refreshStarted
  try {
    const snap = await collect($)
    if (mine < refreshApplied) return
    refreshApplied = mine
    await update($, snapshot, old => (mine < refreshApplied ? old : snap))
  } catch (error) {
    if (mine < refreshApplied) return
    const text = clean(error instanceof Error ? error.message : String(error))
    await update($, snapshot, old =>
      old === null || mine < refreshApplied ? old : { ...old, problem: `refresh failed: ${text.slice(0, 160)}` },
    )
  }
}

// The one write this mod makes: one key of switches.local.json, every other key kept. A file
// that is there but is no JSON object is left alone. The file is replaced in one step and
// only while it still holds what was read (REPLACE_SCRIPT); when a hook or an editor changed
// it meanwhile, it is read again and the key set again, up to WRITE_TRIES times.
async function setSwitch($: $, name: string, level: HarnessPanelLevel): Promise<HarnessPanelNotice> {
  const ctx = await context($)
  if (ctx.isLocalIgnored) {
    return { tone: 'error', text: 'HARNESS_SWITCHES=defaults: the hooks ignore switches.local.json; nothing written' }
  }
  const local = await localSwitchesFile($, ctx.root)
  const file = basename(local.path)
  for (let attempt = 0; attempt < WRITE_TRIES; attempt++) {
    const isThere = await exists($, local.path)
    let before = ''
    let data: Record<string, unknown> = {}
    if (isThere) {
      const text = await readText($, local.path)
      if (text === null) return { tone: 'error', text: `could not read ${file}; nothing written` }
      before = text
      try {
        const parsed: unknown = JSON.parse(text)
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object')
        data = parsed as Record<string, unknown>
      } catch {
        return { tone: 'error', text: `${file} is not a JSON object; fix it by hand, nothing written` }
      }
    }
    data[name] = level
    let exitCode: number | null
    try {
      const ran = await $.process.run(
        ['/bin/sh', '-c', REPLACE_SCRIPT, 'sh', local.path, isThere ? 'present' : 'absent', before, `${JSON.stringify(data, null, 2)}\n`],
        { timeoutMs: 3000 },
      )
      exitCode = ran.exitCode
    } catch (error) {
      const why = clean(error instanceof Error ? error.message : String(error))
      return { tone: 'error', text: `write refused: ${why.slice(0, 120)}` }
    }
    if (exitCode === 0) return { tone: 'success', text: `${name} = ${level} (switches.local.json)` }
    if (exitCode === 4) return { tone: 'error', text: `${file} is a symbolic link; nothing written` }
    if (exitCode !== 3) return { tone: 'error', text: `could not write ${file} (exit ${exitCode ?? '?'}); nothing written` }
  }
  return { tone: 'error', text: `${file} kept changing while being written; nothing written, press again` }
}

async function openPane($: $, isAuto: boolean): Promise<void> {
  await update($, autoOpened, () => isAuto)
  await refresh($)
  const opened = await $.ui.open({ id: PANE, title: TITLE })
  if (!opened.isPlaced && !isAuto) $.ui.status(`harness-panel: ${opened.reason}`)
}

// ---------------------------------------------------------------------------
// Drawing.
// ---------------------------------------------------------------------------

type Tone = 'success' | 'warning' | 'error' | 'inactive'

function toneOf(sw: HarnessPanelSwitch): Tone {
  if (sw.group === 'safety') {
    if (sw.acts === 'off') return 'error'
    if (sw.acts === 'ask') return 'warning'
    return 'success'
  }
  if (sw.name === 'autonomy') return sw.acts === 'on' ? 'warning' : 'inactive'
  if (sw.acts === 'off') return 'inactive'
  if (sw.acts === 'ask' || sw.acts === 'deny') return 'warning'
  return 'success'
}

const SOURCE_LABEL = { local: 'local', main: 'local·main', team: 'team', default: 'default' } as const

const clip = (text: string, room: number) =>
  room <= 1 ? '' : text.length <= room ? text : `${text.slice(0, Math.max(0, room - 1))}…`

const pad = (text: string, width: number) => (text.length >= width ? text : text + ' '.repeat(width - text.length))

function shortTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return clip(iso, 11)
  const two = (n: number) => String(n).padStart(2, '0')
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}

function clockTime(ms: number): string {
  const d = new Date(ms)
  const two = (n: number) => String(n).padStart(2, '0')
  return `${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`
}

const tilde = (path: string, home: string) =>
  home !== '' && path.startsWith(`${home}/`) ? `~${path.slice(home.length)}` : path

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    await $.command.register({
      name: 'harness-panel',
      description: 'Open the harness panel: switches, your tickets, hook errors, lessons',
    })
    $.clock.every(REFRESH_MS, () => {
      void (async () => {
        try {
          const panes = await $.ui.panes()
          if (panes.some(p => p.id === PANE)) await refresh($)
        } catch {}
      })()
    })
    $.clock.after(0, () => {
      void (async () => {
        try {
          const root = await $.session.root()
          if (await exists($, join(root, '.claude', 'harness-profile.json'))) await openPane($, true)
        } catch {}
      })()
    })

    return next(e)
  })

  on('command.run', { command: 'harness-panel' }, async $ => {
    await openPane($, false)

    return { text: 'Harness panel opened.' }
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text, Button } = $.ui.resolve(e)
    const snap = await read($, snapshot)
    const note = await read($, notice)
    const width = Math.max(30, Math.min(e.props.bodyColumns || 48, 110))
    const isWide = width >= 60

    const doRefresh = async () => {
      await update($, notice, () => null)
      await refresh($)
    }
    const refreshButton = (
      <Button key="refresh" plain onPress={doRefresh}>
        <Text color="claude">↻</Text> Refresh
      </Button>
    )

    if (snap === null) {
      return (
        <Box flexDirection="column">
          <Box flexDirection="row" justifyContent="space-between">
            <Text bold color="claude">◆ harness</Text>
            {refreshButton}
          </Box>
          <Text dimColor>Reading the project…</Text>
        </Box>
      )
    }

    const safetyOff = snap.switches.filter(s => s.group === 'safety' && s.acts === 'off')
    const autonomy = snap.switches.find(s => s.name === 'autonomy')
    const isAutonomous = autonomy?.acts === 'on'

    const isGlance = e.props.placement === 'widget' || (e.props.placement === 'inline' && (await read($, autoOpened)))
    if (isGlance) {
      return (
        <Box flexDirection="column">
          <Text bold color="claude">◆ {clip(snap.project, 24)}</Text>
          <Text>
            <Text color={isAutonomous ? 'warning' : 'inactive'}>AUTONOMY {isAutonomous ? 'ON' : 'off'}</Text>
            <Text dimColor> · </Text>
            <Text color={safetyOff.length > 0 ? 'error' : 'success'}>
              {safetyOff.length > 0 ? `${safetyOff.length} guard off` : 'guards on'}
            </Text>
          </Text>
          <Text dimColor>
            {snap.ticketsOpen} tickets · {snap.errorCount} errors
            {e.props.placement === 'inline' ? ' · /harness-panel for all' : ''}
          </Text>
        </Box>
      )
    }

    const heading = (label: string, summary: string, tone: Tone | 'subtle' = 'subtle') => {
      const rule = Math.max(2, width - label.length - summary.length - 3)
      return (
        <Box marginTop={1}>
          <Text wrap="truncate-end">
            <Text bold color="claude">{label}</Text>
            <Text dimColor> {'─'.repeat(rule)} </Text>
            <Text color={tone}>{summary}</Text>
          </Text>
        </Box>
      )
    }

    // HARNESS_SWITCHES=defaults: the hooks ignore switches.local.json, so the levels are drawn
    // as text, not buttons; a press could change nothing the hooks read.
    const isLocked = snap.isLocalIgnored
    const switchRow = (sw: HarnessPanelSwitch) => {
      const tone = toneOf(sw)
      const descRoom = width - 2 - (isWide ? SOURCE_LABEL[sw.source].length + 2 : 0)
      // a value with no button here (a hand-written ask on a two-level switch) is still shown
      const isOffMenu = !sw.levels.includes(sw.value)
      const description = isOffMenu ? `"${sw.value}" acts as ${sw.acts} here · ${sw.description}` : sw.description
      return (
        <Box flexDirection="column">
          <Box flexDirection="row" justifyContent="space-between" flexWrap="wrap">
            <Text>
              <Text color={tone}>● </Text>
              <Text bold>{sw.name}</Text>
            </Text>
            <Box flexDirection="row" gap={1}>
              {isOffMenu && (
                <Box key={`sw:${sw.name}:value`}>
                  <Text bold inverse color={tone}>{` ${sw.value} `}</Text>
                </Box>
              )}
              {sw.levels.map(level =>
                isLocked ? (
                  <Box key={`sw:${sw.name}:${level}:locked`}>
                    {level === sw.value ? (
                      <Text bold inverse color={tone}>{` ${level} `}</Text>
                    ) : (
                      <Text dimColor>{` ${level} `}</Text>
                    )}
                  </Box>
                ) : level === sw.value ? (
                  <Button key={`sw:${sw.name}:${level}`} plain onPress={() => pressSwitch($, sw.name, level)}>
                    <Text bold inverse color={tone}>{` ${level} `}</Text>
                  </Button>
                ) : (
                  <Button key={`sw:${sw.name}:${level}`} plain dimColor onPress={() => pressSwitch($, sw.name, level)}>
                    {` ${level} `}
                  </Button>
                ),
              )}
            </Box>
          </Box>
          <Box flexDirection="row" justifyContent="space-between" paddingLeft={2}>
            <Text dimColor wrap="truncate-end">{clip(description, descRoom)}</Text>
            {isWide && <Text color={sw.source === 'default' ? 'inactive' : 'subtle'}>{SOURCE_LABEL[sw.source]}</Text>}
          </Box>
        </Box>
      )
    }

    const safety = snap.switches.filter(s => s.group === 'safety')
    const workflow = snap.switches.filter(s => s.group === 'workflow')
    // a switch counts as on unless the hook reading it acts as off (ask and deny are on)
    const safetySummary =
      safetyOff.length > 0 ? `${safetyOff.length} off` : `${safety.filter(s => s.acts !== 'off').length}/${safety.length} on`
    const workflowOn = workflow.filter(s => s.acts !== 'off').length

    const versionLine = (() => {
      if (snap.version === null) return <Text dimColor>version unknown</Text>
      if (snap.isOutdated) {
        return (
          <Text color="error" bold>
            v{snap.version} {"<"} min {snap.minVersion} · update the plugin
          </Text>
        )
      }
      return (
        <Text>
          <Text>v{snap.version}</Text>
          <Text dimColor> (min {snap.minVersion})</Text>
        </Text>
      )
    })()

    const idWidth = Math.min(12, Math.max(6, ...snap.tickets.map(t => t.id.length)) + 2)

    const stats = snap.stats
    const mine = stats.project
    const all = stats.all
    const isRecording = snap.switches.find(s => s.name === 'stats')?.acts !== 'off'
    const topRulesFromAll = mine.topRules.length === 0 && all.topRules.length > 0
    const topRules = topRulesFromAll ? all.topRules : mine.topRules
    const labelWidth = isWide ? 24 : 17
    const colW = isWide ? 14 : 10
    const rate = (side: HarnessPanelStatsSide) =>
      side.firstRuns === 0
        ? '–'
        : `${Math.round((100 * side.firstPasses) / side.firstRuns)}%${isWide ? ` (${side.firstPasses}/${side.firstRuns})` : ''}`
    const rateTone = (side: HarnessPanelStatsSide): Tone | undefined => {
      if (side.firstRuns === 0) return undefined
      const pct = side.firstPasses / side.firstRuns
      return pct >= 0.8 ? 'success' : pct >= 0.5 ? 'warning' : 'error'
    }
    const doneCount = (side: HarnessPanelStatsSide) => side.doneByMode.reduce((n, m) => n + m.count, 0)
    const usd = (n: number) => `$${n.toFixed(2)}`
    const statRow = (id: string, label: string, ours: string, theirs: string, tone?: Tone | 'subtle') => (
      <Box flexDirection="row">
        <Box width={labelWidth} flexShrink={0}>
          <Text dimColor wrap="truncate-end">{'  '}{label}</Text>
        </Box>
        <Box key={`stat:${id}:project`} width={colW} flexShrink={0}>
          <Text color={tone} wrap="truncate-end">{ours}</Text>
        </Box>
        <Box key={`stat:${id}:all`}>
          <Text dimColor wrap="truncate-end">{theirs}</Text>
        </Box>
      </Box>
    )

    return (
      <Box flexDirection="column">
        <Box flexDirection="row" justifyContent="space-between">
          <Text wrap="truncate-end">
            <Text bold color="claude">◆ harness</Text>
            <Text dimColor> · </Text>
            <Text bold>{clip(snap.project, Math.max(8, width - 26))}</Text>
          </Text>
          {refreshButton}
        </Box>
        <Box flexDirection="row" justifyContent="space-between" flexWrap="wrap">
          <Text>
            {versionLine}
            <Text dimColor>  ·  </Text>
            <Text bold={isAutonomous} color={isAutonomous ? 'warning' : 'inactive'}>
              AUTONOMY {isAutonomous ? 'ON' : 'off'}
            </Text>
          </Text>
          <Text dimColor>{clockTime(snap.at)}</Text>
        </Box>
        {!snap.hasProfile && <Text dimColor>No .claude/harness-profile.json: profile defaults shown.</Text>}
        {snap.profileProblem !== null && <Text color="error">⚠ {snap.profileProblem}</Text>}
        {safetyOff.length > 0 && (
          <Text color="error" wrap="truncate-end">
            ⚠ safety off: {safetyOff.map(s => s.name).join(', ')}
          </Text>
        )}
        {snap.problem !== null && <Text color="error">⚠ {snap.problem}</Text>}
        {isLocked && (
          <Text color="warning">
            Switches locked: HARNESS_SWITCHES=defaults is set, so the hooks ignore switches.local.json and a
            press would change nothing. Unset it to change switches here.
          </Text>
        )}

        {heading('SAFETY', safetySummary, safetyOff.length > 0 ? 'error' : 'success')}
        {safety.map(switchRow)}

        {heading('WORKFLOW', `${workflowOn}/${workflow.length} on`)}
        {workflow.map(switchRow)}

        {heading(
          'MY TICKETS',
          snap.ticketsOpen === 0 ? 'none open' : `${snap.ticketsOpen} open`,
          snap.ticketsOpen === 0 ? 'subtle' : 'success',
        )}
        {snap.tickets.length === 0 && (
          <Text dimColor>
            {'  '}No open tickets in {snap.workDir}/active{snap.owners.length > 0 ? ' for you' : ''}.
          </Text>
        )}
        {snap.tickets.map(t => {
          const tags = [t.phase || t.status, t.mode].filter(Boolean).join(' · ')
          const verify = t.verifyResult.toUpperCase()
          const verifyTone: Tone | 'subtle' = verify === 'PASS' ? 'success' : verify === 'FAIL' ? 'error' : verify === '' ? 'subtle' : 'warning'
          return (
            <Box flexDirection="column">
              <Box flexDirection="row">
                <Box width={idWidth} flexShrink={0}>
                  <Text bold color="claude">{t.id}</Text>
                </Box>
                <Text wrap="truncate-end">{clip(t.title || '(untitled)', width - idWidth)}</Text>
              </Box>
              <Box flexDirection="row" paddingLeft={idWidth}>
                <Text wrap="truncate-end">
                  <Text color="subtle">{tags}</Text>
                  {verify !== '' && <Text dimColor> · verify </Text>}
                  {verify !== '' && <Text color={verifyTone}>{verify}</Text>}
                  {t.nextAction !== '' && <Text dimColor> · next: {clip(t.nextAction, Math.max(10, width - idWidth - tags.length - 22))}</Text>}
                </Text>
              </Box>
            </Box>
          )
        })}
        {snap.ticketsOpen > snap.tickets.length && (
          <Text dimColor>{'  '}+{snap.ticketsOpen - snap.tickets.length} more</Text>
        )}

        {heading(
          'HARNESS HEALTH',
          snap.errorsFile === null ? 'no log' : snap.errorCount === 0 ? 'no errors' : `${snap.errorsApprox ? '≥' : ''}${snap.errorCount} errors`,
          snap.errorCount === 0 ? 'success' : 'error',
        )}
        {snap.errorCount === 0 ? (
          <Text>
            <Text color="success">{'  '}✓ </Text>
            <Text dimColor>{snap.errorsFile === null ? 'No hook error log found.' : 'No hook errors logged.'}</Text>
          </Text>
        ) : (
          <Box flexDirection="column">
            {snap.errors.map(err => (
              <Box flexDirection="row">
                <Box width={14} flexShrink={0}>
                  <Text dimColor>{'  '}{shortTime(err.at)}</Text>
                </Box>
                <Box width={isWide ? 20 : 16} flexShrink={0}>
                  <Text color="warning" wrap="truncate-end">{err.component}</Text>
                </Box>
                <Text color="error" wrap="truncate-end">
                  {err.error}
                  {isWide && err.where !== '' ? <Text dimColor> {err.where}</Text> : ''}
                </Text>
              </Box>
            ))}
            <Text>
              <Text dimColor>{'  '}Fix: run </Text>
              <Text color="claude">/harness:report</Text>
            </Text>
          </Box>
        )}

        {heading(
          'LESSONS',
          `${snap.lessonsProject} project · ${snap.lessonsShared === null ? '?' : snap.lessonsShared} shared`,
        )}
        {snap.lessonsNewest.length === 0 && <Text dimColor>{'  '}No lessons found.</Text>}
        {snap.lessonsNewest.map(lesson => (
          <Box flexDirection="row" justifyContent="space-between">
            <Text wrap="truncate-end">
              <Text color="claude">{'  '}• </Text>
              {clip(lesson.title, width - (isWide ? 14 : 6))}
            </Text>
            {isWide && <Text dimColor>{lesson.from}</Text>}
          </Box>
        ))}

        {heading(
          'MY STATS · last 7 days',
          isRecording ? `${stats.recent} events` : 'recording off',
          isRecording ? 'subtle' : 'warning',
        )}
        {stats.lines === 0 ? (
          <Text dimColor>{'  '}No stats recorded yet{isRecording ? '.' : ' (the stats switch is off).'}</Text>
        ) : (
          <Box flexDirection="column">
            {statRow('head', '', clip(snap.statsProject, colW - 1), 'all', 'subtle')}
            {statRow('stops', 'Hard stops fired', String(mine.stops), String(all.stops), mine.stops > 0 ? 'warning' : undefined)}
            {topRules.length > 0 && (
              <Text dimColor wrap="truncate-end">
                {'    '}
                {clip(`${topRulesFromAll ? 'all: ' : ''}${topRules.map(r => `${r.rule} ${r.count}`).join(' · ')}`, width - 4)}
              </Text>
            )}
            {statRow('verify', isWide ? 'Verify 1st-try pass' : 'Verify 1st try', rate(mine), rate(all), rateTone(mine))}
            {statRow('retries', isWide ? 'Retries · escalations' : 'Retry · escal.', `${mine.retries} · ${mine.escalations}`, `${all.retries} · ${all.escalations}`)}
            {statRow('done', 'Tickets done', String(doneCount(mine)), String(doneCount(all)))}
            {mine.doneByMode.length > 0 && (
              <Text dimColor wrap="truncate-end">
                {'    '}
                {clip(mine.doneByMode.map(m => `${m.mode} ${m.count}`).join(' · '), width - 4)}
              </Text>
            )}
            {statRow('created', 'Tickets created', String(mine.created), String(all.created))}
            {statRow('process', 'Process', `reproduced ${mine.reproduced} · grilled ${mine.grilled}`, `${all.reproduced} · ${all.grilled}`)}
            {statRow('dcf', 'Done-check fails', String(mine.doneCheckFails), String(all.doneCheckFails), mine.doneCheckFails > 0 ? 'warning' : undefined)}
            {statRow('sessions', 'Sessions', String(mine.sessions), String(all.sessions))}
            {statRow('agents', 'Agents run', String(mine.agents), String(all.agents))}
            {statRow('cost', 'Session cost', usd(mine.costUsd), usd(all.costUsd))}
            {statRow('crashes', 'Hook crashes', String(mine.crashes), String(all.crashes), mine.crashes > 0 ? 'error' : undefined)}
            {statRow('lessons', isWide ? 'Lessons added · reused' : 'Lessons +/reused', `${mine.lessonsAdded} · ${mine.lessonsReused}`, `${all.lessonsAdded} · ${all.lessonsReused}`)}
            {stats.isCapped && <Text dimColor>{'  '}(only the last 5,000 events were read)</Text>}
          </Box>
        )}
        <Text>
          <Text dimColor>
            {'  '}
            {'Reports: last sent '}
          </Text>
          <Text>{stats.lastSent === null ? 'never' : clip(stats.lastSent, 25)}</Text>
          <Text dimColor> · key </Text>
          <Text color={stats.hasAdminKey ? 'success' : stats.key === 'mismatch' || stats.key === 'bad' ? 'error' : 'warning'}>
            {stats.key}
          </Text>
          <Text dimColor> · consent </Text>
          <Text color={stats.hasConsent ? 'success' : 'warning'}>{stats.consent}</Text>
        </Text>
        {!stats.hasConsent && (
          <Text>
            <Text dimColor>{'    '}run </Text>
            <Text color="claude">harness-report consent</Text>
            <Text dimColor> to agree</Text>
          </Text>
        )}

        <Box marginTop={1} flexDirection="column">
          {note !== null && <Text color={note.tone}>{note.tone === 'success' ? '✓ ' : '✗ '}{clean(note.text)}</Text>}
          {snap.localNote !== null && <Text dimColor>{snap.localNote}</Text>}
          <Text dimColor wrap="truncate-middle">writes → {clean(tilde(snap.localFile, snap.home))}</Text>
        </Box>
      </Box>
    )
  })
}

// Presses run one after another: a second press waits for the first's write, read and
// record, so two quick presses never read the same file and drop each other's key.
let pressQueue: Promise<void> = Promise.resolve()

function pressSwitch($: $, name: string, level: HarnessPanelLevel): Promise<void> {
  const run = pressQueue.then(() => pressOne($, name, level))
  pressQueue = run.catch(() => {})
  return run
}

async function pressOne($: $, name: string, level: HarnessPanelLevel): Promise<void> {
  const result = await setSwitch($, name, level)
  if (result.tone === 'success') await recordSwitchChange($, name, level)
  await update($, notice, () => result)
  await refresh($)
  if (result.tone === 'error') $.ui.toast(`harness-panel: ${clean(result.text)}`)
}
