#!/usr/bin/env node
// public-safety-scan: find owner and private data before the repo goes public.
//
//   node scripts/public-safety-scan.mjs [--root <dir>] [--allow <file>] [--release] [--deny-hash <sha256>]...
//                                       [--deny-file <file>]
//
// Scans every file git would publish (tracked files plus untracked files git does not ignore)
// and each file name, for:
//   home-path     absolute home paths (macOS /Users/<name>, Linux /home/<name>, Windows C:\Users\<name>)
//   private-name  the owner's other project and client names, stored as sha256 hashes of the
//                 lowercased word so they are not in plain text here. The hashes are not secret:
//                 short or dictionary words can be recovered by guessing. Text is split into
//                 runs of letters, so "name_2" and "NAME" match too.
//   email         email addresses, except: the publisher's address (owner.email in
//                 .claude-plugin/marketplace.json) in the publisher files; reserved example
//                 domains (RFC 2606: example.com/org/net, *.example, *.test, *.invalid,
//                 *.localhost); git@host SSH remotes; the user:password@host part of a URL
//   ipv4          IPv4 addresses, except loopback 127/8, 0.0.0.0 and the RFC 5737
//                 documentation ranges 192.0.2/24, 198.51.100/24, 203.0.113/24
//   private-host  host names ending in .uk or .local (paths such as ~/.local or .env.local and
//                 file names such as settings.local.json are not host names; in JS/TS files a
//                 .local name counts only inside a string or URL, since obj.local is a property)
//   deny-term-N   (only with --deny-file) line N of the deny file matched. One term per line:
//                   substring <text>   anywhere, any case ("name" in "devname12")
//                   word <text>        a whole run of letters, or one camelCase part of one, any
//                                      case: "Name", "name_2" and "MyName" match "name"; "hasnamekey"
//                                      and "renamed" do not
//                   regex <pattern>    a JavaScript regular expression, any case
//                   regex-cs <pattern> the same, case-sensitive
//                 followed by optional "!<path-glob>" exceptions (files where the term may stay).
//                 "#" starts a comment line. The term itself is never printed. Used by
//                 scripts/public-export.mjs, whose term list stays in the private source.
//
// Output: one "file:line:col rule" line per hit, never the matched text. Line 0 means the
// file name itself matched (the path is printed, as it is needed to find the file). Exit 0 clean, 1 hits, 2 usage or allowlist error.
//
// Allowlist (default <root>/scripts/public-safety-allow.txt), one entry per line:
//   <path-glob> <rule> <permanent|pending> <reason>
// "*" matches within one path segment, "**" across segments. A permanent entry hides its hits
// (test fixtures, records). A pending entry hides them too, but --release counts them as hits:
// they must be fixed before a release.
//
// Node 22, no dependencies. Every check walks each line once with bounded look-backs, so the
// time stays linear in the input.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const RULES = ['home-path', 'private-name', 'email', 'ipv4', 'private-host'];

// sha256 of each lowercased private name (other projects and companies that must not be named
// here).
export const DEFAULT_DENY_HASHES = [
  'd9f57db17410741076e17a68221b12aca75c94c395cca05458a39dea09084e8c',
  'd33b57e3138875e9fce0a017675d868bdbd4818dfa568f010ae0f48fcbbf50ce',
  'fd5b396c4c1877ab875884fa183f469f87bcc136bf2cc76a4c97c4c7cd48a7b8',
  '38d51bd76821060b29a1edc26057c390bf146a4e238f34c0b2eef5edfb6887f7',
];

// Files where the publisher's own address may appear.
const PUBLISHER_FILES = [
  '.claude-plugin/marketplace.json', '**/.claude-plugin/plugin.json', '**/CREDITS.md',
  'CHANGELOG.md', 'SECURITY.md', '**/README.md',
];

const DEFAULT_ALLOW = path.join('scripts', 'public-safety-allow.txt');
const STATUSES = ['permanent', 'pending'];

export function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i += 1) {
    const c = glob[i];
    if (c === '*' && glob[i + 1] === '*') {
      if (glob[i + 2] === '/') { re += '(?:.*/)?'; i += 2; } else { re += '.*'; i += 1; }
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`);
}

const PUBLISHER_RES = PUBLISHER_FILES.map(globToRegExp);

const sha = (s) => createHash('sha256').update(s).digest('hex');

// ---- rules --------------------------------------------------------------------------------

const HOME_RE = /(?<![A-Za-z0-9_])(?:\/(?:Users|home)\/|[A-Za-z]:\\Users\\)[A-Za-z0-9][A-Za-z0-9._-]*/g;
const WORD_RE = /[A-Za-z]+/g;
const IPV4_RE = /(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\w|\.\d)/g;
const HOST_END_RE = /\.(?:uk|local)(?![A-Za-z0-9_-])/gi;
const LOCAL_CH = /[A-Za-z0-9._%+-]/;
const DOMAIN_CH = /[A-Za-z0-9.-]/;
const HOST_CH = /[A-Za-z0-9.-]/;
const ALNUM = /[A-Za-z0-9]/;
const DOMAIN_RE = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$/;
const URL_USER_RE = /\/\/[^\s/@]*:$/;

function reservedDomain(domain) {
  const d = domain.toLowerCase();
  const tld = d.slice(d.lastIndexOf('.') + 1);
  return ['test', 'invalid', 'example', 'localhost'].includes(tld) || /(?:^|\.)example\.(?:com|org|net)$/.test(d);
}

function safeIp(a, b, c, d) {
  if (a === 127) return true;
  if (a === 0 && b === 0 && c === 0 && d === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function emailHits(line, ctx, push) {
  let at = line.indexOf('@');
  while (at !== -1) {
    let s = at;
    while (s > 0 && at - s < 64 && LOCAL_CH.test(line[s - 1])) s -= 1;
    let e = at + 1;
    while (e < line.length && e - at <= 255 && DOMAIN_CH.test(line[e])) e += 1;
    let local = line.slice(s, at);
    while (local.startsWith('.')) { local = local.slice(1); s += 1; }
    let domain = line.slice(at + 1, e);
    while (domain.endsWith('.') || domain.endsWith('-')) domain = domain.slice(0, -1);
    const isEmail = local !== '' && DOMAIN_RE.test(domain);
    if (isEmail
      && !reservedDomain(domain)
      && local.toLowerCase() !== 'git'
      && !URL_USER_RE.test(line.slice(Math.max(0, s - 256), s))
      && !(ctx.publisherFile && `${local}@${domain}`.toLowerCase() === ctx.publisher)) {
      push(s, 'email');
    }
    at = line.indexOf('@', at + 1);
  }
}

const CODE_FILE = /\.[cm]?[jt]sx?$/;
const QUOTE_OR_SLASH = /['"`/@]/;

function hostHits(line, ctx, push) {
  for (const m of line.matchAll(HOST_END_RE)) {
    const i = m.index;
    // ".local.json", ".uk.example": a file name or a longer name, not a host ending here.
    const after = line[i + m[0].length];
    if (after === '.' && ALNUM.test(line[i + m[0].length + 1] || '')) continue;
    if (i === 0 || !ALNUM.test(line[i - 1])) continue; // "~/.local", ".co.uk" alone
    let s = i;
    while (s > 0 && i - s < 253 && HOST_CH.test(line[s - 1])) s -= 1;
    if (line[s] === '.') continue; // ".env.local": a dot file, not a host
    if (s > 0 && line[s - 1] === '@') continue; // the email rule covers it
    // In code, a name like obj.local is a property access. Count a .local name there only
    // when it starts a string or follows "//" or "@", or when a port follows it.
    if (ctx.codeFile && m[0].toLowerCase() === '.local'
      && !(s > 0 && QUOTE_OR_SLASH.test(line[s - 1])) && !(after === ':' && /\d/.test(line[i + m[0].length + 1] || ''))) continue;
    push(s, 'private-host');
  }
}

export function scanText(text, ctx) {
  const hits = [];
  const lines = text.split('\n');
  lines.forEach((raw, idx) => {
    const line = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
    const push = (index, rule) => hits.push({ line: idx + 1, col: index + 1, rule });
    for (const m of line.matchAll(HOME_RE)) push(m.index, 'home-path');
    for (const m of line.matchAll(WORD_RE)) if (ctx.isDenied(m[0])) push(m.index, 'private-name');
    if (line.includes('@')) emailHits(line, ctx, push);
    for (const m of line.matchAll(IPV4_RE)) {
      const o = m.slice(1, 5).map(Number);
      if (o.some((n) => n > 255)) continue;
      if (!safeIp(...o)) push(m.index, 'ipv4');
    }
    hostHits(line, ctx, push);
    if (ctx.denyTerms && ctx.denyTerms.length) denyHits(line, ctx.denyTerms, push);
  });
  return hits;
}

// ---- deny file ----------------------------------------------------------------------------

const escapeRe = (t) => t.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
const CAMEL_RE = /[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g;

export function parseDeny(text, label) {
  const terms = [];
  const errors = [];
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    const at = `${label}:${i + 1}`;
    const parts = line.split(/\s+/);
    const mode = parts.shift();
    const except = [];
    while (parts.length > 1 && parts[parts.length - 1].startsWith('!')) except.unshift(parts.pop().slice(1));
    const term = parts.join(' ');
    if (!term) { errors.push(`${at}: expected "<substring|word|regex|regex-cs> <term> [!<path-glob>]..."`); return; }
    let re = null;
    try {
      if (mode === 'substring') re = new RegExp(escapeRe(term), 'gi');
      else if (mode === 'regex') re = new RegExp(term, 'gi');
      else if (mode === 'regex-cs') re = new RegExp(term, 'g');
      else if (mode !== 'word') { errors.push(`${at}: unknown mode "${mode}"`); return; }
    } catch (e) { errors.push(`${at}: bad regex (${e.message})`); return; }
    terms.push({ n: i + 1, mode, word: term.toLowerCase(), re, except: except.map(globToRegExp) });
  });
  return { terms, errors };
}

export function denyHits(line, terms, push) {
  for (const t of terms) {
    if (t.mode === 'word') {
      for (const m of line.matchAll(WORD_RE)) {
        const w = m[0];
        if (w.toLowerCase() === t.word) { push(m.index, `deny-term-${t.n}`); continue; }
        for (const p of w.matchAll(CAMEL_RE)) {
          if (p[0].toLowerCase() === t.word) { push(m.index + p.index, `deny-term-${t.n}`); break; }
        }
      }
    } else {
      for (const m of line.matchAll(t.re)) {
        if (m[0] === '') break;
        push(m.index, `deny-term-${t.n}`);
      }
    }
  }
}

// ---- allowlist ----------------------------------------------------------------------------

export function parseAllow(text, label) {
  const entries = [];
  const errors = [];
  text.split('\n').forEach((raw, i) => {
    const line = raw.trim();
    if (line === '' || line.startsWith('#')) return;
    const m = line.match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S.*)$/);
    const at = `${label}:${i + 1}`;
    if (!m) { errors.push(`${at}: expected "<path-glob> <rule> <permanent|pending> <reason>"`); return; }
    const [, glob, rule, status, reason] = m;
    if (!RULES.includes(rule)) { errors.push(`${at}: unknown rule "${rule}" (one of ${RULES.join(', ')})`); return; }
    if (!STATUSES.includes(status)) { errors.push(`${at}: status must be permanent or pending`); return; }
    entries.push({ glob, re: globToRegExp(glob), rule, status, reason, at, used: 0 });
  });
  return { entries, errors };
}

// ---- repo walk ----------------------------------------------------------------------------

function listFiles(root) {
  const out = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
    cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'],
  });
  return [...new Set(out.split('\0').filter(Boolean))].sort();
}

function readPublisher(root) {
  try {
    const m = JSON.parse(fs.readFileSync(path.join(root, '.claude-plugin', 'marketplace.json'), 'utf8'));
    return String((m.owner && m.owner.email) || '').toLowerCase();
  } catch { return ''; }
}

export function scanRepo({ root, allowFile, release = false, denyHashes = [], denyFile = null }) {
  const deny = new Set([...DEFAULT_DENY_HASHES, ...denyHashes].map((h) => h.toLowerCase()));
  const cache = new Map();
  const isDenied = (word) => {
    const w = word.toLowerCase();
    if (!cache.has(w)) cache.set(w, deny.has(sha(w)));
    return cache.get(w);
  };
  const publisher = readPublisher(root);

  let allow = { entries: [], errors: [] };
  const allowPath = allowFile || path.join(root, DEFAULT_ALLOW);
  if (fs.existsSync(allowPath)) {
    allow = parseAllow(fs.readFileSync(allowPath, 'utf8'), path.relative(root, allowPath) || allowPath);
  }
  if (allow.errors.length) return { errors: allow.errors };
  let extra = { terms: [], errors: [] };
  if (denyFile) {
    if (!fs.existsSync(denyFile)) return { errors: [`deny file not found: ${denyFile}`] };
    extra = parseDeny(fs.readFileSync(denyFile, 'utf8'), path.basename(denyFile));
    if (extra.errors.length) return { errors: extra.errors };
  }
  const termsFor = (rel) => extra.terms.filter((t) => !t.except.some((re) => re.test(rel)));

  const files = listFiles(root);
  const raw = [];
  let scanned = 0;
  for (const rel of files) {
    for (const m of rel.matchAll(WORD_RE)) {
      if (isDenied(m[0])) { raw.push({ file: rel, line: 0, col: 0, rule: 'private-name' }); break; }
    }
    const denyTerms = termsFor(rel);
    denyHits(rel, denyTerms, (_, rule) => raw.push({ file: rel, line: 0, col: 0, rule }));
    let buf;
    try {
      const st = fs.lstatSync(path.join(root, rel));
      if (!st.isFile()) continue;
      buf = fs.readFileSync(path.join(root, rel));
    } catch { continue; } // deleted in the working tree
    if (buf.subarray(0, 8000).includes(0)) continue; // binary
    scanned += 1;
    const ctx = { isDenied, publisher, publisherFile: PUBLISHER_RES.some((re) => re.test(rel)), codeFile: CODE_FILE.test(rel), denyTerms };
    for (const h of scanText(buf.toString('utf8'), ctx)) raw.push({ file: rel, ...h });
  }

  const hits = [];
  let pendingHits = 0;
  for (const h of raw) {
    const entry = allow.entries.find((e) => e.rule === h.rule && e.re.test(h.file));
    if (entry) {
      entry.used += 1;
      if (entry.status === 'pending') {
        pendingHits += 1;
        if (release) hits.push(h);
      }
      continue;
    }
    hits.push(h);
  }
  return { hits, scanned, pendingHits, entries: allow.entries };
}

// ---- CLI ----------------------------------------------------------------------------------

const USAGE = `usage: public-safety-scan.mjs [--root <dir>] [--allow <file>] [--release] [--deny-hash <sha256>]...
  --root       repo to scan (default: the current directory)
  --allow      allowlist file (default: <root>/${DEFAULT_ALLOW})
  --release    pending allowlist entries count as hits (the go-public check)
  --deny-hash  add the sha256 of one more lowercased private name
  --deny-file  extra terms that must not appear (see the header); the terms are never printed`;

function parseArgs(argv) {
  const o = { root: process.cwd(), allowFile: null, release: false, denyHashes: [], denyFile: null };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') o.help = true;
    else if (a === '--release') o.release = true;
    else if (a === '--root' && argv[i + 1]) o.root = path.resolve(argv[++i]);
    else if (a === '--allow' && argv[i + 1]) o.allowFile = path.resolve(argv[++i]);
    else if (a === '--deny-hash' && /^[0-9a-fA-F]{64}$/.test(argv[i + 1] || '')) o.denyHashes.push(argv[++i]);
    else if (a === '--deny-file' && argv[i + 1]) o.denyFile = path.resolve(argv[++i]);
    else { o.bad = a; break; }
  }
  return o;
}

export function main(argv = process.argv.slice(2)) {
  const o = parseArgs(argv);
  if (o.help) { process.stdout.write(`${USAGE}\n`); return 0; }
  if (o.bad) { process.stderr.write(`public-safety-scan: bad argument "${o.bad}"\n${USAGE}\n`); return 2; }
  try {
    execFileSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: o.root, stdio: 'ignore' });
  } catch {
    process.stderr.write('public-safety-scan: --root is not inside a git work tree\n');
    return 2;
  }
  const res = scanRepo(o);
  if (res.errors) {
    for (const e of res.errors) process.stderr.write(`public-safety-scan: ${e}\n`);
    return 2;
  }
  for (const h of res.hits) process.stdout.write(`${h.file}:${h.line}:${h.col} ${h.rule}\n`);
  for (const e of res.entries) {
    if (e.used === 0) process.stderr.write(`public-safety-scan: unused allowlist entry ${e.at} (${e.glob} ${e.rule})\n`);
  }
  const pendingEntries = res.entries.filter((e) => e.status === 'pending' && e.used > 0);
  if (res.pendingHits > 0) {
    const n = res.pendingHits;
    const k = pendingEntries.length;
    const what = `${n} ${n === 1 ? 'hit' : 'hits'}`;
    const entries = `${k} pending allowlist ${k === 1 ? 'entry' : 'entries'}`;
    process.stderr.write(o.release
      ? `public-safety-scan: ${what} under ${entries}, to fix before release:\n`
      : `public-safety-scan: ${what} allowed by ${entries}; --release fails on them\n`);
    if (o.release) for (const e of pendingEntries) process.stderr.write(`  pending ${e.at}: ${e.glob} ${e.rule} (${e.used}) - ${e.reason}\n`);
  }
  process.stderr.write(`public-safety-scan: ${res.scanned} files scanned, ${res.hits.length} ${res.hits.length === 1 ? 'hit' : 'hits'}${o.release ? ' (release mode)' : ''}\n`);
  return res.hits.length > 0 ? 1 : 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  process.exitCode = main();
}
