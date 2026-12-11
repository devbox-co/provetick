export type HarnessPanelLevel = 'on' | 'off' | 'ask' | 'deny'

export type HarnessPanelSwitch = {
  name: string
  group: 'safety' | 'workflow'
  description: string
  levels: HarnessPanelLevel[]
  // what the file says (any of the four levels, also one the switch has no button for)
  value: HarnessPanelLevel
  // what the hook that reads it acts on: ask on a switch read as == "off" is on, on autonomy off
  acts: HarnessPanelLevel
  source: 'local' | 'main' | 'team' | 'default'
}

export type HarnessPanelTicket = {
  id: string
  title: string
  status: string
  phase: string
  mode: string
  verifyResult: string
  nextAction: string
}

export type HarnessPanelError = {
  at: string
  component: string
  error: string
  where: string
}

export type HarnessPanelStatsSide = {
  stops: number
  topRules: { rule: string; count: number }[]
  firstRuns: number
  firstPasses: number
  retries: number
  escalations: number
  doneByMode: { mode: string; count: number }[]
  agents: number
  costUsd: number
  crashes: number
  lessonsAdded: number
  lessonsReused: number
  sessions: number
  created: number
  doneCheckFails: number
  reproduced: number
  grilled: number
}

export type HarnessPanelStats = {
  dir: string
  lines: number
  recent: number
  isCapped: boolean
  project: HarnessPanelStatsSide
  all: HarnessPanelStatsSide
  hasConsent: boolean
  lastSent: string | null
  hasAdminKey: boolean
  // `harness-report status`'s words when it ran (consent yes|no|stale, key ok|missing|unpinned|
  // mismatch|bad), else from the files: consent yes|no, key ok|missing
  consent: string
  key: string
  reportSource: 'status' | 'files'
}

export type HarnessPanelSnapshot = {
  at: number
  root: string
  home: string
  project: string
  statsProject: string
  hasProfile: boolean
  profileProblem: string | null
  version: string | null
  minVersion: string
  isOutdated: boolean
  switches: HarnessPanelSwitch[]
  localFile: string
  localNote: string | null
  isLocalIgnored: boolean
  owners: string[]
  tickets: HarnessPanelTicket[]
  ticketsOpen: number
  workDir: string
  errorCount: number
  errorsApprox: boolean
  errorsFile: string | null
  errors: HarnessPanelError[]
  lessonsProject: number
  lessonsShared: number | null
  lessonsNewest: { title: string; from: 'project' | 'shared' }[]
  stats: HarnessPanelStats
  problem: string | null
}

export type HarnessPanelNotice = { text: string; tone: 'success' | 'error' }

declare module 'claude-code' {
  interface PluginState {
    'harness-panel': {
      snapshot: Shaped<HarnessPanelSnapshot | null>
      notice: HarnessPanelNotice | null
      autoOpened: boolean
    }
  }
}
