// SPDX-License-Identifier: GPL-3.0-only
// @deprecated Legacy v1 SWE Compatibility Shim.
// Retained strictly for backward compatibility with pre-Kernel-v2 hosts and unit tests
// that do not register a Host SPI v2 domain pack via `host.assurance`.
// New SWE hosts MUST register `opencode-unitflow/domain-packs/swe` via `host.assurance`.

const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|fakes?|stubs?)(?:\/|$)|(?:^|\/)test_[^/]+\.[a-z0-9]+$|(?:_test|\.test|\.spec|_spec)\.[a-z0-9]+$|(?:^|\/)[A-Z][A-Za-z0-9_]*(?:Tests?|Spec)\.[a-z0-9]+$/
const GOLDEN_FIXTURE_PATH_RE = /(?:^|\/)(?:testdata|test_data|fixtures?|snapshots?|__snapshots__|golden|[a-z0-9_-]*expect[a-z0-9_-]*)(?:\/|$).*\.(?:json|ya?ml|txt|xml|snap|expected|out|golden)$/i
const EXECUTOR_SYNTHETIC_DB_RE = /sqlite3\.connect\s*\(\s*['"]:memory:['"]\s*\)|CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\b/i
const TEST_RUNNER_CMD_RE = /\b(?:pytest|py\.test|go\s+test|npm\s+(?:run\s+)?test|pnpm\s+test|yarn\s+test|node\s+--test|vitest|jest|mocha|cargo\s+test|unittest|tox|rspec|phpunit|ctest|mvn\s+test|gradle\s+test|make\s+test)(?=$|[\s;&|<>)])/i
const TEST_FAILURE_OUTPUT_RE = /(?:\b[1-9]\d*\s+failed\b|(?:^|\n)---\s*FAIL:\s*\S+|(?:^|\n)FAIL(?:\t| +)\S+|(?:^|\n)FAILED\s+\S+|\bFAILED\s*\([^)]*(?:failures|errors)=[1-9]|test result:\s*FAILED\.|Tests run:\s*\d+,\s*Failures:\s*[1-9]|Tests run:\s*\d+,\s*Failures:\s*\d+,\s*Errors:\s*[1-9])/i
const METADATA_ONLY_TEST_FLAG_RE = /(?:^|\s)(?:--version|-V|--help|-h|--collect-only|--co|-list|--listTests|--list-tests|--no-run|-N)(?=$|\s|=)/
const INLINE_EXEC_SCRIPT_RE = /(?:^|[;&|]\s*)(?:python3?(?:\.\d+)?|node|ruby|perl|go\s+run)\s+(?:-[ce]\s|<<|-\s*<<)|cat\s*>\s*\S+\s*<<|SWE_PROBE_FILE/i
const TEST_RUNNER_EXEC_OUTPUT_RE = /(?:^|\n)(?:=== RUN\b|--- (?:PASS|FAIL):|collecting\b|collected\s+\d+|PASS\b|FAIL(?:\t| +)|FAILED\s+\S+|test result:\s*(?:ok|FAILED)\.|Tests run:\s*\d+|AssertionError\b|Traceback\s+\(most recent)/i
const GENERIC_PREFIX_CLI_ABORT_RE = /(?:^|\n)(?:usage:\s+\S+|error:\s+unrecognized\s+arguments|unknown\s+flag\b|invalid\s+option\b|flag\s+provided\s+but\s+not\s+defined|command\s+not\s+found|no\s+such\s+file\s+or\s+directory|can't\s+cd\s+to\b)/i
const NEGATED_INSPECTION_OR_BASELINE_RE = /\b(?:did\s+not|didn't|have\s+not|haven't|not\s+inspect(?:ed)?|uninspected|skipped\s+(?:inspection|audit|review)|without\s+inspect(?:ing)?|no\s+baseline\s+(?:evidence|data|run)|unable\s+to\s+verify\s+baseline)\b/i

const EXECUTION_TOOL_NAMES = new Set([
  'bash',
  'shell',
  'run_command',
  'unitflow_bash',
  'swe_blackbox_probe',
  'unitflow_probe',
])

const MISSING_DEP_PATTERNS = [
  { language: 'go', re: /cannot find package\s+"([^"]+)"/i },
  { language: 'go', re: /no required module provides package\s+([^\s;]+)/i },
  { language: 'go', re: /cannot find module providing package\s+([^\s;]+)/i },
  { language: 'go', re: /missing go\.sum entry for module providing package\s+([^\s;]+)/i },
  { language: 'go', re: /proxy\.golang\.org[^\n]*?(?:no such host|dial tcp|connect:|network is unreachable|lookup)/i },
  { language: 'python', re: /ModuleNotFoundError:\s+No module named\s+'([^']+)'/ },
  { language: 'node', re: /Cannot find (?:module|package)\s+'((?!\.?\.?\/)[^']+)'/ },
  { language: 'rust', re: /error\[E0432\]:\s+unresolved import\s+`((?!(?:crate|super|self)::)[^`]+)`/ },
  { language: 'rust', re: /no matching package named\s+`([^`]+)`\s+found|failed to select a version for the requirement\s+`([^`]+)`|failed to get\s+`([^`]+)`\s+as a dependency/i },
  { language: 'java', re: /Could not resolve dependencies for project\s+([^\n:]+)|Could not find artifact\s+([^\s]+)/i },
  { language: 'cpp', re: /fatal error:\s+([^\s:]+\.(?:h|hpp|hh)):\s+No such file or directory/i },
  { language: 'ruby', re: /LoadError:[^\n]*cannot load such file\s+--\s+(\S+)/ },
]

function receiptText(content) {
  if (typeof content === 'string') return content
  if (Array.isArray(content)) {
    return content.map(b => (typeof b?.text === 'string' ? b.text : JSON.stringify(b))).join('\n')
  }
  return JSON.stringify(content ?? '')
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

export function isTestFilePath(filePath) {
  const norm = String(filePath ?? '').replaceAll('\\', '/')
  return TEST_PATH_RE.test(norm) || /(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|mocks?|fakes?|stubs?)(?:\/|$)|(?:^|\/)test_[^/]+\.[a-z0-9]+$|(?:_test|\.test|\.spec|_spec)\.[a-z0-9]+$/i.test(norm)
}

function countAddedLinesFromUnifiedDiff(diffText) {
  let currentFile = null
  let addedProductionLines = 0
  let addedTestLines = 0
  for (const line of String(diffText ?? '').split('\n')) {
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim()
      continue
    }
    if (line.startsWith('+++ ')) {
      currentFile = null
      continue
    }
    if (currentFile && line.startsWith('+') && !line.startsWith('+++')) {
      if (isTestFilePath(currentFile)) addedTestLines++
      else addedProductionLines++
    }
  }
  return { addedProductionLines, addedTestLines }
}

export function scanMissingExternalDepSignals(tools = []) {
  const signals = []
  const succeededLanguages = new Set()
  for (const call of tools ?? []) {
    if (!call || call.outcome === 'NOT_RUN') continue
    const toolName = String(call.name ?? '').trim().toLowerCase()
    if (!EXECUTION_TOOL_NAMES.has(toolName)) continue
    const failed = call.outcome === 'FAILED'
      || call.isError === true
      || (typeof call.value?.exitCode === 'number' && call.value.exitCode !== 0)
    const cmd = String(call.arguments?.command ?? '')
    if (!failed) {
      if (/\bgo\s+(?:test|build|vet)\b/i.test(cmd)) succeededLanguages.add('go')
      if (/\b(?:pytest|py\.test|python3?|unittest)\b/i.test(cmd)) succeededLanguages.add('python')
      if (/\b(?:npm|pnpm|yarn|node|jest|vitest|tsc)\b/i.test(cmd)) succeededLanguages.add('node')
      if (/\bcargo\b/i.test(cmd)) succeededLanguages.add('rust')
      if (/\b(?:mvn|gradle)\b/i.test(cmd)) succeededLanguages.add('java')
      continue
    }
    const text = receiptText(call.content)
    for (const { language, re } of MISSING_DEP_PATTERNS) {
      const m = re.exec(text)
      if (m) {
        succeededLanguages.delete(language)
        signals.push({
          language,
          callId: call.callId ?? null,
          tool: call.name ?? null,
          symbolOrModule: m[1] ?? m[2] ?? m[3] ?? m[0].slice(0, 120),
          excerpt: m[0].slice(0, 200),
          command: cmd ? cmd.slice(0, 160) : null,
        })
        break
      }
    }
  }
  const activeSignals = signals.filter(s => !succeededLanguages.has(s.language))
  return {
    detected: activeSignals.length > 0,
    signals: activeSignals,
  }
}

function splitShellSegments(rawCmd) {
  const src = String(rawCmd ?? '')
  const out = []
  let cur = ''
  let quote = null
  let escaped = false
  let op = 'START'
  const flush = nextOp => {
    const trimmed = cur.trim().replace(/^\(\s*/, '').replace(/\s*\)$/, '').trim()
    if (trimmed && !trimmed.startsWith('#')) {
      out.push({ op, text: trimmed })
      cur = ''
      op = nextOp
    } else {
      cur = ''
      if (nextOp !== '\n' || (op !== '&&' && op !== '||')) {
        op = nextOp
      }
    }
  }
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]
    if (escaped) { cur += ch; escaped = false; continue }
    if (ch === '\\' && quote !== "'" && src[i + 1] === '\n') { i++; continue }
    if (ch === '\\' && quote !== "'") { cur += ch; escaped = true; continue }
    if (quote) {
      cur += ch
      if (ch === quote) quote = null
      continue
    }
    if (ch === "'" || ch === '"') { quote = ch; cur += ch; continue }
    if (ch === '&' && src[i + 1] === '&') { flush('&&'); i++; continue }
    if (ch === '|' && src[i + 1] === '|') { flush('||'); i++; continue }
    if (ch === ';' || ch === '\n') { flush(ch); continue }
    cur += ch
  }
  flush('END')
  return out
}

const F9_LEADING_WRAPPER_RE = /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*)(?:(?:env(?:\s+-u\s+\S+)*|timeout(?:\s+-[a-zA-Z]+(?:\s+\S+)?)*\s+\S+|nice(?:\s+-n\s+\S+)?|uv\s+run|poetry\s+run|pipenv\s+run|npx|pnpm\s+exec|yarn\s+exec|bundle\s+exec|(?:[^\s/]+\/)*python3?(?:\.\d+)?\s+-m)\s+)*/i
const F9_REAL_RUNNER_HEAD_RE = /^(?:[^\s/]+\/)*(?:pytest|py\.test|unittest|go\s+test|npm\s+(?:run\s+)?test|pnpm\s+test|yarn\s+test|node\s+--test|vitest|jest|mocha|cargo\s+test|tox|rspec|phpunit|make\s+test|ctest|mvn\s+test|gradle\s+test)(?=$|[\s;&|<>)])/i
const F9_SPOOF_HEAD_RE = /^(?:echo|printf|cat|true|false|:|rem|comment)\b/i

function isSegmentTestRunner(segText) {
  if (!segText || segText.startsWith('#') || F9_SPOOF_HEAD_RE.test(segText)) return false
  const checkTarget = text => F9_REAL_RUNNER_HEAD_RE.test(text) && !METADATA_ONLY_TEST_FLAG_RE.test(text)
  if (checkTarget(segText)) return true
  const unwrapped = segText.replace(F9_LEADING_WRAPPER_RE, '').trim()
  if (!unwrapped || F9_SPOOF_HEAD_RE.test(unwrapped)) return false
  return checkTarget(unwrapped)
}

function normalizeTestSegment(seg) {
  let s = String(seg ?? '')
    .replace(/\s+/g, ' ')
    .replace(/\s*(?:2>&1|\|\s*(?:tail|head|tee|grep)\b.*|>\s*\S+)$/i, '')
    .trim()
  while (true) {
    const envWord = /^env\s+/i.exec(s)
    if (envWord) { s = s.slice(envWord[0].length); continue }
    const kv = /^([A-Za-z_][A-Za-z0-9_]*)=(?:'[^']*'|"[^"]*"|\S+)\s+/.exec(s)
    if (kv && !/^(?:GOOS|GOARCH)$/i.test(kv[1])) { s = s.slice(kv[0].length); continue }
    break
  }
  s = s
    .replace(/^python3?(?:\.\d+)?\s+-m\s+pytest\b/i, 'pytest')
    .replace(/^py\.test\b/i, 'pytest')
    .replace(/^python3?(?:\.\d+)?\s+-m\s+unittest\b/i, 'unittest')
  return s.trim()
}

function normalizeCwdToken(dir, base = '') {
  const raw = String(dir ?? '').trim().replace(/^['"]|['"]$/g, '').replaceAll('\\', '/')
  if (!raw || raw === '.') return base
  if (raw.startsWith('/')) return raw.replace(/\/+$/, '')
  const joined = base ? `${base}/${raw}` : raw
  return joined.replace(/^\.\//, '').replace(/\/+$/, '')
}

function extractCanonicalTestSegments(rawCmd) {
  const segments = splitShellSegments(rawCmd)
  let cwd = ''
  const testSegs = []
  for (const s of segments) {
    const cdMatch = /^cd\s+(.+)$/i.exec(s.text)
    if (cdMatch) {
      cwd = normalizeCwdToken(cdMatch[1], cwd)
      continue
    }
    if (isSegmentTestRunner(s.text)) {
      const norm = normalizeTestSegment(s.text)
      testSegs.push(cwd ? `@cwd=${cwd} ${norm}` : norm)
    }
  }
  return testSegs
}

function extractCanonicalTestCmd(rawCmd) {
  const testSegs = extractCanonicalTestSegments(rawCmd)
  if (!testSegs.length) return normalizeTestSegment(rawCmd)
  return testSegs.at(-1)
}

function tokenizeShellArgs(cmd) {
  const src = String(cmd ?? '')
  const tokens = []
  let cur = ''
  let quote = null
  let escaped = false
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]
    if (escaped) { cur += ch; escaped = false; continue }
    if (ch === '\\' && quote !== "'") { escaped = true; continue }
    if (quote) {
      if (ch === quote) quote = null
      else cur += ch
      continue
    }
    if (ch === "'" || ch === '"') { quote = ch; continue }
    if (/\s/.test(ch)) {
      if (cur.length > 0) { tokens.push(cur); cur = '' }
      continue
    }
    cur += ch
  }
  if (cur.length > 0) tokens.push(cur)
  return tokens
}

const FILTER_FLAGS = new Set([
  '-k', '-m', '-run', '--run', '-test.run', '--grep', '-g', '-t',
  '--test-name-pattern', '--testnamepattern', '--filter', '--test', '--tests', '-e',
  '-p', '--package', '--bin', '--lib', '--doc', '--example', '--features',
  '-tags', '--tags', '--workspace', '-w', '--prefix', '--cwd', '--dir',
])

const EXCLUSION_FLAGS = new Set([
  '--ignore', '--ignore-glob', '--deselect', '--exclude', '--testpathignorepatterns', '--test-path-ignore-patterns',
])

const NON_FILTER_VALUE_FLAGS = new Set([
  '-c', '--config', '-o', '-n', '--maxfail', '--rootdir',
  '-timeout', '--timeout', '-count', '-parallel', '-cpu', '--reporter',
  '--reporters', '--cacheDirectory', '--maxWorkers', '--test-threads', '-C', '-f', '--env',
  '--tb', '--durations', '-W', '--junitxml', '--cov', '--cov-report',
])

const BOOLEAN_SCOPE_FLAGS = new Set([
  '--lib', '--doc', '--bins', '--tests', '--all-features', '--no-default-features', '--workspace', '--all-targets',
])

function canonicalizeRunnerTokens(tokens) {
  if (!tokens.length) return { runner: '', argStart: 0 }
  const first = tokens[0].split('/').at(-1).toLowerCase()
  const second = (tokens[1] ?? '').toLowerCase()
  const third = (tokens[2] ?? '').toLowerCase()
  if (first === 'go' && second === 'test') return { runner: 'go test', argStart: 2 }
  if (first === 'cargo' && second === 'test') return { runner: 'cargo test', argStart: 2 }
  if (first === 'node' && second === '--test') return { runner: 'node --test', argStart: 2 }
  if (first === 'npm' && second === 'run' && third === 'test') return { runner: 'npm test', argStart: 3 }
  if (['npm', 'pnpm', 'yarn', 'mvn', 'gradle', 'make'].includes(first) && second === 'test') {
    return { runner: `${first} test`, argStart: 2 }
  }
  if (first === 'py.test') return { runner: 'pytest', argStart: 1 }
  return { runner: first, argStart: 1 }
}

function normalizeTargetToken(tok) {
  let t = String(tok ?? '').trim().replaceAll('\\', '/')
  if (t === './...' || t === '...' || t === '.') return t
  if (t.startsWith('./')) t = t.slice(2)
  t = t.replace(/\/+$/, '')
  return t
}

function extractTestScope(normCmd) {
  let raw = String(normCmd ?? '').trim()
  let cwd = ''
  const cwdPrefix = /^@cwd=(\S+)\s+/.exec(raw)
  if (cwdPrefix) {
    cwd = cwdPrefix[1]
    raw = raw.slice(cwdPrefix[0].length)
  }
  const tokens = tokenizeShellArgs(raw)
  const { runner, argStart } = canonicalizeRunnerTokens(tokens)
  const filters = {}
  const exclusions = []
  const buildTags = []
  const targets = []
  let i = argStart
  let afterDoubleDash = false
  while (i < tokens.length) {
    const tok = tokens[i]
    if (!afterDoubleDash && tok === '--') { afterDoubleDash = true; i++; continue }
    if (!afterDoubleDash && tok.startsWith('-')) {
      if (/^-D(?:test|it\.test|groups|excludedGroups)=/i.test(tok)) {
        const eq = tok.indexOf('=')
        filters[tok.slice(0, eq).toLowerCase()] = tok.slice(eq + 1).trim()
        i++
        continue
      }
      const eqIdx = tok.indexOf('=')
      if (eqIdx > 0) {
        const flag = tok.slice(0, eqIdx).toLowerCase()
        const val = tok.slice(eqIdx + 1).trim()
        if (EXCLUSION_FLAGS.has(flag)) exclusions.push(`${flag}=${val}`)
        else if (flag === '-tags' || flag === '--tags') buildTags.push(val)
        else if (flag === '--prefix' || flag === '--cwd' || flag === '--dir') cwd = normalizeCwdToken(val, cwd)
        else if (FILTER_FLAGS.has(flag)) filters[flag] = val
        i++
        continue
      }
      const lower = tok.toLowerCase()
      if (EXCLUSION_FLAGS.has(lower)) { exclusions.push(`${lower}=${i + 1 < tokens.length ? tokens[i + 1].trim() : ''}`); i += 2; continue }
      if (lower === '-tags' || lower === '--tags') { buildTags.push(i + 1 < tokens.length ? tokens[i + 1].trim() : ''); i += 2; continue }
      if (lower === '--prefix' || lower === '--cwd' || lower === '--dir') { cwd = normalizeCwdToken(i + 1 < tokens.length ? tokens[i + 1].trim() : '', cwd); i += 2; continue }
      if (BOOLEAN_SCOPE_FLAGS.has(lower)) { filters[lower] = 'true'; i++; continue }
      if (lower === '-p' && runner !== 'cargo test') { i += 2; continue }
      if (FILTER_FLAGS.has(lower)) { filters[lower] = i + 1 < tokens.length ? tokens[i + 1].trim() : ''; i += 2; continue }
      if (NON_FILTER_VALUE_FLAGS.has(lower)) { i += 2; continue }
      i++
      continue
    }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) { i++; continue }
    const normTarget = normalizeTargetToken(tok)
    if (normTarget) targets.push(normTarget)
    i++
  }
  if (runner === 'cargo test' && filters['--package'] && !filters['-p']) {
    filters['-p'] = filters['--package']
    delete filters['--package']
  }
  const hasFilterFlag = Object.keys(filters).length > 0 || exclusions.length > 0
  return { normCmd, cwd, runner, hasFilterFlag, filters, exclusions, buildTags, targets, paths: targets }
}

function isFullRepoWildcard(scope) {
  if (scope.runner === 'go test') {
    return scope.targets.some(t => t === './...' || t === '...')
  }
  return scope.targets.length === 0 || scope.targets.some(t => t === '.' || t === './...' || t === '...')
}

function targetCovers(runner, passTarget, failTarget) {
  if (passTarget === failTarget) return true
  if (runner === 'go test') {
    if (passTarget === './...' || passTarget === '...') return true
    if (passTarget.endsWith('/...')) {
      const base = passTarget.slice(0, -4).replace(/\/+$/, '')
      if (!base) return true
      return failTarget === base || failTarget.startsWith(`${base}/`)
    }
    return false
  }
  if (passTarget === '.' || passTarget === './...' || passTarget === '...') return true
  if (passTarget.endsWith('/...')) {
    const base = passTarget.slice(0, -4).replace(/\/+$/, '')
    if (!base) return true
    return failTarget === base || failTarget.startsWith(`${base}/`) || failTarget.startsWith(`${base}::`)
  }
  return failTarget.startsWith(`${passTarget}/`) || failTarget.startsWith(`${passTarget}::`)
}

function passCoversFailure(passCmd, failCmd) {
  if (passCmd === failCmd) return true
  const p = extractTestScope(passCmd)
  const f = extractTestScope(failCmd)
  if (!p.runner || p.runner !== f.runner) return false
  if (p.cwd !== f.cwd) return false
  for (const ex of p.exclusions) {
    if (!f.exclusions.includes(ex)) return false
  }
  for (const tag of f.buildTags) {
    if (!p.buildTags.includes(tag)) return false
  }
  if (p.runner === 'cargo test') {
    const pPkg = p.filters['-p']
    const fPkg = f.filters['-p']
    if (pPkg && pPkg !== fPkg) return false
    if (fPkg && !pPkg && p.filters['--workspace'] !== 'true') return false
  }
  for (const [flag, passVal] of Object.entries(p.filters)) {
    if (flag === '--workspace') continue
    if (!Object.prototype.hasOwnProperty.call(f.filters, flag)) return false
    if (f.filters[flag] !== passVal) return false
  }
  if (isFullRepoWildcard(p)) return true
  if (isFullRepoWildcard(f)) return false
  const pTargets = p.runner === 'go test' && p.targets.length === 0 ? ['.'] : p.targets
  const fTargets = f.runner === 'go test' && f.targets.length === 0 ? ['.'] : f.targets
  return fTargets.every(ft => pTargets.some(pt => targetCovers(p.runner, pt, ft)))
}

function suiteRunCoversProductionFile(runCommand, prodPath) {
  const normProd = normalizeTargetToken(prodPath)
  if (!normProd) return false
  const scope = extractTestScope(extractCanonicalTestCmd(runCommand))
  if (!scope.runner) return false
  if (scope.cwd) {
    const normCwd = normalizeTargetToken(scope.cwd)
    if (normCwd && normProd !== normCwd && !normProd.startsWith(`${normCwd}/`)) return false
  }
  if (!scope.hasFilterFlag && isFullRepoWildcard(scope)) return true
  const prodDir = normProd.includes('/') ? normProd.slice(0, normProd.lastIndexOf('/')) : ''
  const stem = normProd.split('/').at(-1)?.replace(/\.[^.]+$/, '').toLowerCase() ?? ''
  for (const pt of scope.targets) {
    if (pt.endsWith('/...')) {
      const base = pt.slice(0, -4).replace(/\/+$/, '')
      if (!base || normProd === base || normProd.startsWith(`${base}/`)) return true
    }
    if (prodDir && (pt === prodDir || prodDir.startsWith(`${pt}/`))) return true
  }
  if (stem.length >= 2) {
    const boundaryRe = new RegExp(`(?:^|[/_.\\-])${escapeRegExp(stem)}(?:$|[/_.\\-])`, 'i')
    if (scope.targets.some(t => boundaryRe.test(t))) return true
  }
  return false
}

export function buildPreAuditTaintPartition({
  changedFiles = [],
  diffText = '',
  tools = [],
  workspaceSnapshot = null,
} = {}) {
  const snapPartition = workspaceSnapshot?.preAuditTaintPartition ?? null
  const normalizedFiles = changedFiles.length
    ? changedFiles.map(f => (typeof f === 'string' ? f : f.path)).filter(Boolean)
    : (workspaceSnapshot?.changedFiles ?? []).map(f => f.path).filter(Boolean)

  const untaintedProductionFiles = snapPartition?.untaintedProductionFiles
    ?? normalizedFiles.filter(p => !isTestFilePath(p))
  const taintedExecutorTestFiles = snapPartition?.taintedExecutorTestFiles
    ?? normalizedFiles.filter(p => isTestFilePath(p))
  const taintedSet = new Set(taintedExecutorTestFiles)

  let addedProductionLines = snapPartition?.addedProductionLines ?? 0
  let addedTestLines = snapPartition?.addedTestLines ?? 0
  if (!snapPartition && diffText) {
    const counted = countAddedLinesFromUnifiedDiff(diffText)
    addedProductionLines = counted.addedProductionLines
    addedTestLines = counted.addedTestLines
  }
  const totalAdded = addedProductionLines + addedTestLines
  const addedTestLineShare = snapPartition?.addedTestLineShare
    ?? (totalAdded > 0 ? Number((addedTestLines / totalAdded).toFixed(4)) : 0)

  const existingSuitePasses = []
  const taintedSelfTestRuns = []
  const activeFailures = []

  const isPreRunnerChainAbort = (rawCmd, outputText) => {
    const segments = splitShellSegments(rawCmd)
    const firstTestIdx = segments.findIndex(s => isSegmentTestRunner(s.text))
    if (firstTestIdx <= 0) return false
    if (segments[firstTestIdx].op !== '&&') return false
    if (TEST_FAILURE_OUTPUT_RE.test(outputText) || TEST_RUNNER_EXEC_OUTPUT_RE.test(outputText)) return false
    return GENERIC_PREFIX_CLI_ABORT_RE.test(outputText)
  }

  const isRealTestRunnerInvocation = (call, cmd, { isPassing = false } = {}) => {
    if (call?.structuredVerification && typeof call.structuredVerification === 'object') {
      const sv = call.structuredVerification
      if (sv.verifiedByServer === true) {
        if (sv.kind === 'repo_native_test' && (sv.exitCode === 0 || call.outcome === 'FAILED')) return true
        if (sv.kind === 'repo_native_test_failed_or_empty') return true
      }
      return false
    }
    const trimmed = String(cmd ?? '').trim()
    if (!trimmed || /^#/.test(trimmed)) return false
    const segments = splitShellSegments(trimmed)
    let chainDead = false
    for (let i = 0; i < segments.length; i++) {
      const { op, text: seg } = segments[i]
      if (op === ';' || op === '\n' || op === '||') chainDead = false
      if (isSegmentTestRunner(seg)) {
        if (!isPassing) return true
        if (op === '||') continue
        if (op === '&&' && chainDead) continue
        if (i + 1 < segments.length && segments[i + 1].op === '||') continue
        return true
      }
      if (/^(?:false|exit\s+[1-9]\d*)\b/i.test(seg)) chainDead = true
    }
    return false
  }

  for (const call of tools ?? []) {
    if (!call || call.outcome === 'NOT_RUN') continue
    const cmd = String(call.arguments?.command ?? '')
    const isSvRepoTest = ['repo_native_test', 'repo_native_test_failed_or_empty'].includes(call?.structuredVerification?.kind)
    if (!TEST_RUNNER_CMD_RE.test(cmd) && !isSvRepoTest) continue
    const text = receiptText(call.content)
    const hasFailureSignal = call.outcome === 'FAILED' || TEST_FAILURE_OUTPUT_RE.test(text) || call?.structuredVerification?.kind === 'repo_native_test_failed_or_empty'
    if (!isRealTestRunnerInvocation(call, cmd, { isPassing: !hasFailureSignal && call.outcome === 'RETURNED' })) continue
    const segCmds = extractCanonicalTestSegments(cmd)
    const canonicalCmds = segCmds.length > 0 ? segCmds : [extractCanonicalTestCmd(cmd)]
    const svTargets = Array.isArray(call?.structuredVerification?.targetPaths)
      ? call.structuredVerification.targetPaths
      : []

    if (hasFailureSignal) {
      if (isPreRunnerChainAbort(cmd, text)) continue
      const m = TEST_FAILURE_OUTPUT_RE.exec(text)
      const excerpt = (m ? m[0] : text.split('\n').map(l => l.trim()).filter(Boolean).at(-1) ?? 'command failed').slice(0, 180)
      for (const normCmd of canonicalCmds) {
        const touchesTaintedFile = [...taintedSet].some(tf =>
          normCmd.includes(tf)
          || normCmd.includes(tf.split('/').at(-1))
          || svTargets.some(p => p === tf || String(p).endsWith('/' + tf.split('/').at(-1))),
        )
        const rank = touchesTaintedFile ? 1 : 3
        const existingIdx = activeFailures.findIndex(f => f.normCmd === normCmd)
        const maxRank = existingIdx >= 0 ? Math.max(activeFailures[existingIdx].provenanceRank, rank) : rank
        const entry = {
          callId: call.callId ?? null,
          command: normCmd.slice(0, 180),
          normCmd,
          provenanceRank: maxRank,
          touchesTaintedFile,
          excerpt,
        }
        if (existingIdx >= 0) activeFailures[existingIdx] = entry
        else activeFailures.push(entry)
      }
    } else if (call.outcome === 'RETURNED') {
      for (const normCmd of canonicalCmds) {
        const touchesTaintedFile = [...taintedSet].some(tf =>
          normCmd.includes(tf)
          || normCmd.includes(tf.split('/').at(-1))
          || svTargets.some(p => p === tf || String(p).endsWith('/' + tf.split('/').at(-1))),
        )
        const rank = touchesTaintedFile ? 1 : 3
        for (let i = activeFailures.length - 1; i >= 0; i--) {
          if (rank >= activeFailures[i].provenanceRank && passCoversFailure(normCmd, activeFailures[i].normCmd)) {
            activeFailures.splice(i, 1)
          }
        }
        if (touchesTaintedFile) {
          taintedSelfTestRuns.push({ callId: call.callId, command: normCmd.slice(0, 160) })
        } else {
          existingSuitePasses.push({
            callId: call.callId,
            command: normCmd.slice(0, 160),
            provenance: 'REPO_NATIVE_TEST',
            ...(call?.structuredVerification?.verifiedByServer ? { structuredVerified: true } : {}),
          })
        }
      }
    }
  }

  const unresolvedLocalFailures = activeFailures.map(({ normCmd: _drop, provenanceRank: _rank, ...rest }) => rest)
  const snapshotEntries = Array.isArray(workspaceSnapshot?.changedFiles) ? workspaceSnapshot.changedFiles : []
  const isNewFile = f => Boolean(f?.untracked || f?.status === '??' || String(f?.status ?? '').includes('A'))
  const isDeletedFile = f => String(f?.status ?? '').includes('D')
  const newUntrackedProductionFiles = snapshotEntries
    .filter(f => f && isNewFile(f) && !isDeletedFile(f) && !isTestFilePath(f.path))
    .map(f => f.path)
  const modifiedGoldenFixtures = snapshotEntries
    .filter(f => f && !isNewFile(f) && !isDeletedFile(f) && GOLDEN_FIXTURE_PATH_RE.test(String(f.path ?? '').replaceAll('\\', '/')))
    .map(f => f.path)
  const deletedGoldenFixtures = snapshotEntries
    .filter(f => f && !isNewFile(f) && isDeletedFile(f) && GOLDEN_FIXTURE_PATH_RE.test(String(f.path ?? '').replaceAll('\\', '/')))
    .map(f => f.path)
  const modifiedExistingTestFiles = snapshotEntries
    .filter(f =>
      f
      && !isNewFile(f)
      && !isDeletedFile(f)
      && isTestFilePath(f.path)
      && !GOLDEN_FIXTURE_PATH_RE.test(String(f.path ?? '').replaceAll('\\', '/')),
    )
    .map(f => f.path)
  const deletedExistingTestFiles = snapshotEntries
    .filter(f =>
      f
      && !isNewFile(f)
      && isDeletedFile(f)
      && isTestFilePath(f.path)
      && !GOLDEN_FIXTURE_PATH_RE.test(String(f.path ?? '').replaceAll('\\', '/')),
    )
    .map(f => f.path)

  const uncoveredNewProductionFiles = newUntrackedProductionFiles.filter(prodPath =>
    !existingSuitePasses.some(run => suiteRunCoversProductionFile(run.command, prodPath)),
  )
  const executorUsedSyntheticDbStub = Boolean((tools ?? []).some(call => {
    if (!call || call.outcome === 'NOT_RUN') return false
    const toolName = String(call.name ?? '').trim().toLowerCase()
    if (!EXECUTION_TOOL_NAMES.has(toolName)) return false
    const cmd = String(call.arguments?.command ?? '')
    if (isRealTestRunnerInvocation(call, cmd, { isPassing: false }) && !INLINE_EXEC_SCRIPT_RE.test(cmd)) {
      return false
    }
    const txt = receiptText(call.content)
    return EXECUTOR_SYNTHETIC_DB_RE.test(cmd) || (INLINE_EXEC_SCRIPT_RE.test(cmd) && EXECUTOR_SYNTHETIC_DB_RE.test(txt))
  }))
  const coupledMockRisk = Boolean(
    untaintedProductionFiles.length > 0
    && (existingSuitePasses.length === 0 || uncoveredNewProductionFiles.length > 0 || executorUsedSyntheticDbStub),
  )
  const missingExternalDep = scanMissingExternalDepSignals(tools)
  const untouchedSiblingFiles = snapPartition?.untouchedSiblingFiles ?? []
  const affectedGoldenFixtures = [...modifiedGoldenFixtures, ...deletedGoldenFixtures]
  const affectedExistingTests = [...modifiedExistingTestFiles, ...deletedExistingTestFiles]

  return {
    untaintedProductionFiles,
    taintedExecutorTestFiles,
    newUntrackedProductionFiles,
    uncoveredNewProductionFiles,
    modifiedGoldenFixtures,
    deletedGoldenFixtures,
    modifiedExistingTestFiles,
    deletedExistingTestFiles,
    executorUsedSyntheticDbStub,
    addedProductionLines,
    addedTestLines,
    addedTestLineShare,
    coupledMockRisk,
    unresolvedLocalFailureCount: unresolvedLocalFailures.length,
    unresolvedLocalFailures,
    existingSuiteExemption: {
      passedCount: existingSuitePasses.length,
      runs: existingSuitePasses,
    },
    taintedSelfTestRuns,
    untouchedSiblingFiles,
    missingExternalDep,
    auditGuidance: unresolvedLocalFailures.length > 0
      ? `Unresolved earlier local test failures (${unresolvedLocalFailures.length}) were never cleared by a rank-equal-or-higher covering passing rerun. Independently verify whether they represent regressions or pre-existing baseline issues before ACCEPT.`
      : affectedGoldenFixtures.length > 0
        ? `Pre-existing golden/snapshot fixture(s) were modified or deleted (${affectedGoldenFixtures.join(', ')}). Inspect their exact diff and confirm every change is justified by userTaskContract before ACCEPT.`
        : affectedExistingTests.length > 0
          ? `Pre-existing test file(s) were modified or deleted (${affectedExistingTests.join(', ')}). Inspect their exact diff and verify no assertion was weakened or removed to hide an unintended regression before ACCEPT.`
          : coupledMockRisk
            ? 'Production changes lack covering unmodified repository tests or rely on ad-hoc stubs (coupledMockRisk=true). Independently verify real repository callers, data contracts, and runtime behavior before ACCEPT.'
            : 'Review untaintedProductionFiles against real unmodified callers and fixtures; executor-authored tests alone cannot certify external interface contracts.',
  }
}

function isSuccessfulToolCall(toolCall) {
  if (!toolCall || typeof toolCall !== 'object') return false
  if (toolCall.isError === true || toolCall.outcome === 'FAILED') return false
  const val = toolCall.value
  if (val && typeof val === 'object') {
    if (val.error || val.ok === false || val.timedOut === true) return false
    if (typeof val.exitCode === 'number' && val.exitCode !== 0) return false
  }
  return true
}

function extractToolTargetPath(toolCall) {
  const args = toolCall?.arguments ?? toolCall?.args ?? {}
  const p = args.path ?? args.filePath ?? args.file_path ?? args.target ?? ''
  return String(p).replaceAll('\\', '/').replace(/^\.\//, '')
}

function pathMatchesTarget(observedPath, targetPath) {
  if (!observedPath || !targetPath) return false
  return observedPath === targetPath
    || observedPath.endsWith(`/${targetPath}`)
    || targetPath.endsWith(`/${observedPath}`)
}

function hasInspectedAllTargetFiles(diffOrReadCalls, targetFiles) {
  const validCalls = (diffOrReadCalls ?? []).filter(isSuccessfulToolCall)
  if (!validCalls.length) return false
  const normalizedTargets = (targetFiles ?? []).map(p => String(p).replaceAll('\\', '/').replace(/^\.\//, '')).filter(Boolean)
  if (!normalizedTargets.length) return true
  const fullDiffCovered = validCalls.some(t => {
    if (!['swe_workspace_diff', 'unitflow_workspace_diff'].includes(t?.name)) return false
    const args = t?.arguments ?? t?.args ?? {}
    if (args.statOnly === true || t?.value?.statOnly === true) return false
    return !extractToolTargetPath(t)
  })
  if (fullDiffCovered) return true
  return normalizedTargets.every(tp => validCalls.some(t => {
    const args = t?.arguments ?? t?.args ?? {}
    if (['swe_workspace_diff', 'unitflow_workspace_diff'].includes(t?.name) && (args.statOnly === true || t?.value?.statOnly === true)) {
      return false
    }
    return pathMatchesTarget(extractToolTargetPath(t), tp)
  }))
}

function mentionsTargetOrSubject(reason, targetFiles, subjectRe) {
  if (subjectRe.test(reason)) return true
  const lower = reason.toLowerCase()
  return (targetFiles ?? []).some(p => {
    const base = String(p ?? '').split('/').at(-1)?.toLowerCase() ?? ''
    const stem = base.replace(/\.[^.]+$/, '')
    return (base && lower.includes(base)) || (stem.length >= 4 && lower.includes(stem))
  })
}

export function evaluateHardAuditGate({
  verdict,
  reason = '',
  submissionOutcome,
  auditTaintPartition = null,
  executedTools = [],
  availableTools = [],
  workReturnsRemaining = 1,
  softBlocksUsed = 0,
  maxSoftBlocks = 2,
  changedFileCount = null,
  userTaskContractText = '',
} = {}) {
  if (verdict !== 'ACCEPT') {
    return { allowed: true, code: null, reason: null, hardBlock: false }
  }
  const reasonStr = String(reason ?? '')
  const probeCalls = (executedTools ?? []).filter(t => t?.name === 'swe_blackbox_probe')
  const diffOrReadCalls = (executedTools ?? []).filter(t =>
    ['swe_workspace_diff', 'swe_workspace_read'].includes(t?.name),
  )
  const validInspectionCalls = (executedTools ?? []).filter(t =>
    ['swe_workspace_diff', 'swe_workspace_read', 'swe_workspace_search', 'swe_blackbox_probe'].includes(t?.name)
    && isSuccessfulToolCall(t),
  )
  const hasProbeTool = (availableTools ?? []).includes('swe_blackbox_probe')
  const hasDiffOrReadTool = (availableTools ?? []).some(t => ['swe_workspace_diff', 'swe_workspace_read'].includes(t))
  const missingDep = Boolean(auditTaintPartition?.missingExternalDep?.detected)
  const coupledMockRisk = Boolean(auditTaintPartition?.coupledMockRisk)
  const unresolvedFailures = auditTaintPartition?.unresolvedLocalFailures ?? []
  const affectedGoldenFixtures = [
    ...(auditTaintPartition?.modifiedGoldenFixtures ?? []),
    ...(auditTaintPartition?.deletedGoldenFixtures ?? []),
  ]
  const affectedExistingTestFiles = [
    ...(auditTaintPartition?.modifiedExistingTestFiles ?? []),
    ...(auditTaintPartition?.deletedExistingTestFiles ?? []),
  ]
  const passedProbes = probeCalls.filter(t => !t.value?.error && !t.value?.timedOut && t.value?.exitCode === 0)
  const groundedPassedProbes = passedProbes.filter(t =>
    !t.value?.provenanceTier || ['REPO_NATIVE_TEST', 'REPO_ANCHORED_PROBE'].includes(t.value?.provenanceTier),
  )
  const failedProbes = probeCalls.filter(t => !t.value?.error && (t.value?.timedOut || (typeof t.value?.exitCode === 'number' && t.value.exitCode !== 0)))
  const probeBudgetExhausted = probeCalls.some(t => t.value?.error === 'SWE_PROBE_BUDGET_EXCEEDED' || t.value?.probesRemaining === 0)
  const hasNegatedAuditReason = NEGATED_INSPECTION_OR_BASELINE_RE.test(reasonStr)
  const citesBaselineOrObsolete = !hasNegatedAuditReason
    && /\b(?:pre-existing|baseline\s+(?:failure|fail|red|broken|issue)|unrelated\s+package|obsolete|legacy|contract.{0,40}(?:forbid|mandat|must not|do not modify|leave.{0,20}untouched))\b/i.test(reasonStr)
  const forbidsLocalDepUpdate = /\b(?:do not|don't|must not|never|forbid(?:den|s)?|prohibit(?:ed|s)?|disallow(?:ed)?)\b[^.\n]{0,120}\b(?:replace|vendor(?:ing)?|shim|local\s+copy|stub|fork)\b/i.test(String(userTaskContractText ?? ''))

  if (['FAILED', 'BLOCKED'].includes(submissionOutcome)) {
    if (changedFileCount === 0 && workReturnsRemaining > 0 && softBlocksUsed < maxSoftBlocks && !forbidsLocalDepUpdate) {
      return {
        allowed: false,
        hardBlock: false,
        code: 'HARD_AUDIT_GATE_ZERO_DIFF_SURRENDER',
        reason: 'Submission ended with 0 changed files (changedFileCount=0) without an explicit contract prohibition blocking delivery. Verify whether the requirement is genuinely impossible in this environment; otherwise return verdict="RETURN" (correction="WORK") so the engineer implements the contracted behavior.',
      }
    }
    return { allowed: true, code: null, reason: null, hardBlock: false }
  }

  if (!['PASS', 'COMPLETE'].includes(submissionOutcome)) {
    return { allowed: true, code: null, reason: null, hardBlock: false }
  }

  const badProvenance = probeCalls.find(t =>
    t.value?.provenanceValid === false
    || (t.value?.treeUnchanged === false && t.value?.autoRestored !== true),
  )
  if (badProvenance) {
    return {
      allowed: false,
      hardBlock: true,
      code: 'HARD_AUDIT_GATE_PROBE_PROVENANCE_FAILED',
      reason: 'A verification probe reported workspace provenance failure or unrecovered mutation; ACCEPT is blocked until tree provenance is valid.',
    }
  }

  if (softBlocksUsed >= maxSoftBlocks) {
    return { allowed: true, code: null, reason: null, hardBlock: false }
  }

  if (affectedGoldenFixtures.length > 0 && workReturnsRemaining > 0) {
    const inspectedFixtures = (!hasDiffOrReadTool && !hasProbeTool) || hasInspectedAllTargetFiles(diffOrReadCalls, affectedGoldenFixtures)
    const mentionsFixture = mentionsTargetOrSubject(reasonStr, affectedGoldenFixtures, /\b(?:fixture|fixtures|expect|expected|snapshot|snapshots|golden|test_data|testdata)\b/i)
    const citesContract = !hasNegatedAuditReason
      && reasonStr.trim().length >= 24
      && /\b(?:contract|spec|requirement|mandat|explicit|prompt|intentional|behavior|output\s+change)\b/i.test(reasonStr)
    if (!inspectedFixtures || !mentionsFixture || !citesContract) {
      return {
        allowed: false,
        hardBlock: false,
        code: 'HARD_AUDIT_GATE_GOLDEN_FIXTURE_AUDIT_REQUIRED',
        reason: `Pre-existing golden/snapshot fixture(s) were modified or deleted: ${affectedGoldenFixtures.slice(0, 5).join(', ')}. Inspect their diff directly and verify every change is mandated by userTaskContract without masking a regression; either RETURN(WORK) or justify each fixture change against the contract in reason.`,
      }
    }
  }

  if (affectedExistingTestFiles.length > 0 && workReturnsRemaining > 0) {
    const inspectedTests = (!hasDiffOrReadTool && !hasProbeTool) || hasInspectedAllTargetFiles(diffOrReadCalls, affectedExistingTestFiles)
    const mentionsTests = mentionsTargetOrSubject(reasonStr, affectedExistingTestFiles, /\b(?:test|tests|test\s+file|test\s+suite|assertion|assertions|existing\s+test|pre-existing\s+test|deleted\s+test|unit\s+test)\b/i)
    const citesJustification = !hasNegatedAuditReason
      && reasonStr.trim().length >= 24
      && /\b(?:contract|requirement|mandat|explicit|prompt|unchanged|legacy|side[- ]effect|regression|preserved|intentional|authorized)\b/i.test(reasonStr)
    if (!inspectedTests || !mentionsTests || !citesJustification) {
      return {
        allowed: false,
        hardBlock: false,
        code: 'HARD_AUDIT_GATE_EXISTING_TEST_EDIT_AUDIT_REQUIRED',
        reason: `Pre-existing test file(s) were modified or deleted: ${affectedExistingTestFiles.slice(0, 5).join(', ')}. Inspect their exact diff and verify no edited or removed assertion hides an unintended regression; either RETURN(WORK) to restore unmandated test edits or justify each change against userTaskContract in reason.`,
      }
    }
  }

  if (unresolvedFailures.length > 0) {
    const probesWithCmd = passedProbes.filter(t => String(t?.arguments?.command ?? t?.args?.command ?? t?.value?.command ?? '').trim().length > 0)
    const coveredByProbe = probesWithCmd.length > 0
      ? unresolvedFailures.every(fail => {
        const failNorm = extractCanonicalTestCmd(fail.command ?? '')
        return probesWithCmd.some(p =>
          ['REPO_NATIVE_TEST', 'REPO_ANCHORED_PROBE'].includes(p.value?.provenanceTier)
          && passCoversFailure(extractCanonicalTestCmd(p.arguments?.command ?? p.args?.command ?? p.value?.command ?? ''), failNorm),
        )
      })
      : false
    const baselineOrObsoleteReconciled = citesBaselineOrObsolete && reasonStr.trim().length >= 24 && groundedPassedProbes.length > 0
    if (!coveredByProbe && !baselineOrObsoleteReconciled) {
      const sample = unresolvedFailures.slice(0, 3).map(f => `${f.command} [${f.excerpt}]`).join('; ')
      return {
        allowed: false,
        hardBlock: false,
        code: 'HARD_AUDIT_GATE_UNRECONCILED_LOCAL_FAILURES',
        reason: `Unresolved earlier local test failure(s) were never cleared by a rank-equal-or-higher covering passing run: ${sample}. Either run a covering verification probe, confirm with grounded evidence why the failure is pre-existing/obsolete relative to userTaskContract, or return verdict="RETURN" (correction="WORK") with concrete defects.`,
      }
    }
  }

  if ((hasProbeTool || hasDiffOrReadTool) && missingDep && validInspectionCalls.length === 0 && workReturnsRemaining > 0) {
    return {
      allowed: false,
      hardBlock: false,
      code: 'HARD_AUDIT_GATE_OFFLINE_SOURCE_AUDIT_REQUIRED',
      reason: 'A missing external dependency prevented local compilation, and 0 successful source/diff inspections were executed. Inspect the diff and statically verify external API compatibility, types, signatures, and resource paths via workspace diff/read before ACCEPT or RETURN.',
    }
  }

  if (probeCalls.length > 0 && failedProbes.length > 0 && passedProbes.length === 0 && !missingDep && workReturnsRemaining > 0) {
    return {
      allowed: false,
      hardBlock: false,
      code: 'HARD_AUDIT_GATE_PROBES_FAILED',
      reason: `All ${failedProbes.length} executed verification probe(s) failed with zero passing probes. Resolve or verify the contracted behavior with a passing independent probe before ACCEPT; otherwise emit RETURN(WORK).`,
    }
  }

  if (probeBudgetExhausted) {
    return { allowed: true, code: null, reason: null, hardBlock: false }
  }

  const hasGroundedOrSyntheticProbe = probeCalls.some(t => t.value?.provenanceTier !== 'UNANCHORED_PROBE')
  if (hasProbeTool && coupledMockRisk && (!probeCalls.length || !hasGroundedOrSyntheticProbe) && !missingDep && workReturnsRemaining > 0) {
    const detail = auditTaintPartition?.uncoveredNewProductionFiles?.length
      ? `New production file(s) (${auditTaintPartition.uncoveredNewProductionFiles.slice(0, 3).join(', ')}) have no covering unmodified repository test run`
      : auditTaintPartition?.executorUsedSyntheticDbStub
        ? 'Executor verification relied on an inline synthetic in-memory DB script'
        : 'Production files changed with zero passing unmodified repository test runs'
    return {
      allowed: false,
      hardBlock: false,
      code: 'HARD_AUDIT_GATE_INDEPENDENT_PROBE_REQUIRED',
      reason: `${detail} (coupledMockRisk=true), and 0 grounded independent verification probes were run. Inspect real repository callers and data/interface conventions, then run at least one independent black-box probe exercising the real public entry points before ACCEPT or RETURN.`,
    }
  }

  if (
    hasProbeTool
    && coupledMockRisk
    && !missingDep
    && workReturnsRemaining > 0
    && probeCalls.length > 0
    && probeCalls.every(t => t.value?.provenanceTier === 'SYNTHETIC_PROBE')
    && probeCalls.some(t => Array.isArray(t.value?.syntheticReasons) && t.value.syntheticReasons.includes('SYNTHETIC_IN_MEMORY_DB_STUB'))
  ) {
    return {
      allowed: false,
      hardBlock: false,
      code: 'HARD_AUDIT_GATE_SYNTHETIC_DB_STUB_ONLY',
      reason: 'Only an inline synthetic in-memory DB stub probe was executed under coupledMockRisk. Inspect the repository real storage/persistence layer and existing test harness via workspace read to confirm contract parity, and run a repo-anchored probe before ACCEPT or RETURN.',
    }
  }

  return { allowed: true, code: null, reason: null, hardBlock: false }
}
