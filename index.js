/**
 * DevEco Code token bridge for the Magpie gateway.
 *
 * DevEco Code stores its OAuth access token AES-256-GCM encrypted under a key
 * that a nearby `token.dek` file wraps. The Magpie gateway in front of DSH
 * needs that token in clear as the provider API key, and it goes stale about
 * every 30 minutes. This plugin unwraps the token on demand, pushes it into
 * Magpie with its own CLI (so a running gateway picks it up), and exposes two
 * tools so the agent can read the remaining lifetime and force a resync.
 *
 * Every import is a node: builtin or a plugin-local module: a profile's
 * node_modules holds only what the profile installed, never the DSH core
 * packages, so a static import of `@deepseek-ai/dsh-tools` would fail to
 * resolve at load time.
 *
 * @module dsh-deveco-magpie
 */

import { spawn, spawnSync } from 'node:child_process'
import { createDecipheriv, createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Directory holding this module, used to find portable sibling installs. */
const PLUGIN_DIR = dirname(fileURLToPath(import.meta.url))

/** Cordis plugin name. */
export const name = 'deveco-magpie'

/** Services this plugin reads. */
export const inject = ['tools']

/**
 * Configurable keys and their defaults. Paths are left empty on purpose: the
 * shipped patch must install on any machine, so {@link resolveConfig} probes
 * the usual locations (or `DEVECO_HOME`) before falling back to the cwd.
 */
export const DEFAULTS = {
  devecoRoot: '',
  magpieBin: '',
  agentPort: 17128,
  gatewayPort: 3425,
  autoStartGateway: true,
  gatewayStartTimeoutSeconds: 20,
  providerId: 'deveco-llm',
  minTokenGapSeconds: 300,
  syncOnStart: true,
}

const TOKEN_FIELDS = ['ciphertext', 'iv', 'authTag']
/** DevEco seals the data key under `token.dek`'s `encryptedDek`, not `ciphertext`. */
const DEK_FIELDS = ['encryptedDek', 'iv', 'authTag']
const MAGPIE_TIMEOUT_MS = 20_000

/**
 * The `provider` verbs this plugin knows how to hand a key to, in probe order.
 * Every entry reads the token from stdin, so it never appears in argv.
 */
const PROMOTE_COMMANDS = [
  ['key', ['-'], token => `${token}\n`],
  ['set', [], token => `key=${token}\n`],
]

/** Index into PROMOTE_COMMANDS that last succeeded, with the token it fit. */
let lastPushCommand = -1
let lastPushDigest = ''

/**
 * Decide which PROMOTE_COMMANDS entries to try, best first.
 * @param known - the index that worked for this very token, when there is one.
 * @returns indexes into PROMOTE_COMMANDS.
 */
function probeOrder(known) {
  const all = PROMOTE_COMMANDS.map((_, index) => index)
  if (known === undefined) return all
  return [known, ...all.filter(index => index !== known)]
}

/** Resolve the row's config over {@link DEFAULTS}. */
function resolveConfig(config) {
  const merged = { ...DEFAULTS, ...(config ?? {}) }
  return {
    devecoRoot: findDevecoRoot(merged.devecoRoot),
    magpieBin: findMagpieBin(merged.magpieBin),
    agentPort: Number(merged.agentPort) || DEFAULTS.agentPort,
    gatewayPort: Number(merged.gatewayPort) || DEFAULTS.gatewayPort,
    autoStart: merged.autoStartGateway !== false,
    gatewayStartTimeoutMs:
      Math.max(2_000, (Number(merged.gatewayStartTimeoutSeconds) || DEFAULTS.gatewayStartTimeoutSeconds) * 1000),
    providerId: String(merged.providerId),
    gapMs: Math.max(0, Number(merged.minTokenGapSeconds) || 0) * 1000,
    syncOnStart: merged.syncOnStart !== false,
  }
}

/** Absolute path for a configured directory or file, resolved against the cwd. */
function resolveAbsolute(value) {
  return isAbsolute(value) ? value : resolve(process.cwd(), value)
}

/** A directory is a DevEco user-data root when its `data/deveco` side exists. */
function looksLikeDevecoRoot(dir) {
  return dir !== '' && existsSync(join(dir, 'data', 'deveco'))
}

/**
 * DevEco root recorded by a sibling `dsh-deveco-connect` install.
 *
 * That plugin already found the installation when it launched the proxy, so a
 * user who runs it should not have to declare the path twice. Its config is an
 * ordinary row in the profile patch: `- id: dsh-deveco-connect` with a
 * `devecoRoot` (or `devecoHome`) key. Only a path that really holds a DevEco
 * store is accepted, so a stale row cannot redirect the plugin.
 * @returns an absolute path, or undefined when no sibling row names one.
 */
function devecoRootFromConnect() {
  // `DSH_DEVECO_ROOT` is this bridge's own override, so a machine where the
  // DevEco install sits on another drive needs no config-file edit at all.
  const ownRoot = process.env.DSH_DEVECO_ROOT
  if (typeof ownRoot === 'string' && looksLikeDevecoRoot(ownRoot.trim())) {
    return resolveAbsolute(ownRoot.trim())
  }
  const candidates = [
    process.env.DSH_PROFILE_ROOT,
    ...splitPath(process.env.DSH_PROFILE_ROOTS ?? ''),
    join(homedir(), '.dsh', 'profiles', 'desktop'),
    join(homedir(), '.dsh'),
  ].filter(value => typeof value === 'string' && value !== '')
  for (const root of candidates) {
    let text
    try {
      text = readFileSync(join(root, 'cordis.patch.yml'), 'utf8')
    } catch {
      continue
    }
    // The row is a shallow YAML mapping; scanning lines beats importing a parser.
    const found = matchRowPath(text)
    if (found !== undefined && looksLikeDevecoRoot(found)) return resolveAbsolute(found)
  }
  return undefined
}

/**
 * Pull `devecoRoot`/`devecoHome` out of the dsh-deveco-connect row.
 * @param text - a profile patch's YAML text.
 * @returns the configured path, or undefined.
 */
function matchRowPath(text) {
  const lines = text.split(/\r?\n/)
  let inRow = false
  for (const line of lines) {
    if (/^\s*-\s+id:\s*dsh-deveco-connect\s*$/.test(line)) {
      inRow = true
      continue
    }
    if (inRow && /^\s*-\s+id:/.test(line)) break
    if (!inRow) continue
    const match = /^\s+(devecoRoot|devecoHome):\s*['"]?(.+?)['"]?\s*$/.exec(line)
    if (match) return match[2]
  }
  return undefined
}

/** Split a `path.delimiter`-separated list, dropping empty entries. */
function splitPath(value) {
  return String(value).split(process.platform === 'win32' ? ';' : ':').map(part => part.trim()).filter(Boolean)
}

/**
 * Locate the DevEco Code user-data root.
 *
 * Order: the configured value (empty means "probe"), then `DEVECO_HOME`, then
 * the paths DevEco Code and its opencode fork use on Windows, macOS and Linux.
 * The configured value wins even when it looks wrong, so a deliberate setting
 * is never silently replaced by a nearby directory.
 * @param configured - `devecoRoot` from the patch row, or empty.
 * @returns an absolute directory; a non-existent path when nothing matched.
 */
export function findDevecoRoot(configured) {
  if (typeof configured === 'string' && configured.trim() !== '') {
    return resolveAbsolute(configured.trim())
  }
  const fromEnv = process.env.DEVECO_HOME
  if (typeof fromEnv === 'string' && fromEnv.trim() !== '') {
    return resolveAbsolute(fromEnv.trim())
  }
  const fromConnect = devecoRootFromConnect()
  if (fromConnect !== undefined) return fromConnect
  const fromPortable = portableDevecoRoot()
  if (fromPortable !== undefined) return fromPortable
  const home = homedir()
  const candidates = [
    join(home, '.deveco'),
    join(home, '.config', 'deveco'),
    join(home, 'AppData', 'Roaming', 'deveco'),
    join(home, 'AppData', 'Local', 'deveco'),
    join(home, 'AppData', 'Roaming', 'Huawei', 'DevEcoStudio'),
    join(home, 'Library', 'Application Support', 'deveco'),
  ]
  return candidates.find(looksLikeDevecoRoot) ?? candidates[0]
}

/**
 * Locate the Magpie launcher.
 *
 * Order: the configured value, `MAGPIE_BIN`, then the installer's usual spots.
 * On Windows `.com` comes first because it is the native console entry and
 * passes arguments through untouched; `magpie.cmd` is only a wrapper.
 * @param configured - `magpieBin` from the patch row, or empty.
 * @returns an absolute path; a non-existent one when nothing matched.
 */
export function findMagpieBin(configured) {
  if (typeof configured === 'string' && configured.trim() !== '') {
    return resolveAbsolute(configured.trim())
  }
  const fromEnv = process.env.MAGPIE_BIN
  if (typeof fromEnv === 'string' && fromEnv.trim() !== '') {
    return resolveAbsolute(fromEnv.trim())
  }
  const home = homedir()
  const dirs = [
    join(home, '.magpie'),
    join(home, 'AppData', 'Local', 'magpie'),
    join(home, 'AppData', 'Roaming', 'magpie'),
    join(home, '.local', 'bin'),
    join(home, 'Library', 'Application Support', 'magpie'),
    '/opt/magpie',
    '/usr/local/bin',
  ]
  const names = process.platform === 'win32'
    ? ['magpie.com', 'magpie.exe']
    : ['magpie']
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = join(dir, name)
      if (existsSync(candidate)) return candidate
    }
  }
  // A portable or hand-placed build is not in any of the usual spots, but is
  // often on PATH, or sits next to this plugin as `<workspace>/magpie`.
  const onPath = findOnPath(process.platform === 'win32' ? names : ['magpie'])
  if (onPath !== undefined) return onPath
  const portable = portableMagpieBin()
  if (portable !== undefined) return portable
  return join(dirs[0], names[0])
}

/**
 * Look a program up on PATH using the platform's own resolver.
 * @param names - executable names, in preference order.
 * @returns the first absolute match, or undefined.
 */
function findOnPath(names) {
  for (const name of names) {
    const probe = spawnSync(process.platform === 'win32' ? 'where' : 'which', [name], {
      encoding: 'utf8',
      windowsHide: true,
    })
    if (probe.status !== 0 || typeof probe.stdout !== 'string') continue
    const hit = probe.stdout.split(/\r?\n/).map(line => line.trim()).find(line => line !== '')
    if (hit !== undefined && existsSync(hit)) return hit
  }
  return undefined
}

/**
 * A portable Magpie checkout sitting beside this plugin, `<workspace>/magpie`.
 *
 * Hand-placed builds (the ones installed by unzipping a release) are neither
 * on PATH nor in an installer's directory, so they are invisible to the probe
 * above. Looking at the sibling directory covers the layout this plugin itself
 * is usually dropped into: `<workspace>/dsh-deveco-magpie` next to
 * `<workspace>/magpie`. Only an existing launcher is accepted.
 * @returns an absolute path, or undefined when there is no sibling build.
 */
function portableMagpieBin() {
  const names = process.platform === 'win32'
    ? ['magpie.com', 'magpie-windows-amd64.exe']
    : ['magpie']
  const parent = dirname(PLUGIN_DIR)
  for (const name of names) {
    const candidate = join(parent, 'magpie', name)
    if (existsSync(candidate)) return candidate
  }
  return undefined
}

/**
 * A portable DevEco Code user-data root sitting beside this plugin.
 *
 * `dsh-deveco-connect` runs its proxy against a DevEco store it was pointed at
 * directly, usually `<workspace>/deveco`, without writing that path into any
 * profile row. Probing the sibling directory finds the same store. A path only
 * counts when it holds `data/deveco`, the same test used everywhere else.
 * @returns an absolute path, or undefined when there is no sibling store.
 */
function portableDevecoRoot() {
  const candidate = join(dirname(PLUGIN_DIR), 'deveco')
  return looksLikeDevecoRoot(candidate) ? candidate : undefined
}

/**
 * Run the Magpie CLI and feed `stdin` to it.
 * @param bin - launcher path.
 * @param argv - arguments after the executable.
 * @param stdin - text written to the child's stdin, then closed.
 * @returns exit code plus both streams.
 */
function runMagpie(bin, argv, stdin) {
  return new Promise((resolvePromise) => {
    const child = spawn(bin, argv, {
      cwd: dirname(bin),
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    })
    let stdout = ''
    let stderr = ''
    let settled = false
    const finish = (code, out, err) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolvePromise({ code, stdout: out, stderr: err })
    }
    const timer = setTimeout(() => {
      child.kill()
      finish(-1, '', `Magpie did not answer within ${MAGPIE_TIMEOUT_MS / 1000}s`)
    }, MAGPIE_TIMEOUT_MS)
    child.on('error', error => finish(-1, stdout, String(error?.message ?? error)))
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('close', code => finish(code ?? -1, stdout, stderr))
    child.stdin.on('error', () => {})
    child.stdin.end(stdin)
  })
}

/**
 * Base64 text from a DevEco record, or undefined when the field is unusable.
 * Whitespace is stripped because the store writes some fields with line breaks.
 */
function decodeBase64(value) {
  if (typeof value !== 'string') return undefined
  const compact = value.replace(/\s+/g, '')
  return compact.length > 0 ? Buffer.from(compact, 'base64') : undefined
}

/**
 * Unwrap one AES-256-GCM record stored the way DevEco Code stores it.
 * @param key - the wrapping key (a KEK for `token.dek`, a DEK for the token).
 * @param record - the sealed record; field names come from `fields`.
 * @param fields - ciphertext, iv and authTag field names on that record.
 * @returns the plaintext as a Buffer.
 */
function decryptRecord(key, record, fields = TOKEN_FIELDS) {
  const [ciphertext, iv, tag] = fields.map(field => decodeBase64(record?.[field]))
  if (!ciphertext || !iv || !tag) throw new Error(`record is missing ${fields.join(', ')}`)
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(ciphertext), decipher.final()])
  } catch {
    // A failed tag check reads the same for a wrong key and for a rotated
    // record; the caller can only report that nothing current was readable.
    throw new Error('cannot authenticate the record with the current key')
  }
}

/**
 * Read the DevEco access token out of the encrypted store.
 * @param devecoRoot - DevEco Code user-data directory.
 * @returns token text, its expiry in epoch milliseconds, and how it was read.
 */
async function readDevecoToken(devecoRoot) {
  const dataDir = join(devecoRoot, 'data', 'deveco')
  const configDir = join(devecoRoot, 'config', 'deveco')
  let auth
  try {
    auth = JSON.parse(await readFile(join(dataDir, 'auth.json'), 'utf8'))
  } catch (error) {
    throw new Error(`cannot read auth.json: ${error?.code ?? error?.message ?? error}`)
  }
  const entry = auth?.deveco
  if (entry?.access === undefined) throw new Error('auth.json has no deveco.access record')
  const access = entry.access
  if (TOKEN_FIELDS.every(field => typeof access[field] === 'string' && access[field] !== '')) {
    const dekMeta = JSON.parse(await readFile(join(configDir, 'token.dek'), 'utf8'))
    const kekId = dekMeta?.kekId ?? 'kek-v1'
    const kek = await readFile(join(configDir, 'keys', `${kekId}.bin`))
    const dek = decryptRecord(kek, dekMeta, DEK_FIELDS)
    const token = decryptRecord(dek, access).toString('utf8').trim()
    return { token, expiresAt: Number(entry.expires) || undefined, source: 'decrypted' }
  }
  const plain = access.token
  if (typeof plain === 'string' && plain.length > 0) {
    return { token: plain.trim(), expiresAt: Number(entry.expires) || undefined, source: 'plain' }
  }
  throw new Error('deveco.access holds neither a sealed record nor a plain token')
}

/**
 * Leftover lifetime of the local token, which DevEco Code refreshes itself.
 * @param devecoRoot - DevEco Code user-data directory.
 * @returns expiry in epoch milliseconds, when the store records one.
 */
async function readExpiry(devecoRoot) {
  try {
    const auth = JSON.parse(await readFile(join(devecoRoot, 'data', 'deveco', 'auth.json'), 'utf8'))
    const expires = Number(auth?.deveco?.expires)
    return Number.isFinite(expires) && expires > 0 ? expires : undefined
  } catch {
    return undefined
  }
}

/**
 * Push one token into Magpie, replacing the provider key the gateway reads.
 * @param bin - Magpie launcher.
 * @param providerId - provider row whose key changes.
 * @param token - clear access token.
 * @returns whether Magpie accepted it, with the CLI's last words when not.
 */
async function pushKey(bin, providerId, token) {
  // The key travels on stdin so it never lands in a process command line.
  // Magpie's CLI has no `provider key` verb, so the two forms are probed in a
  // fixed order and the first one that is accepted wins; the winner is
  // remembered by the token hash so later pushes only try that form.
  // Guessing from stderr alone was not reliable: a spawn failure arrives as an
  // `error` event with an empty code, which cannot be told from a CLI that
  // simply rejected the arguments.
  const digest = createHash('sha256').update(token).digest('hex').slice(0, 16)
  const known = digest === lastPushDigest ? lastPushCommand : undefined
  let result
  for (const index of probeOrder(known)) {
    const [verb, extra, stdin] = PROMOTE_COMMANDS[index]
    result = await runMagpie(bin, ['provider', verb, providerId, ...extra], stdin(token))
    if (result.code === 0) {
      lastPushCommand = index
      lastPushDigest = digest
      return { ok: true, detail: summarize(result) }
    }
  }
  return { ok: false, detail: summarize(result) }
}

/**
 * Summarise one Magpie run as a single line for the tool's result.
 * @param result - what `runMagpie` resolved with.
 * @returns the last few lines the CLI printed, or its exit code.
 */
function summarize(result) {
  const output = `${result.stdout}\n${result.stderr}`.trim()
  return output.length > 0 ? output.split('\n').slice(-3).join(' | ') : `exit ${result.code}`
}

/**
 * Ask the gateway on `port` whether it serves, and how many models it lists.
 * A listening port with zero models is the signature of a gateway started with
 * the wrong working directory (`magpie.exe` instead of `magpie.com`), so the
 * count matters as much as `up`.
 * @param port - the gateway's port (`gatewayPort`, 3425 by default).
 * @param timeoutMs - how long to wait for the HTTP answer.
 * @returns `up`, the `models` count when the body parsed, and `error` when not.
 */
async function probeGateway(port = 3425, timeoutMs = 3_000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const response = await fetch(`http://127.0.0.1:${port}/v1/models`, {
      headers: { authorization: 'Bearer magpie' },
      signal: controller.signal,
    })
    if (!response.ok) return { up: true, error: `HTTP ${response.status}` }
    let models
    try {
      const body = await response.json()
      models = Array.isArray(body?.data) ? body.data.length : 0
    } catch {
      models = 0
    }
    return { up: true, models }
  } catch (error) {
    return { up: false, error: String(error?.message ?? error) }
  } finally {
    clearTimeout(timer)
  }
}

/**
 * PID that is LISTENING on `port`, read from netstat.
 * The gateway is a plain child process, not a service, so this is the only
 * portable way to name it without a platform API.
 * @param port - the TCP port to look for.
 * @returns the listening PID, or 0 when nothing listens (or on non-Windows).
 */
function gatewayPid(port) {
  if (process.platform !== 'win32') return 0
  const result = spawnSync('netstat', ['-ano', '-p', 'tcp'], {
    encoding: 'utf8', windowsHide: true, timeout: 5_000,
  })
  if (typeof result.stdout !== 'string') return 0
  const needle = `:${port}`
  for (const line of result.stdout.split('\n')) {
    const columns = line.trim().split(/\s+/)
    if (columns.length < 5) continue
    if (!columns[1].endsWith(needle)) continue
    if (!/^listening$/i.test(columns[3])) continue
    const pid = Number(columns[4])
    if (Number.isFinite(pid) && pid > 0) return pid
  }
  return 0
}

/** Executable name behind `pid`, best effort — used only to describe the status. */
function processLabel(pid) {
  if (process.platform !== 'win32' || !(pid > 0)) return undefined
  const result = spawnSync('tasklist', ['/FI', `PID eq ${pid}`, '/FO', 'CSV', '/NH'], {
    encoding: 'utf8', windowsHide: true, timeout: 5_000,
  })
  const line = String(result.stdout ?? '').trim().split('\n')[0] ?? ''
  const match = /^"([^"]+)"/.exec(line)
  return match === null ? undefined : match[1]
}

/**
 * Launch the gateway in the background, detached from DSH.
 * `windowsHide` plus `stdio: 'ignore'` is what keeps the console window out of
 * the user's face; `detached` keeps it alive after DSH exits.
 * @param bin - the `magpie.com` launcher (the `.com` shim picks the right data dir).
 * @param port - the port to wait for.
 * @param timeoutMs - how long to wait for the port to start answering.
 * @returns whether it came up, the PID when known, and the failure reason.
 */
async function startGateway(bin, port, timeoutMs) {
  if (typeof bin !== 'string' || bin === '') {
    return { started: false, error: 'magpieBin is not resolved; set it in the plugin config' }
  }
  const existing = gatewayPid(port)
  if (existing > 0) return { started: false, already: true, pid: existing }
  let child
  try {
    child = spawn(bin, ['serve'], {
      cwd: dirname(bin),
      detached: true,
      stdio: 'ignore',
      windowsHide: true,
    })
  } catch (error) {
    return { started: false, error: String(error?.message ?? error) }
  }
  let spawnError = ''
  child.on('error', error => { spawnError = String(error?.message ?? error) })
  child.on('exit', () => {})
  child.unref()
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    await new Promise(resolvePromise => setTimeout(resolvePromise, 400))
    if (spawnError !== '') return { started: false, error: spawnError }
    const probe = await probeGateway(port, 1_500)
    if (probe.up) return { started: true, pid: gatewayPid(port) || child.pid, models: probe.models }
  }
  return { started: false, error: `gateway did not answer on port ${port} within ${Math.round(timeoutMs / 1000)}s` }
}

/**
 * Stop the process that listens on `port`.
 * Only ever called for an explicit user request: killing a gateway another
 * tool started would break that tool without warning.
 * @param port - the port whose listener should be killed.
 * @returns whether a process was killed and which PID it was.
 */
async function stopGateway(port) {
  const pid = gatewayPid(port)
  if (pid === 0) return { stopped: false, error: 'nothing is listening' }
  const result = spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], {
    encoding: 'utf8', windowsHide: true, timeout: 10_000,
  })
  if (result.status !== 0) {
    return { stopped: false, pid, error: `${result.stderr || result.stdout || 'taskkill failed'}`.trim() }
  }
  for (let attempt = 0; attempt < 10; attempt += 1) {
    await new Promise(resolvePromise => setTimeout(resolvePromise, 300))
    if (!(await probeGateway(port, 1_000)).up) return { stopped: true, pid }
  }
  return { stopped: true, pid }
}

/**
 * Ask the deveco proxy what it is actually serving. `running` tells whether
 * the port answers at all; `minutesLeft` is that session's deadline. This is
 * the authoritative lifetime: the token sealed in auth.json expires about 30
 * minutes after DevEco Code last refreshed it, but the proxy signs in again
 * through its own long-lived JWT and hands out a token sealed nowhere.
 * @param port - the proxy's port (`agentPort`, 17128 by default).
 * @returns the status, or `running: false` when nothing answers.
 */
async function probeProxy(port) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), 3_000)
  try {
    const response = await fetch(`http://127.0.0.1:${port}/v2/status`, { signal: controller.signal })
    if (!response.ok) return { running: true, error: `HTTP ${response.status}` }
    const body = await response.json()
    return {
      running: true,
      loggedIn: body.logged_in === true,
      user: typeof body.user === 'string' ? body.user : undefined,
      realName: body.real_name === true,
      minutesLeft: Math.round((Number(body.expires_in_ms) || 0) / 60_000),
      version: typeof body.proxy_version === 'string' ? body.proxy_version : undefined,
    }
  } catch {
    return { running: false }
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Register the two tools and, when configured, sync once at activation.
 * @param ctx - plugin context carrying `tools`.
 * @param config - the patch row's config, merged over {@link DEFAULTS}.
 */
export function apply(ctx, config) {
  const resolved = resolveConfig(config)
  const tools = ctx.get('tools')
  if (tools === undefined) {
    ctx.logger?.warn?.('deveco-magpie: no tools service; nothing registered')
    return
  }
  let lastSyncAt = 0
  let lastLocalSeen = ''

  /**
   * Who is currently holding the gateway port. `external` means something other
   * than this plugin started it (a manual `magpie serve`, another tool), and the
   * watchdog leaves it alone unless it disappears.
   */
  const gateway = { owner: 'none', pid: 0, startedAt: 0, lastError: '', lastCheck: 0 }

  const warn = message => {
    if (ctx.logger?.warn) ctx.logger.warn(message)
    else console.warn(message)
  }

  /**
   * Make sure the gateway answers, starting it when it does not and
   * `autoStartGateway` is on.
   * @param reason - where the check came from, for the log line.
   * @returns the probe result plus `started`/`error`.
   */
  async function ensureGateway(reason) {
    gateway.lastCheck = Date.now()
    const probe = await probeGateway(resolved.gatewayPort)
    if (probe.up) {
      if (gateway.owner === 'none') {
        gateway.owner = 'external'
        gateway.pid = gatewayPid(resolved.gatewayPort)
        gateway.lastError = ''
      }
      return { ...probe, started: false }
    }
    if (!resolved.autoStart) {
      gateway.owner = 'none'
      gateway.pid = 0
      return { up: false, started: false, error: 'autoStartGateway is off' }
    }
    const started = await startGateway(resolved.magpieBin, resolved.gatewayPort, resolved.gatewayStartTimeoutMs)
    if (started.started) {
      gateway.owner = 'plugin'
      gateway.pid = started.pid ?? 0
      gateway.startedAt = Date.now()
      gateway.lastError = ''
      const msg = `deveco-magpie: gateway started (pid ${gateway.pid}) on port ${resolved.gatewayPort} for ${reason}`
      if (ctx.logger?.info) ctx.logger.info(msg); else console.log(msg)
    } else {
      gateway.lastError = started.error ?? 'unknown failure'
      gateway.pid = gatewayPid(resolved.gatewayPort)
      if (!started.already) warn(`deveco-magpie: gateway did not start (${reason}): ${gateway.lastError}`)
    }
    return { up: started.started || started.already === true, started: started.started === true, pid: gateway.pid, error: started.error }
  }

  /**
   * Bring Magpie's copy of the token up to date when the local one is newer.
   * @param force - ignore both the gap and the unchanged check.
   * @returns a report the tools render and the activation hook logs.
   */
  async function sync(force) {
    const now = Date.now()
    if (!force && now - lastSyncAt < resolved.gapMs) {
      return { synced: false, reason: 'recent', expiresAt: await readExpiry(resolved.devecoRoot) }
    }
    let token
    let expiresAt
    try {
      const read = await readDevecoToken(resolved.devecoRoot)
      token = read.token
      expiresAt = read.expiresAt
    } catch (error) {
      return { synced: false, reason: 'unreadable', error: String(error?.message ?? error) }
    }
    const signature = `${token.length}:${token.slice(-8)}`
    if (!force && signature === lastLocalSeen) {
      return { synced: false, reason: 'unchanged', expiresAt }
    }
    const pushed = await pushKey(resolved.magpieBin, resolved.providerId, token)
    lastSyncAt = now
    if (!pushed.ok) {
      return { synced: false, reason: 'magpie-failed', expiresAt, error: pushed.detail }
    }
    lastLocalSeen = signature
    return { synced: true, expiresAt }
  }

  ctx.effect(() => tools.register(defineTool({
    name: 'deveco_token_status',
    host: 'independent',
    description:
      'Report which DevEco session the Magpie gateway is really using: the deveco proxy\'s remaining '
      + 'lifetime, whether its auth.json copy is still readable, and whether Magpie answers. Read-only.',
    parameters: {},
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['proxyRunning', 'readable', 'gatewayUp', 'providerId'],
        properties: {
          proxyRunning: { type: 'boolean' },
          proxyLoggedIn: { type: 'boolean' },
          user: { type: 'string' },
          proxyMinutesLeft: { type: 'number' },
          proxyVersion: { type: 'string' },
          readable: { type: 'boolean' },
          fileExpiresAt: { type: 'string' },
          fileMinutesLeft: { type: 'number' },
          gatewayUp: { type: 'boolean' },
          gatewayPid: { type: 'number' },
          gatewayOwner: { type: 'string' },
          gatewayModels: { type: 'number' },
          providerId: { type: 'string' },
          lastSyncAt: { type: 'string' },
          error: { type: 'string' },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    async execute() {
      const now = Date.now()
      const proxy = await probeProxy(resolved.agentPort)
      const gatewayProbe = await probeGateway(resolved.gatewayPort)
      let readable = true
      let fileExpires
      let error
      try {
        fileExpires = (await readDevecoToken(resolved.devecoRoot)).expiresAt
      } catch (failure) {
        readable = false
        error = String(failure?.message ?? failure)
      }
      fileExpires ??= await readExpiry(resolved.devecoRoot)
      return {
        proxyRunning: proxy.running,
        ...proxy.loggedIn === undefined ? {} : { proxyLoggedIn: proxy.loggedIn },
        ...proxy.user === undefined ? {} : { user: proxy.user },
        ...proxy.minutesLeft === undefined ? {} : { proxyMinutesLeft: proxy.minutesLeft },
        ...proxy.version === undefined ? {} : { proxyVersion: proxy.version },
        readable,
        ...fileExpires === undefined ? {} : {
          fileExpiresAt: new Date(fileExpires).toISOString(),
          fileMinutesLeft: Math.round((fileExpires - now) / 60_000),
        },
        gatewayUp: gatewayProbe.up,
        ...gatewayProbe.up ? {
          gatewayPid: gatewayPid(resolved.gatewayPort),
          gatewayOwner: gateway.owner,
        } : {},
        ...gatewayProbe.models === undefined ? {} : { gatewayModels: gatewayProbe.models },
        providerId: resolved.providerId,
        ...lastSyncAt === 0 ? {} : { lastSyncAt: new Date(lastSyncAt).toISOString() },
        ...error === undefined ? {} : { error: proxy.error ?? error },
      }
    },
    presentCall: () => ({ card: 'generic', title: 'DevEco token status', kind: 'read' }),
  })))

  ctx.effect(() => tools.register(defineTool({
    name: 'deveco_token_sync',
    host: 'independent',
    description:
      'Unwrap the DevEco Code access token and push it into the Magpie provider as its key, so '
      + 'requests stop failing with 401 after the token expired. Skips the push when Magpie already '
      + 'has this token unless force is true.',
    parameters: {
      force: {
        type: 'boolean',
        description: 'Push even when the token looks unchanged or was pushed moments ago.',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['synced', 'providerId'],
        properties: {
          synced: { type: 'boolean' },
          reason: { type: 'string' },
          expiresAt: { type: 'string' },
          providerId: { type: 'string' },
          error: { type: 'string' },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    async execute(args) {
      const report = await sync(args?.force === true)
      return {
        synced: report.synced,
        reason: report.reason ?? (report.synced ? 'pushed' : 'skipped'),
        ...report.expiresAt === undefined ? {} : { expiresAt: new Date(report.expiresAt).toISOString() },
        providerId: resolved.providerId,
        ...report.error === undefined ? {} : { error: report.error },
      }
    },
    presentCall: () => ({ card: 'generic', title: 'Sync DevEco token to Magpie', kind: 'other' }),
  })))

  ctx.effect(() => tools.register(defineTool({
    name: 'magpie_gateway',
    host: 'independent',
    description:
      'Show whether the Magpie gateway is up and who is running it, start it in the background without a '
      + 'console window, or stop it. Status is the default action and is read-only; start is a no-op when '
      + 'the port already answers.',
    parameters: {
      action: {
        type: 'string',
        enum: ['status', 'start', 'stop'],
        description: 'status (default) reports; start launches `magpie serve` detached; stop kills the listener.',
      },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        required: ['up', 'port', 'autoStart', 'owner'],
        properties: {
          up: { type: 'boolean' },
          port: { type: 'number' },
          autoStart: { type: 'boolean' },
          owner: { type: 'string' },
          pid: { type: 'number' },
          process: { type: 'string' },
          models: { type: 'number' },
          binary: { type: 'string' },
          startedAt: { type: 'string' },
          providerId: { type: 'string' },
          error: { type: 'string' },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value) }],
    },
    async execute(args) {
      const action = ['start', 'stop'].includes(args?.action) ? args.action : 'status'
      if (action === 'stop') {
        const stopped = await stopGateway(resolved.gatewayPort)
        if (stopped.stopped) {
          gateway.owner = 'none'
          gateway.pid = 0
          gateway.startedAt = 0
        }
        return {
          up: !stopped.stopped,
          port: resolved.gatewayPort,
          autoStart: resolved.autoStart,
          owner: gateway.owner,
          ...stopped.pid === undefined ? {} : { pid: stopped.pid },
          providerId: resolved.providerId,
          ...stopped.error === undefined ? {} : { error: stopped.error },
        }
      }
      if (action === 'start') await ensureGateway('magpie_gateway start')
      else if (gateway.lastCheck === 0) await ensureGateway('magpie_gateway status')
      const probe = await probeGateway(resolved.gatewayPort)
      const pid = gatewayPid(resolved.gatewayPort)
      return {
        up: probe.up,
        port: resolved.gatewayPort,
        autoStart: resolved.autoStart,
        owner: probe.up ? (gateway.owner === 'none' ? 'external' : gateway.owner) : 'none',
        ...pid > 0 ? { pid } : {},
        ...processLabel(pid) === undefined ? {} : { process: processLabel(pid) },
        ...probe.models === undefined ? {} : { models: probe.models },
        ...resolved.magpieBin === '' ? {} : { binary: resolved.magpieBin },
        ...gateway.startedAt === 0 ? {} : { startedAt: new Date(gateway.startedAt).toISOString() },
        providerId: resolved.providerId,
        ...probe.error === undefined && gateway.lastError === '' ? {} : { error: probe.error ?? gateway.lastError },
      }
    },
    presentCall: (_args, _value) => ({ card: 'generic', title: 'Magpie gateway', kind: 'read' }),
  })))

  // Bring the gateway up on activation, then keep an eye on it: a crashed or
  // manually stopped gateway would otherwise only surface as a failed request.
  ensureGateway('activation').then(async result => {
    if (!result.up || !resolved.syncOnStart) return
    const report = await sync(false)
    if (!report.synced && report.reason !== 'unchanged') {
      warn(`deveco-magpie: initial sync skipped (${report.reason}): ${report.error ?? ''}`)
    }
  }).catch(error => {
    warn(`deveco-magpie: activation check failed: ${String(error?.message ?? error)}`)
  })

  ctx.effect(() => {
    const timer = setInterval(() => {
      probeGateway(resolved.gatewayPort).then(probe => {
        gateway.lastCheck = Date.now()
        if (probe.up) {
          if (gateway.owner === 'none') {
            gateway.owner = 'external'
            gateway.pid = gatewayPid(resolved.gatewayPort)
          }
          return
        }
        if (!resolved.autoStart) return
        warn('deveco-magpie: gateway stopped answering; restarting it')
        ensureGateway('watchdog').catch(error => {
          warn(`deveco-magpie: watchdog failed: ${String(error?.message ?? error)}`)
        })
      }, () => {})
    }, 60_000)
    timer.unref?.()
    return () => clearInterval(timer)
  })
}

/**
 * Minimal `defineTool`: the plugin-local stand-in for
 * `@deepseek-ai/dsh-tools`, which a profile cannot import. It only fills in
 * the defaults the registry would apply, so the definitions above stay in the
 * shape the real helper documents.
 * @param definition - name, description, parameters, output and execute.
 * @returns the definition, with `host` defaulted to `'independent'`.
 */
function defineTool(definition) {
  return { host: 'independent', ...definition }
}

// Exported for selftest.mjs and for scripts that only need the unwrap.
export {
  readDevecoToken, readExpiry, decryptRecord, resolveConfig,
  probeGateway, gatewayPid, startGateway, stopGateway, processLabel,
}
