import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { networkInterfaces, tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { setTimeout as delay } from 'node:timers/promises'
import { parsePairingCode } from '../../../../src/shared/remote-runtime/pairing/pairing.ts'
import { pairedRuntimeConnectionFromOffer } from '../../../../src/shared/remote-runtime/pairing/paired-runtime-connection.ts'
import { sendRemoteRuntimeRequestOnSocket } from '../../../../src/shared/remote-runtime/requests/remote-runtime-request-socket.ts'
import { subscribeRemoteRuntimeTransport } from '../../../../src/shared/remote-runtime/requests/remote-runtime-subscription-transport.ts'
import {
  decodeTerminalStreamFrame,
  TerminalStreamOpcode
} from '../../../../src/shared/terminal/stream/terminal-stream-protocol.ts'

assert.equal(process.platform, 'win32')
assert.equal(process.arch, 'x64')
const address = Object.values(networkInterfaces())
  .flat()
  .find(
    (entry) =>
      entry &&
      !entry.internal &&
      entry.family === 'IPv4' &&
      /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(entry.address)
  )?.address
assert.ok(address, 'Private non-loopback IPv4 address is required')
const release = process.env.GORCA_ORCAD_TEST_ROOT
assert.ok(release, 'Missing verified release root')
const orcad = join(release, 'orcad')
const pin = readFileSync(join(orcad, '.runtime-node'), 'utf8').trim()
assert.match(pin, /^[a-f0-9]{64}$/)
const node = join(release, 'runtimes', `node-${pin}`, 'node.exe')
const cli = join(orcad, 'out', 'cli', 'index.js')
const temp = mkdtempSync(join(tmpdir(), 'gorca-paired-'))
const serverProfile = join(temp, 'host')
const clientProfile = join(temp, 'client')
const workspace = join(temp, 'workspace')
mkdirSync(workspace)
mkdirSync(clientProfile)
const file = join(workspace, 'host.txt')
const marker = randomUUID()
writeFileSync(file, marker)
const envFor = (profile) => ({
  ...process.env,
  ORCA_USER_DATA: profile,
  ORCA_USER_DATA_PATH: profile,
  ORCA_DISABLE_BROWSER_PROVIDER: '1',
  ORCA_USE_RUST_DAEMON: '0'
})
const server = spawn(
  node,
  [
    join(orcad, 'orcad.js'),
    '--json',
    '--no-pairing',
    '--bind',
    address,
    '--port',
    '0',
    '--refuse-public'
  ],
  {
    env: envFor(serverProfile),
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true
  }
)
server.stderr.resume()
let serverPid
let stream
let terminal

function invoke(profile, args) {
  const out = spawnSync(node, [cli, ...args, '--json'], {
    env: envFor(profile),
    cwd: temp,
    encoding: 'utf8',
    timeout: 30_000,
    windowsHide: true
  })
  // Pairing commands carry access links. Do not echo their argv, stdout or stderr on failure.
  const label = args
    .slice(0, 2)
    .filter((arg) => !arg.startsWith('--'))
    .join(' ')
  assert.ok(!out.error, `${label}: failed to start or timed out`)
  try {
    return { status: out.status, envelope: JSON.parse(out.stdout) }
  } catch {
    throw new Error(`${label}: expected JSON; CLI exit=${out.status}`)
  }
}

function call(profile, ...args) {
  const { status, envelope } = invoke(profile, args)
  assert.ok(
    status === 0 && envelope.ok === true,
    `${args[0]} ${args[1] ?? ''}: ${envelope.error?.code ?? status}`
  )
  return envelope
}

const desktop = (...args) => call(clientProfile, ...args, '--environment', 'paired-ci')

async function waitFor(label, check) {
  const deadline = Date.now() + 15_000
  do {
    if (check()) {
      return
    }
    await delay(250)
  } while (Date.now() < deadline)
  assert.fail(`timed out waiting for ${label}`)
}

function hostOffer(port, mobile) {
  const offer = call(
    serverProfile,
    'pair',
    ...(mobile ? ['--mobile'] : []),
    '--address',
    `${address}:${port}`
  ).result
  assert.ok(offer.available && offer.pairingUrl, 'host failed to issue access link')
  const parsed = parsePairingCode(offer.pairingUrl)
  assert.ok(parsed, 'host access link is invalid')
  const endpoint = new URL(parsed.endpoint)
  assert.equal(endpoint.hostname, address, 'access link is not on the private network address')
  assert.equal(parsed.scope, mobile ? 'mobile' : 'runtime')
  return { link: offer.pairingUrl, parsed }
}

async function observeTerminal(connection, clientId, expectedOutput) {
  let snapshot = false
  let output = ''
  let failed
  stream = await subscribeRemoteRuntimeTransport(
    connection,
    'terminal.subscribe',
    {
      terminal,
      client: { id: clientId, type: 'mobile' },
      viewport: { cols: 100, rows: 30 },
      capabilities: { terminalBinaryStream: 1 }
    },
    10_000,
    {
      onResponse(response) {
        if (!response.ok) {
          failed = response.error.code
        }
      },
      onError(error) {
        failed = error.code
      },
      onBinary(bytes) {
        const frame = decodeTerminalStreamFrame(bytes)
        if (frame?.opcode === TerminalStreamOpcode.SnapshotEnd) {
          snapshot = true
        }
        if (frame?.opcode === TerminalStreamOpcode.Output) {
          output += Buffer.from(frame.payload).toString('utf8')
        }
      }
    }
  )
  await waitFor('mobile binary snapshot', () => {
    assert.ok(!failed, `mobile terminal subscription: ${failed}`)
    return snapshot
  })
  if (expectedOutput) {
    desktop(
      'terminal',
      'send',
      '--terminal',
      terminal,
      '--text',
      "Write-Output ('GORCA_' + 'RECONNECTED')",
      '--enter'
    )
    await waitFor('mobile output after reconnect', () => {
      assert.ok(!failed, `mobile terminal subscription: ${failed}`)
      return output.includes(expectedOutput)
    })
  }
  stream.close()
  stream = undefined
}

try {
  const ready = await new Promise((resolve, reject) => {
    const timeout = AbortSignal.timeout(90_000)
    timeout.addEventListener(
      'abort',
      () => reject(new Error('Windows Orcad did not become ready')),
      { once: true }
    )
    server.once('error', reject)
    server.once('exit', (code) =>
      reject(new Error(`Windows Orcad exited before readiness: ${code}`))
    )
    createInterface({ input: server.stdout }).on('line', (line) => {
      if (line.includes('"orca_server_ready"')) {
        try {
          resolve(JSON.parse(line))
        } catch {
          reject(new Error('Invalid Orcad readiness JSON'))
        }
      }
    })
  })
  serverPid = ready.health?.terminalDaemon?.pid
  assert.equal(ready.health?.platform, 'win32')
  assert.match(ready.health?.terminalDaemon?.entryPath ?? '', /[\\/]daemon-entry\.js$/i)
  const endpoint = new URL(ready.boundEndpoint)
  assert.equal(endpoint.hostname, address)
  const desktopOffer = hostOffer(endpoint.port, false)
  call(
    clientProfile,
    'environment',
    'add',
    '--name',
    'paired-ci',
    '--pairing-code',
    desktopOffer.link
  )
  assert.equal(desktop('status')._meta.runtimeId, ready.runtimeId, 'desktop reached wrong runtime')
  desktop('repo', 'add', '--kind', 'folder', '--path', workspace)
  const worktrees = desktop('worktree', 'list').result.worktrees
  const worktree = worktrees.find((row) => row.path?.toLowerCase() === workspace.toLowerCase())
  assert.ok(worktree?.id, 'paired desktop did not register the remote workspace')
  const selector = `id:${worktree.id}`
  terminal = desktop('terminal', 'create', '--worktree', selector, '--shell', 'powershell.exe')
    .result.terminal.handle
  assert.ok(terminal, 'remote terminal handle missing')
  desktop(
    'terminal',
    'send',
    '--terminal',
    terminal,
    '--text',
    "$gorcaProbe = $PID; Write-Output ('GORCA_' + 'DESKTOP')",
    '--enter'
  )
  const tail = () => desktop('terminal', 'read', '--terminal', terminal).result.terminal.tail
  await waitFor('remote PowerShell output', () =>
    tail().some((line) => line.trim() === 'GORCA_DESKTOP')
  )
  console.log(
    'Desktop access link, saved paired environment, Windows worktree and native PowerShell: PASS'
  )

  const mobileOffer = hostOffer(endpoint.port, true)
  const deniedDesktop = invoke(clientProfile, [
    'environment',
    'add',
    '--name',
    'wrong-scope',
    '--pairing-code',
    mobileOffer.link
  ])
  assert.equal(
    deniedDesktop.envelope.error?.code,
    'invalid_argument',
    'desktop must not accept a Mobile access link'
  )
  const connection = pairedRuntimeConnectionFromOffer(mobileOffer.parsed)
  const request = (method, params) =>
    sendRemoteRuntimeRequestOnSocket(connection, method, params, 10_000)
  const fileRead = await request('files.read', { worktree: selector, relativePath: 'host.txt' })
  assert.ok(fileRead.ok, `mobile files.read: ${fileRead.error?.code}`)
  assert.equal(fileRead._meta.runtimeId, ready.runtimeId)
  assert.equal(fileRead.result.content, marker, 'mobile read did not return the host file')
  const admin = await request('pairing.listDevices', {})
  assert.equal(admin.ok, false, 'mobile scope must not list pairing credentials')
  const clientId = randomUUID()
  await observeTerminal(connection, clientId)
  await observeTerminal(connection, clientId, 'GORCA_RECONNECTED')
  desktop(
    'terminal',
    'send',
    '--terminal',
    terminal,
    '--text',
    "if ($gorcaProbe -eq $PID) { Write-Output ('GORCA_' + 'SAME_SHELL') }",
    '--enter'
  )
  await waitFor('original shell after reconnect', () =>
    tail().some((line) => line.trim() === 'GORCA_SAME_SHELL')
  )
  console.log(
    'Mobile access scope, host file read, binary terminal snapshots and live output after reconnect to the same PowerShell: PASS'
  )
} finally {
  stream?.close()
  if (server.pid && server.exitCode === null && server.signalCode === null) {
    const closed = once(server, 'exit', { signal: AbortSignal.timeout(20_000) })
    writeFileSync(join(orcad, '.orcad-stop-request'), '')
    await closed.catch(() => server.kill())
  }
  if (Number.isSafeInteger(serverPid) && serverPid > 0) {
    spawnSync('taskkill.exe', ['/PID', String(serverPid), '/T', '/F'], {
      timeout: 5_000,
      windowsHide: true
    })
  }
  rmSync(temp, { recursive: true, force: true, maxRetries: 3 })
}
