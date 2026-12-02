import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { createInterface } from 'node:readline'
import { setTimeout as delay } from 'node:timers/promises'

const backend = process.argv[2]
assert.equal(process.platform, 'win32')
assert.ok(backend === 'node' || backend === 'rust', 'expected node or rust backend')
const release = resolve(process.env.GORCA_ORCAD_TEST_ROOT)
const orcadDir = join(release, 'orcad')
const launcher = join(orcadDir, 'orcad.js')
const cli = join(orcadDir, 'out', 'cli', 'index.js')
const pin = readFileSync(join(orcadDir, '.runtime-node'), 'utf8').trim()
assert.match(pin, /^[a-f0-9]{64}$/)
const node = join(release, 'runtimes', `node-${pin}`, 'node.exe')
const candidate = backend === 'rust' ? resolve(process.env.GORCA_ORCAD_TEST_RUST_BIN) : ''
if (candidate) {
  assert.ok(existsSync(candidate), 'Rust terminal host missing')
}
assert.ok(
  existsSync(node) && existsSync(cli) && existsSync(launcher),
  'reference bundle incomplete'
)
assert.ok(
  !existsSync(join(orcadDir, 'bin', 'orca-terminal-host.exe')),
  'reference must be unmodified'
)
const profile = mkdtempSync(join(tmpdir(), 'gorca-pty-profile-'))
const workspace = mkdtempSync(join(tmpdir(), 'gorca-pty-workspace-'))
const stopRequest = join(orcadDir, '.orcad-stop-request')
const env = {
  ...process.env,
  ORCA_USER_DATA: profile,
  ORCA_USER_DATA_PATH: profile,
  ORCA_DISABLE_BROWSER_PROVIDER: '1',
  ORCA_USE_RUST_DAEMON: backend === 'rust' ? '1' : '0',
  ORCA_TERMINAL_HOST_BIN: candidate
}
const ownedDaemons = new Set()
let server
let activeHandle

async function boot() {
  server = spawn(
    node,
    [launcher, '--json', '--no-pairing', '--bind', '127.0.0.1', '--refuse-public', '--port', '0'],
    {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true
    }
  )
  server.stderr.on('data', (chunk) => process.stderr.write(chunk))
  const timeout = AbortSignal.timeout(90_000)
  const lines = createInterface({ input: server.stdout })
  const ready = await new Promise((resolveReady, reject) => {
    timeout.addEventListener('abort', () => reject(timeout.reason), { once: true })
    server.once('error', reject)
    server.once('exit', (code) => reject(new Error(`orcad exited before readiness: ${code}`)))
    lines.on('line', (line) => {
      if (!line.includes('"orca_server_ready"')) {
        return
      }
      try {
        const result = JSON.parse(line)
        if (result.type === 'orca_server_ready') {
          resolveReady(result)
        }
      } catch (error) {
        reject(error)
      }
    })
  })
  const daemon = ready.health?.terminalDaemon
  if (Number.isSafeInteger(daemon?.pid) && daemon.pid > 0) {
    ownedDaemons.add(daemon.pid)
  }
  assert.equal(daemon?.state, 'live', 'terminal daemon did not become live')
  assert.ok(daemon?.ownsFreshSessions, 'terminal daemon does not own new terminals')
  const name = candidate ? 'orca-terminal-host.exe' : 'daemon-entry.js'
  assert.ok(
    daemon.entryPath?.replaceAll('\\', '/').toLowerCase().endsWith(`/${name}`),
    `expected ${backend}, got ${JSON.stringify(daemon)}`
  )
  console.log(
    `${backend}: ready, live terminal daemon pid=${daemon.pid}, entry=${daemon.entryPath}`
  )
  return daemon.pid
}

async function stop() {
  if (!server?.pid || server.exitCode !== null || server.signalCode !== null) {
    return
  }
  const closed = once(server, 'exit', { signal: AbortSignal.timeout(20_000) })
  writeFileSync(stopRequest, '')
  try {
    const [code] = await closed
    assert.equal(code, 0, 'graceful orcad stop')
  } catch (error) {
    server.kill()
    throw error
  }
}

function call(...args) {
  const result = spawnSync(node, [cli, ...args, '--json'], {
    env,
    cwd: workspace,
    encoding: 'utf8',
    timeout: 20_000,
    windowsHide: true
  })
  assert.equal(
    result.status,
    0,
    `${args.slice(0, 2).join(' ')}: ${result.error ?? result.stderr + result.stdout}`
  )
  return JSON.parse(result.stdout).result
}

async function waitFor(label, probe) {
  const deadline = Date.now() + 15_000
  do {
    const value = probe()
    if (value) {
      return value
    }
    await delay(300)
  } while (Date.now() < deadline)
  assert.fail(`timed out: ${label}`)
}

function send(text) {
  call('terminal', 'send', '--terminal', activeHandle, '--text', text, '--enter')
}

function readTerminal(screen) {
  const terminal = call(
    'terminal',
    'read',
    '--terminal',
    activeHandle,
    ...(screen ? ['--screen'] : [])
  ).terminal
  if (screen) {
    assert.equal(terminal.source, 'screen', 'expected headless screen, not raw stream or fallback')
  }
  return terminal.tail.map((line) => line.trim())
}

function newTerminal(shell) {
  const terminal = call('terminal', 'create', '--worktree', `path:${workspace}`, '--shell', shell)
  assert.ok(terminal.terminal.handle, 'terminal create returned no handle')
  return terminal.terminal.handle
}

function closeTerminal() {
  call('terminal', 'close', '--terminal', activeHandle)
  activeHandle = undefined
}

function writeIdentity(path) {
  send(
    `Set-Content -LiteralPath '${path.replaceAll("'", "''")}' -Value ('{0}:{1}' -f $PID,(Get-Process -Id $PID).StartTime.ToFileTimeUtc())`
  )
  return waitFor('shell identity', () => {
    if (!existsSync(path)) {
      return null
    }
    const value = readFileSync(path, 'utf8').trim()
    return /^\d+:\d+$/.test(value) ? value : null
  })
}

try {
  const daemon = await boot()
  call('repo', 'add', '--kind', 'folder', '--path', workspace)
  activeHandle = newTerminal('cmd.exe')
  send('echo GORCA_CMD_OK')
  await waitFor('cmd input/output', () => readTerminal(false).includes('GORCA_CMD_OK'))
  closeTerminal()
  console.log(`${backend}: cmd input/output passed`)

  activeHandle = newTerminal('powershell.exe')
  await waitFor('PowerShell prompt', () =>
    readTerminal(false).some((line) => /^PS .+>$/.test(line))
  )
  send("Write-Output ('GORCA_' + 'INITIAL')")
  await waitFor('PowerShell input/output', () => readTerminal(false).includes('GORCA_INITIAL'))
  const identity = await writeIdentity(join(workspace, 'before.txt'))
  send("Clear-Host; Write-Output ('GORCA_' + 'SCREEN')")
  await waitFor('PowerShell clear/redraw', () => {
    const lines = readTerminal(true)
    return lines.includes('GORCA_SCREEN') && !lines.includes('GORCA_INITIAL')
  })
  console.log(`${backend}: PowerShell input, clear/redraw and screen read passed`)
  // Clear-Host can remove prior scrollback even in the reference. Seed a new
  // marker after the clear, then push it above the viewport without another clear.
  send(
    "Write-Output ('GORCA_' + 'HISTORY'); 1..40 | ForEach-Object { Write-Output $_ }; Write-Output ('GORCA_' + 'FINAL')"
  )
  await waitFor('scrollback setup', () => readTerminal(false).includes('GORCA_HISTORY'))
  await waitFor('screen setup', () => {
    const lines = readTerminal(true)
    return lines.includes('GORCA_FINAL') && !lines.includes('GORCA_HISTORY')
  })

  await stop()
  assert.equal(await boot(), daemon, 'orcad restart replaced the PTY owner')
  await waitFor('screen after restart', () => readTerminal(true).includes('GORCA_FINAL'))
  assert.equal(
    await writeIdentity(join(workspace, 'after.txt')),
    identity,
    'reattach replaced the shell'
  )
  console.log(`${backend}: reattached the same PowerShell process; screen preserved`)
  await waitFor('history after restart', () => readTerminal(false).includes('GORCA_HISTORY'))
  console.log(`${backend}: scrollback preserved`)
  closeTerminal()
} catch (error) {
  if (activeHandle) {
    try {
      console.error(
        `${backend}: terminal tail on failure: ${JSON.stringify(readTerminal(false).slice(-16))}`
      )
    } catch (diagnosticError) {
      console.error(diagnosticError)
    }
  }
  throw error
} finally {
  try {
    if (activeHandle && server?.exitCode === null && server?.signalCode === null) {
      try {
        call('terminal', 'close', '--terminal', activeHandle)
      } catch (error) {
        console.error(error)
      }
    }
    await stop()
  } finally {
    for (const pid of ownedDaemons) {
      spawnSync('taskkill.exe', ['/PID', String(pid), '/T', '/F'], {
        timeout: 5000,
        windowsHide: true
      })
    }
    rmSync(stopRequest, { force: true })
    rmSync(workspace, { recursive: true, force: true, maxRetries: 3 })
    rmSync(profile, { recursive: true, force: true, maxRetries: 3 })
  }
}
