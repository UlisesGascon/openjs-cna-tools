// Shared bootstrap for CLI components.
//
// Every component runs the same opening sequence: parse argv (mixing global
// flags with its own), resolve credentials, build a CLI + CnaClient. This
// module factors that out so each component file in components/ can stay
// at ~30 lines.

import { parseArgs } from 'node:util'
import { CLI } from './cli.js'
import { CnaClient } from './client.js'
import { resolveCredentials } from './auth.js'
import { CnaPendingApprovalError } from './errors.js'

const GLOBAL_OPTIONS = {
  token: { type: 'string' },
  'base-url': { type: 'string' },
  timeout: { type: 'string' },
  'poll-interval': { type: 'string' },
  json: { type: 'boolean' },
  quiet: { type: 'boolean' },
  yes: { type: 'boolean', short: 'y' },
  'no-color': { type: 'boolean' },
  help: { type: 'boolean', short: 'h' }
}

export function parseComponentArgs (argv, componentOptions = {}, { allowPositionals = false } = {}) {
  const options = { ...GLOBAL_OPTIONS, ...componentOptions }
  let parsed
  try {
    parsed = parseArgs({ args: argv, options, allowPositionals })
  } catch (e) {
    process.stderr.write(`✖ ${e.message}\n`)
    process.exit(64) // EX_USAGE
  }
  return parsed
}

export function buildCli ({ values } = { values: {} }) {
  return new CLI(process.stderr, {
    color: values['no-color'] ? false : undefined,
    assumeYes: values.yes || process.env.OPENJS_CNA_YES === '1'
  })
}

export function buildClient ({ values } = { values: {} }) {
  const creds = resolveCredentials({
    overrides: {
      token: values.token,
      baseUrl: values['base-url']
    }
  })
  return new CnaClient({
    token: creds.token,
    baseUrl: creds.baseUrl,
    timeoutMs: values.timeout ? Number(values.timeout) * 1000 : undefined,
    pollIntervalMs: values['poll-interval'] ? Number(values['poll-interval']) * 1000 : undefined
  })
}

// Component options shared by every command that can hit a supervised
// bucket (reserve, publish, update, status).
export const WAIT_OPTION = {
  wait: { type: 'boolean' }
}

// Polling options for a CnaClient call: `--wait` keeps polling through a
// coordinator approval, and progress is logged once per status change
// rather than once per poll (a supervised run can sit in `waiting` for
// hours).
export function pollOptions (cli, values = {}) {
  const waitForApproval = Boolean(values.wait)
  let last
  return {
    waitForApproval,
    onPoll: (run) => {
      const status = run?.status
      if (!status || status === 'completed' || status === last) return
      last = status
      if (status === 'waiting') {
        // Without --wait the client throws right after this poll and the
        // CLI reports the detach instead.
        if (waitForApproval) {
          cli.info('Waiting for CNA coordinator approval (supervised bucket); this can take hours…')
        }
        return
      }
      cli.info(`run status: ${status}`)
    }
  }
}

// Run `fn` and, when the run is held for coordinator approval, rethrow it
// carrying the command that collects the result later (printed by bin/
// before exiting with code 4). With --json the pending state also goes to
// stdout so a script can pick up the correlation id.
export async function detachOnApproval (values, resumeCommand, fn, stdout = process.stdout) {
  try {
    return await fn()
  } catch (error) {
    if (!(error instanceof CnaPendingApprovalError)) throw error
    if (values.json) writeOperationJson('pending_approval', error, stdout)
    throw new CnaPendingApprovalError(error.message, {
      correlationId: error.correlationId,
      runId: error.runId,
      resumeCommand: resumeCommand(error.correlationId)
    })
  }
}

// Shared tail of `publish` and `update`, fresh or `--resume`: wait for the
// run (detaching on a supervised bucket unless --wait), then report it.
// `run(pollOpts)` starts or resumes the operation; `printResult` echoes the
// run result on stdout without --json (publish does, update does not).
export async function finishWrite (cli, values, { verb, done, cveId, run, printResult = false }, stdout = process.stdout) {
  const { correlationId, runId, result } = await detachOnApproval(
    values,
    (id) => `openjs-cna-experimental ${verb} ${cveId} --resume ${id}`,
    () => run(pollOptions(cli, values)),
    stdout
  )
  cli.ok(`${done} ${cveId}`)
  if (correlationId || runId) {
    cli.info(`Forward to coordinator if needed: correlation_id=${correlationId ?? '?'}, run_id=${runId ?? '?'}`)
  }
  if (values.json) {
    writeOperationJson('completed', { correlationId, runId, cveId, result }, stdout)
  } else if (printResult && result) {
    stdout.write(JSON.stringify(result, null, 2) + '\n')
  }
}

// Build the single `--json` object shared by every command that can be held
// for approval (reserve, publish, update, status), so a script reads one
// shape whatever the exit code: `status` is `completed` (exit 0) or
// `pending_approval` (exit 4). `cve_id` and `result` are left out when the
// operation has none.
export function operationJson (status, { correlationId, runId, cveId, result } = {}) {
  const out = {
    status,
    correlation_id: correlationId ?? null,
    run_id: runId ?? null
  }
  if (cveId !== undefined) out.cve_id = cveId
  if (result !== undefined) out.result = result
  return out
}

export function writeOperationJson (status, fields, stdout = process.stdout) {
  stdout.write(JSON.stringify(operationJson(status, fields), null, 2) + '\n')
}

// Convenience: read a file or stdin to text. Used by publish/update/review/
// convert when -f is omitted.
export async function readFileOrStdin (filePath) {
  const fs = await import('node:fs/promises')
  if (filePath && filePath !== '-') {
    return fs.readFile(filePath, 'utf8')
  }
  // Read all of stdin.
  return new Promise((resolve, reject) => {
    let data = ''
    process.stdin.setEncoding('utf8')
    process.stdin.on('data', (chunk) => { data += chunk })
    process.stdin.on('end', () => resolve(data))
    process.stdin.on('error', reject)
  })
}
