// openjs-cna-experimental status <correlation-id> [--wait]
//
// Generic check of an earlier dispatch, typically one held for coordinator
// approval on a supervised bucket. The CNA API does not report which
// operation a run was, so the output is inferred from the result: a
// reserve result (`cve_id`) prints the bare CVE id on stdout, anything else
// prints the result JSON. Prefer `reserve --resume` / `publish --resume` /
// `update --resume` when you know the operation.

import {
  parseComponentArgs,
  buildClient,
  buildCli,
  pollOptions,
  detachOnApproval,
  writeOperationJson,
  WAIT_OPTION
} from '../lib/component-utils.js'

export const command = 'status'
export const describe = 'Check (or wait for) an earlier operation by correlation id.'

export async function handler (argv) {
  const parsed = parseComponentArgs(argv, WAIT_OPTION, { allowPositionals: true })
  if (parsed.values.help) return printHelp()
  const correlationId = parsed.positionals[0]
  if (!correlationId) {
    process.stderr.write('✖ Missing correlation id. Usage: openjs-cna-experimental status <correlation-id> [--wait]\n')
    process.exit(64)
  }
  const cli = buildCli(parsed)
  const client = buildClient(parsed)

  cli.info(`Checking ${correlationId}…`)
  const { runId, result } = await detachOnApproval(
    parsed.values,
    (id) => `openjs-cna-experimental status ${id} --wait`,
    () => client.resume(correlationId, pollOptions(cli, parsed.values))
  )
  cli.ok(`Run ${correlationId} completed (run_id=${runId ?? '?'})`)

  const cveId = typeof result?.cve_id === 'string' ? result.cve_id : undefined
  if (parsed.values.json) {
    writeOperationJson('completed', { correlationId, runId, cveId, result })
  } else if (cveId) {
    process.stdout.write(`${cveId}\n`)
  } else if (result !== undefined) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n')
  }
}

function printHelp () {
  process.stderr.write(
`openjs-cna-experimental status <correlation-id> [--wait]

Check an earlier operation by its correlation id, e.g. one held for CNA
coordinator approval on a supervised bucket. Prints the result once the
run has completed: the bare CVE id for a reservation, the result JSON
otherwise.

Exit code 4 means the run is still waiting for approval. When you know the
operation, prefer reserve/publish/update --resume, which print exactly
what the original command would have.

Options:
  --wait     keep waiting through the approval (the --timeout clock is
             paused while waiting)
  --json     print { status, correlation_id, run_id, cve_id, result }
             instead; status is completed (exit 0) or pending_approval
             (exit 4)
  [global flags]
`
  )
}
