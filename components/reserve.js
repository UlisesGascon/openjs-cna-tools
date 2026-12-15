// openjs-cna-experimental reserve [--wait] [--resume <correlation-id>]
// Reserves a CVE id via the CNA API and prints it on stdout.
//
// On a supervised bucket the run is held for coordinator approval: by
// default the command detaches (exit 4) and `--resume <correlation-id>`
// collects the CVE id later; `--wait` blocks until approval instead.

import {
  parseComponentArgs,
  buildClient,
  buildCli,
  pollOptions,
  detachOnApproval,
  writeOperationJson,
  WAIT_OPTION
} from '../lib/component-utils.js'

export const command = 'reserve'
export const describe = 'Reserve a CVE id via the OpenJS Foundation CNA.'

export async function handler (argv) {
  const parsed = parseComponentArgs(argv, {
    ...WAIT_OPTION,
    resume: { type: 'string' }
  })
  if (parsed.values.help) return printHelp()
  const cli = buildCli(parsed)
  const client = buildClient(parsed)
  const resumeId = parsed.values.resume
  const opts = pollOptions(cli, parsed.values)

  cli.info(resumeId ? `Collecting reservation ${resumeId}…` : 'Reserving CVE…')
  const { cveId, correlationId, runId, run } = await detachOnApproval(
    parsed.values,
    (id) => `openjs-cna-experimental reserve --resume ${id}`,
    () => resumeId ? client.resumeReserveCve(resumeId, opts) : client.reserveCve(opts)
  )
  cli.ok(`Reserved ${cveId}`)
  if (correlationId || runId) {
    cli.info(`Forward to coordinator if needed: correlation_id=${correlationId ?? '?'}, run_id=${runId ?? '?'}`)
  }

  // Data on stdout, no decoration — `CVE=$(openjs-cna-experimental reserve)` Just Works.
  // --json: the same object shape as the pending (exit 4) case.
  if (parsed.values.json) {
    writeOperationJson('completed', { correlationId, runId, cveId, result: run?.result })
  } else {
    process.stdout.write(`${cveId}\n`)
  }
}

function printHelp () {
  process.stderr.write(
`openjs-cna-experimental reserve [--wait] [--resume <correlation-id>]

Reserve a CVE id from the configured bucket. Prints the CVE id on stdout
once the workflow completes.

Supervised buckets hold the reservation until a CNA coordinator approves
it, which can take hours. By default the command then stops with exit
code 4 and prints the correlation_id; the reservation stays queued.

Usage:
  openjs-cna-experimental reserve [options] [global flags]

Options:
  --wait                      keep waiting through the approval (the
                              --timeout clock is paused while waiting)
  --resume <correlation-id>   collect the CVE id of an earlier reservation
                              instead of reserving a new one
  --json                      print { status, correlation_id, run_id, cve_id,
                              result } instead of the bare CVE id; status is
                              completed (exit 0) or pending_approval (exit 4)

Example:
  CVE=$(openjs-cna-experimental reserve)
  openjs-cna-experimental publish "$CVE" -f container.json

  # supervised bucket, later on:
  CVE=$(openjs-cna-experimental reserve --resume <correlation-id>)
`
  )
}
