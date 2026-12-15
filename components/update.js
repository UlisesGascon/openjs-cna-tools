// openjs-cna-experimental update <cve-id> [-f container.json] [--skip-review] [--no-strict]
//
// Same shape as `publish`, but issues the update-cve operation. Same
// cveMetadata.cveId cross-check, same strict-by-default reviewer, same
// correlation_id + run_id surfacing on success. Same supervised-bucket
// handling as a single publish: detach with exit 4 unless --wait, and
// `--resume <correlation-id>` collects the outcome later.

import {
  parseComponentArgs,
  buildClient,
  buildCli,
  readFileOrStdin,
  finishWrite,
  WAIT_OPTION
} from '../lib/component-utils.js'
import { reviewRecord } from '../lib/review/index.js'
import { CnaReviewBlockedError } from '../lib/errors.js'

export const command = 'update'
export const describe = 'Update an already-published CVE record.'

export async function handler (argv) {
  const parsed = parseComponentArgs(argv, {
    file: { type: 'string', short: 'f' },
    'skip-review': { type: 'boolean' },
    'no-strict': { type: 'boolean' },
    ...WAIT_OPTION,
    resume: { type: 'string' }
  }, { allowPositionals: true })
  if (parsed.values.help) return printHelp()

  const cveId = parsed.positionals[0]
  if (!cveId) {
    process.stderr.write('✖ Missing CVE id. Usage: openjs-cna-experimental update <CVE-...> -f container.json\n')
    process.exit(64)
  }

  const cli = buildCli(parsed)
  const client = buildClient(parsed)

  if (parsed.values.resume) {
    if (parsed.values.file) {
      process.stderr.write('✖ --resume takes no -f: openjs-cna-experimental update <CVE-...> --resume <correlation-id>\n')
      process.exit(64)
    }
    cli.info(`Collecting update of ${cveId}…`)
    return finishUpdate(cli, parsed, cveId, (opts) => client.resume(parsed.values.resume, opts))
  }

  const raw = await readFileOrStdin(parsed.values.file)
  let record
  try {
    record = JSON.parse(raw)
  } catch (e) {
    process.stderr.write(`✖ File is not valid JSON: ${e.message}\n`)
    process.exit(64)
  }

  // CVE id consistency check (same logic as publish).
  const recordCveId = record?.cveMetadata?.cveId
  if (recordCveId && recordCveId !== cveId) {
    process.stderr.write(
      `✖ CVE id mismatch: CLI argument is ${cveId}, record.cveMetadata.cveId is ${recordCveId}.\n` +
      '  Aborting before update to prevent overwriting the wrong record.\n'
    )
    process.exit(64)
  }

  // Workflow expects just the inner cna container.
  const container = record.containers.cna

  if (!parsed.values['skip-review']) {
    const strict = !parsed.values['no-strict']
    const report = reviewRecord(record, { strict })
    if (report.summary.blockers > 0) {
      cli.error(`Review blocked update: ${report.summary.blockers} blocker(s)`)
      for (const issue of report.issues) {
        const tag = issue.severity === 'blocker' ? '✖' : '⚠'
        cli.log(`  ${tag} [${issue.rule}] ${issue.message}`)
      }
      throw new CnaReviewBlockedError(`Review blocked update for ${cveId}`, { report })
    }
    cli.ok('Review clean.')
  }

  const confirmed = await cli.prompt(
    `Update ${cveId}? This will replace the public MITRE record.`,
    { defaultAnswer: !parsed.values['skip-review'] }
  )
  if (!confirmed) {
    cli.info('Aborted.')
    return
  }

  cli.info(`Updating ${cveId}…`)
  return finishUpdate(cli, parsed, cveId, (opts) => client.updateCve(cveId, container, opts))
}

function finishUpdate (cli, parsed, cveId, run) {
  return finishWrite(cli, parsed.values, { verb: 'update', done: 'Updated', cveId, run })
}

function printHelp () {
  process.stderr.write(
`openjs-cna-experimental update <cve-id> [-f container.json]
openjs-cna-experimental update <cve-id> --resume <correlation-id>

Update a published CVE record. Same review semantics as publish (strict
by default — warnings block too).

Supervised buckets hold the update until a CNA coordinator approves it,
which can take hours. The command then stops with exit code 4 and prints
the correlation_id (the update stays queued); collect it later with
--resume, or pass --wait to block.

Options:
  -f, --file <path>     read the container from a file (default: stdin)
  --skip-review         do not run the reviewer
  --no-strict           let warnings pass through (only true blockers abort)
  --wait                keep waiting through the approval (the --timeout
                        clock is paused while waiting)
  --resume <id>         collect the outcome of an earlier update by
                        correlation id instead of sending again
  --json                print { status, correlation_id, run_id, cve_id,
                        result } on stdout, status completed (exit 0) or
                        pending_approval (exit 4)
`
  )
}
