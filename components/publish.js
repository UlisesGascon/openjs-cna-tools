// openjs-cna-experimental publish <cve-id> [-f record.json] [--skip-review] [--no-strict]
// openjs-cna-experimental publish -f a.json -f b.json … [--skip-published] [--json]
//
// Single record: cross-checks the CLI <cve-id> against `record.cveMetadata.cveId`
// if present (hard-error on mismatch); the CLI arg is the sole source of
// truth when the record has none. Runs the reviewer (strict by default —
// warnings block too). On a clean review (or `--skip-review`), prompts for
// confirmation and publishes. Surfaces `correlation_id` + `run_id` after
// publish so the operator can forward them to a CNA coordinator if needed.
//
// Batch (no <cve-id>, one or more -f): every record must carry
// cveMetadata.cveId. All records are reviewed first and nothing is sent
// unless all of them pass; then each one is published in order, a failure
// is recorded and the rest still go out. One confirmation covers the whole
// batch. --skip-published asks the CNA first and skips ids that already
// have a published record, so reruns after a partial failure stay green.
// --json prints one result per record on stdout. Exit code is 1 when the
// review blocked or any record failed.
//
// Supervised buckets hold each publish for coordinator approval. A single
// publish detaches (exit 4) unless --wait is given; `--resume <correlation-id>`
// collects the outcome later. A batch stops at the first held record (it is
// queued and will be published once approved) and sends nothing after it,
// exit 4: batches are not supported on supervised buckets.

import {
  parseComponentArgs,
  buildClient,
  buildCli,
  readFileOrStdin,
  finishWrite,
  WAIT_OPTION
} from '../lib/component-utils.js'
import { reviewRecord } from '../lib/review/index.js'
import { publishRecords } from '../lib/batch.js'
import { CnaReviewBlockedError } from '../lib/errors.js'

export const command = 'publish'
export const describe = 'Publish one or more v5.2 CVE Records for reserved CVE ids.'

export async function handler (argv) {
  const parsed = parseComponentArgs(argv, {
    file: { type: 'string', short: 'f', multiple: true },
    'skip-review': { type: 'boolean' },
    'no-strict': { type: 'boolean' },
    'skip-published': { type: 'boolean' },
    ...WAIT_OPTION,
    resume: { type: 'string' }
  }, { allowPositionals: true })
  if (parsed.values.help) return printHelp()

  const cveId = parsed.positionals[0]
  const files = parsed.values.file ?? []
  const strict = !parsed.values['no-strict']
  const skipReview = parsed.values['skip-review']

  if (parsed.values.resume) {
    if (!cveId || files.length) {
      process.stderr.write('✖ --resume needs the CVE id and no -f: openjs-cna-experimental publish <CVE-...> --resume <correlation-id>\n')
      process.exit(64)
    }
    const cli = buildCli(parsed)
    const client = buildClient(parsed)
    cli.info(`Collecting publish of ${cveId}…`)
    return finishPublish(cli, parsed, cveId, (opts) => client.resume(parsed.values.resume, opts))
  }
  if (!cveId) {
    if (files.length === 0) {
      process.stderr.write('✖ Missing CVE id. Usage: openjs-cna-experimental publish <CVE-...> -f record.json\n' +
        '  or, for a batch: openjs-cna-experimental publish -f a.json -f b.json\n')
      process.exit(64)
    }
    if (parsed.values.wait) {
      process.stderr.write('✖ --wait applies to a single publish. Batches are not supported on supervised buckets:\n' +
        '  publish each record with openjs-cna-experimental publish <CVE-...> -f record.json --wait\n')
      process.exit(64)
    }
    return publishMany(files, {
      parsed, strict, skipReview, skipPublished: parsed.values['skip-published']
    })
  }
  if (files.length > 1) {
    process.stderr.write('✖ Several -f files need batch mode: drop the <cve-id> argument.\n')
    process.exit(64)
  }

  const cli = buildCli(parsed)
  const client = buildClient(parsed)
  const record = await readRecord(files[0])

  // CVE id consistency check. The Record's cveMetadata.cveId must match
  // the CLI arg; mismatch is a hard error (operator was probably about to
  // publish the wrong record). If cveMetadata is missing, the CLI arg is
  // the sole source of truth.
  const recordCveId = record?.cveMetadata?.cveId
  if (recordCveId && recordCveId !== cveId) {
    process.stderr.write(
      `✖ CVE id mismatch: CLI argument is ${cveId}, record.cveMetadata.cveId is ${recordCveId}.\n` +
      '  Aborting before publish to prevent updating the wrong record.\n'
    )
    process.exit(64)
  }

  // Extract the inner cna container — the workflow expects just that,
  // not the full Record (it builds the Record server-side with the
  // assignerOrgId and dateUpdated MITRE injects).
  const container = record.containers.cna

  if (!skipReview) {
    const report = reviewRecord(record, { strict })
    // Strict mode promotes warnings to blockers inside reviewRecord, so
    // the `summary.blockers` count already reflects strictness. We just
    // need to check that single number.
    if (report.summary.blockers > 0) {
      cli.error(
        `Review blocked publish: ${report.summary.blockers} blocker(s)`
      )
      printIssues(cli, report.issues)
      cli.log('')
      cli.log('  Re-run with --skip-review to bypass.')
      throw new CnaReviewBlockedError(
        `Review blocked publish for ${cveId}`,
        { report }
      )
    }
    if (report.summary.warnings) {
      cli.warn(`Review surfaced ${report.summary.warnings} warning(s); proceeding.`)
    } else {
      cli.ok(`Review clean (${report.summary.suggestions} suggestion(s)).`)
    }
  }

  // Confirmation prompt. Defaults to "yes" only when the review was clean
  // (and we got here without --skip-review). Honors --yes / OPENJS_CNA_YES.
  const confirmed = await cli.prompt(
    `Publish ${cveId}? This is irreversible.`,
    { defaultAnswer: !skipReview }
  )
  if (!confirmed) {
    cli.info('Aborted.')
    return
  }

  cli.info(`Publishing ${cveId}…`)
  return finishPublish(cli, parsed, cveId, (opts) => client.publishCve(cveId, container, opts))
}

function finishPublish (cli, parsed, cveId, run) {
  return finishWrite(cli, parsed.values, { verb: 'publish', done: 'Published', cveId, run, printResult: true })
}

async function publishMany (files, { parsed, strict, skipReview, skipPublished }) {
  const cli = buildCli(parsed)
  const entries = []
  for (const file of files) {
    entries.push({ file, record: await readRecord(file) })
  }

  // The reviewer runs inside publishRecords too; this early pass exists so
  // the operator sees the ids before confirming, and so a missing id is
  // caught before credentials are even resolved.
  const ids = entries.map((entry) => entry.record?.cveMetadata?.cveId ?? `${entry.file} (no cveMetadata.cveId)`)
  cli.info(`Publishing ${entries.length} record(s): ${ids.join(', ')}`)
  const confirmed = await cli.prompt(
    `Publish ${entries.length} record(s)? This is irreversible.`,
    { defaultAnswer: !skipReview }
  )
  if (!confirmed) {
    cli.info('Aborted.')
    return
  }

  const client = buildClient(parsed)
  const outcome = await publishRecords(entries, {
    client,
    strict,
    skipReview,
    skipPublished,
    onProgress: (event) => {
      const trace = traceOf(event)
      if (event.status === 'published') cli.ok(`Published ${event.cveId}${trace}`)
      else if (event.status === 'skipped') cli.info(`Skipped ${event.cveId}: ${event.reason}`)
      else if (event.status === 'pending_approval') cli.warn(`${event.cveId} is waiting for CNA coordinator approval${trace}`)
      else if (event.status === 'not_sent') cli.info(`Not sent ${event.cveId}`)
      else cli.error(`Failed ${event.cveId}: ${event.error}${trace}`)
    }
  })

  if (outcome.blocked) {
    const blocked = outcome.review.filter((item) => !item.ready)
    cli.error(`Review blocked publish: ${blocked.length} of ${outcome.review.length} record(s) have blockers. Nothing was sent.`)
    for (const item of blocked) {
      cli.log(`  ${item.file}${item.cveId ? ` (${item.cveId})` : ''}`)
      printIssues(cli, item.issues.filter((issue) => issue.severity === 'blocker'), '    ')
    }
    if (parsed.values.json) process.stdout.write(JSON.stringify(outcome.review, null, 2) + '\n')
    process.exit(1)
  }

  if (parsed.values.json) process.stdout.write(JSON.stringify(outcome.results, null, 2) + '\n')
  if (outcome.stopped === 'supervised') return reportSupervisedStop(cli, outcome.results)
  const failed = outcome.results.filter((item) => item.status === 'failed')
  const published = outcome.results.filter((item) => item.status === 'published').length
  const skipped = outcome.results.filter((item) => item.status === 'skipped').length
  cli.log('')
  cli.info(`${published} published · ${skipped} skipped · ${failed.length} failed`)
  if (failed.length) {
    cli.info('Forward the correlation_id / run_id pairs above to your CNA coordinator.')
    process.exit(1)
  }
}

// The batch hit a supervised bucket and stopped. Explain what is in flight,
// what was not sent, and how to carry on without sending a record twice.
function reportSupervisedStop (cli, results) {
  const pending = results.find((item) => item.status === 'pending_approval')
  const notSent = results.filter((item) => item.status === 'not_sent')
  const failed = results.filter((item) => item.status === 'failed')
  cli.log('')
  cli.error('Batch publish is not supported on supervised buckets. Stopped after the first record that needs approval.')
  cli.info(`${pending.cveId} is queued and will be published once a CNA coordinator approves it.`)
  cli.info(`  Collect the outcome: openjs-cna-experimental publish ${pending.cveId} --resume ${pending.correlationId}`)
  if (failed.length) cli.info(`Failed before the stop: ${failed.map((item) => item.cveId).join(', ')}`)
  if (notSent.length) {
    cli.info(`Not sent: ${notSent.map((item) => item.cveId).join(', ')}`)
    cli.info('  Publish each one on its own: openjs-cna-experimental publish <cve-id> -f <file>')
  }
  cli.warn(`Do not rerun this batch (even with --skip-published) before ${pending.cveId} is published ` +
    '(check with the --resume command above): until then a rerun would send it a second time.')
  process.exit(4)
}

function traceOf (event) {
  const parts = []
  if (event.correlationId) parts.push(`correlation_id=${event.correlationId}`)
  if (event.runId) parts.push(`run_id=${event.runId}`)
  return parts.length ? ` (${parts.join(', ')})` : ''
}

function printIssues (cli, issues, indent = '  ') {
  for (const issue of issues) {
    const tag = issue.severity === 'blocker' ? '✖' : issue.severity === 'warning' ? '⚠' : '·'
    cli.log(`${indent}${tag} [${issue.rule}] ${issue.message}`)
  }
}

async function readRecord (file) {
  const raw = await readFileOrStdin(file)
  try {
    return JSON.parse(raw)
  } catch (e) {
    process.stderr.write(`✖ ${file ?? 'stdin'} is not valid JSON: ${e.message}\n`)
    process.exit(64)
  }
}

function printHelp () {
  process.stderr.write(
`openjs-cna-experimental publish <cve-id> [-f record.json]
openjs-cna-experimental publish -f a.json -f b.json … [--skip-published]
openjs-cna-experimental publish <cve-id> --resume <correlation-id>

Publish v5.2 CVE Records against already-reserved CVE ids. Default
behavior runs the reviewer first (strict — warnings block too) and aborts
on any issue.

Without <cve-id> every -f record is published as a batch: each record must
carry cveMetadata.cveId, all records are reviewed before anything is sent,
then each is published in order (a failure does not stop the others). One
confirmation covers the batch. Exit code is 1 if the review blocked or any
record failed.

Supervised buckets hold each publish until a CNA coordinator approves it,
which can take hours. A single publish then stops with exit code 4 and
prints the correlation_id (the publish stays queued); collect it later
with --resume, or pass --wait to block. Batches are not supported on
supervised buckets: the batch stops after the first record that needs
approval, sends nothing after it and exits 4.

Options:
  -f, --file <path>     read a record from a file (default: stdin); repeatable
  --skip-review         do not run the reviewer
  --no-strict           let warnings pass through (only true blockers abort)
  --skip-published      batch only: skip ids the CNA already has published
  --json                batch: print one result per record on stdout;
                        single: print { status, correlation_id, run_id,
                        cve_id, result }, status completed (exit 0) or
                        pending_approval (exit 4)
  --wait                single only: keep waiting through the approval (the
                        --timeout clock is paused while waiting)
  --resume <id>         single only: collect the outcome of an earlier
                        publish by correlation id instead of sending again
  [global flags]
`
  )
}
