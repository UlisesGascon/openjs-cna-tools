import { describe, it } from 'node:test'
import assert from 'node:assert/strict'

import { pollOptions, detachOnApproval, finishWrite, operationJson } from '../../lib/component-utils.js'
import { CnaPendingApprovalError, CnaOperationError } from '../../lib/errors.js'

// Minimal CLI double: records info and ok lines.
function fakeCli () {
  const lines = []
  const oks = []
  return { lines, oks, info: (msg) => lines.push(msg), ok: (msg) => oks.push(msg) }
}

// Minimal stdout double, passed where the helpers default to process.stdout.
function fakeStdout () {
  let text = ''
  return {
    write: (chunk) => { text += chunk },
    text: () => text,
    json: () => JSON.parse(text)
  }
}

describe('pollOptions', () => {
  it('logs each status once, not once per poll', () => {
    const cli = fakeCli()
    const { onPoll, waitForApproval } = pollOptions(cli, {})
    for (const status of ['pending', 'in_progress', 'in_progress', 'in_progress', 'completed']) onPoll({ status })
    assert.equal(waitForApproval, false)
    assert.deepEqual(cli.lines, ['run status: pending', 'run status: in_progress'])
  })

  it('announces the approval wait once with --wait', () => {
    const cli = fakeCli()
    const { onPoll, waitForApproval } = pollOptions(cli, { wait: true })
    for (const status of ['in_progress', 'waiting', 'waiting', 'waiting', 'in_progress']) onPoll({ status })
    assert.equal(waitForApproval, true)
    assert.equal(cli.lines.length, 3)
    assert.match(cli.lines[1], /coordinator approval/)
    assert.equal(cli.lines[2], 'run status: in_progress')
  })

  it('stays silent on waiting without --wait (the CLI reports the detach)', () => {
    const cli = fakeCli()
    pollOptions(cli, {}).onPoll({ status: 'waiting' })
    assert.deepEqual(cli.lines, [])
  })
})

describe('operationJson', () => {
  it('shapes a completed operation with every field', () => {
    assert.deepEqual(
      operationJson('completed', { correlationId: 'c1', runId: 5, cveId: 'CVE-2026-0042', result: { cve_id: 'CVE-2026-0042' } }),
      { status: 'completed', correlation_id: 'c1', run_id: 5, cve_id: 'CVE-2026-0042', result: { cve_id: 'CVE-2026-0042' } }
    )
  })

  it('shapes a pending error with the same keys, omitting cve_id and result', () => {
    const pending = new CnaPendingApprovalError('waiting', { correlationId: 'c1', runId: 5 })
    assert.deepEqual(operationJson('pending_approval', pending), {
      status: 'pending_approval', correlation_id: 'c1', run_id: 5
    })
  })

  it('uses null for a missing correlation or run id', () => {
    assert.deepEqual(operationJson('completed', {}), { status: 'completed', correlation_id: null, run_id: null })
  })
})

describe('detachOnApproval', () => {
  it('returns the result untouched when nothing is pending', async () => {
    assert.equal(await detachOnApproval({}, () => 'x', async () => 42), 42)
  })

  it('rethrows a pending error carrying the resume command', async () => {
    const pending = new CnaPendingApprovalError('waiting', { correlationId: 'c1', runId: 5 })
    await assert.rejects(
      detachOnApproval({}, (id) => `reserve --resume ${id}`, async () => { throw pending }),
      (err) => err instanceof CnaPendingApprovalError &&
        err.message === 'waiting' && err.correlationId === 'c1' && err.runId === 5 &&
        err.resumeCommand === 'reserve --resume c1'
    )
  })

  it('prints the pending state on stdout with --json', async () => {
    const out = fakeStdout()
    const pending = new CnaPendingApprovalError('waiting', { correlationId: 'c1', runId: 5 })
    await assert.rejects(detachOnApproval({ json: true }, () => 'x', async () => { throw pending }, out), CnaPendingApprovalError)
    assert.deepEqual(out.json(), { status: 'pending_approval', correlation_id: 'c1', run_id: 5 })
  })

  it('leaves other errors alone', async () => {
    const failure = new CnaOperationError('boom')
    await assert.rejects(
      detachOnApproval({}, () => 'x', async () => { throw failure }),
      (err) => err === failure && err.resumeCommand === undefined
    )
  })
})

describe('finishWrite', () => {
  const done = { correlationId: 'c1', runId: 5, result: { ok: true } }

  it('reports success and echoes the result when printResult is set', async () => {
    const cli = fakeCli()
    const out = fakeStdout()
    await finishWrite(cli, {}, { verb: 'publish', done: 'Published', cveId: 'CVE-1', run: async () => done, printResult: true }, out)
    assert.deepEqual(cli.oks, ['Published CVE-1'])
    assert.match(cli.lines.at(-1), /correlation_id=c1, run_id=5/)
    assert.deepEqual(out.json(), { ok: true })
  })

  it('prints nothing on stdout without printResult or --json', async () => {
    const out = fakeStdout()
    await finishWrite(fakeCli(), {}, { verb: 'update', done: 'Updated', cveId: 'CVE-1', run: async () => done }, out)
    assert.equal(out.text(), '')
  })

  it('prints the shared --json object on success', async () => {
    const out = fakeStdout()
    await finishWrite(fakeCli(), { json: true }, { verb: 'update', done: 'Updated', cveId: 'CVE-1', run: async () => done }, out)
    assert.deepEqual(out.json(), { status: 'completed', correlation_id: 'c1', run_id: 5, cve_id: 'CVE-1', result: { ok: true } })
  })

  it('passes --wait to the run and names the command to resume with', async () => {
    let seen
    const run = async (opts) => {
      seen = opts.waitForApproval
      throw new CnaPendingApprovalError('waiting', { correlationId: 'c9' })
    }
    await assert.rejects(
      finishWrite(fakeCli(), { wait: true }, { verb: 'update', done: 'Updated', cveId: 'CVE-1', run }, fakeStdout()),
      (err) => err.resumeCommand === 'openjs-cna-experimental update CVE-1 --resume c9'
    )
    assert.equal(seen, true)
  })
})
