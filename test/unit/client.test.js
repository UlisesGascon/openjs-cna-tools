import { describe, it } from 'node:test'
import assert from 'node:assert/strict'

import {
  CnaClient,
  CnaAuthError,
  CnaTimeoutError,
  CnaOperationError,
  CnaPendingApprovalError
} from '../../lib/index.js'

const CREDS = {
  token: 'test_nodejs:0123456789abcdef',
  baseUrl: 'https://worker.example.workers.dev'
}

// Build a fetch stub that returns a programmed sequence of Response-like
// objects. Each entry can be a Response-shaped value or a function returning
// one. Calls beyond the programmed length throw.
const stubFetch = (queue) => {
  let i = -1
  return async (url, opts) => {
    i += 1
    if (i >= queue.length) {
      throw new Error(`fetch stub exhausted (call ${i + 1} for ${url})`)
    }
    const entry = queue[i]
    return typeof entry === 'function' ? entry(url, opts) : entry
  }
}

const okJson = (body, status = 200) => ({
  ok: status < 400,
  status,
  json: async () => body
})

describe('CnaClient construction', () => {
  it('does no I/O in the constructor', () => {
    // If the constructor touched the network or fs, it would throw because
    // the global fetch is unset for this test scope.
    const client = new CnaClient() // no token, no baseUrl, no fetch
    assert.ok(client instanceof CnaClient)
  })

  it('throws CnaAuthError when accessing the token without one configured', () => {
    const client = new CnaClient()
    assert.throws(() => client.token, CnaAuthError)
  })

  it('throws CnaAuthError when accessing the baseUrl without one configured', () => {
    const client = new CnaClient()
    assert.throws(() => client.baseUrl, CnaAuthError)
  })

  it('strips trailing slash from baseUrl', () => {
    const client = new CnaClient({ token: 'a:b', baseUrl: 'https://foo.com/' })
    assert.equal(client.baseUrl, 'https://foo.com')
  })
})

describe('CnaClient.dispatch', () => {
  it('POSTs /dispatch with bearer token and JSON body', async () => {
    let captured
    const client = new CnaClient({
      ...CREDS,
      fetch: async (url, opts) => {
        captured = { url, opts }
        return okJson({ correlation_id: 'abc-123', status: 'queued' })
      }
    })
    const result = await client.dispatch('reserve-cve', { foo: 'bar' })
    assert.deepEqual(result, { correlation_id: 'abc-123', status: 'queued' })
    assert.equal(captured.url, 'https://worker.example.workers.dev/dispatch')
    assert.equal(captured.opts.method, 'POST')
    assert.equal(captured.opts.headers.Authorization, 'Bearer test_nodejs:0123456789abcdef')
    assert.deepEqual(JSON.parse(captured.opts.body), {
      operation: 'reserve-cve',
      inputs: { foo: 'bar' }
    })
  })

  it('throws CnaAuthError on 401', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => okJson({ error: 'unauthorized' }, 401)
    })
    await assert.rejects(() => client.dispatch('reserve-cve'), CnaAuthError)
  })

  it('throws CnaOperationError when the Worker returns an error envelope', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => okJson({ error: 'unknown_operation' })
    })
    await assert.rejects(
      () => client.dispatch('do-the-thing'),
      (err) => err instanceof CnaOperationError && /unknown_operation/.test(err.message)
    )
  })
})

describe('CnaClient.waitForCompletion', () => {
  it('returns the run object on completed+success', async () => {
    const queue = [
      okJson({ status: 'in_progress' }),
      okJson({
        status: 'completed',
        conclusion: 'success',
        run_id: 42,
        url: 'https://github.com/.../runs/42',
        result: { cve_id: 'CVE-2026-1234' }
      })
    ]
    const client = new CnaClient({ ...CREDS, fetch: stubFetch(queue) })
    const run = await client.waitForCompletion('abc', { timeoutMs: 1000, intervalMs: 5 })
    assert.equal(run.run_id, 42)
    assert.deepEqual(run.result, { cve_id: 'CVE-2026-1234' })
  })

  it('throws CnaOperationError on conclusion=failure', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => okJson({
        status: 'completed',
        conclusion: 'failure',
        url: 'https://...'
      })
    })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 100, intervalMs: 5 }),
      CnaOperationError
    )
  })

  it('throws CnaTimeoutError when no completion before deadline', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => okJson({ status: 'in_progress' })
    })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 30, intervalMs: 5 }),
      CnaTimeoutError
    )
  })

  it('honors AbortSignal', async () => {
    const controller = new AbortController()
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => {
        // Trigger abort during the first poll cycle so the abort check at
        // the top of the next iteration fires.
        controller.abort()
        return okJson({ status: 'in_progress' })
      }
    })
    await assert.rejects(
      () => client.waitForCompletion('abc', {
        timeoutMs: 5000, intervalMs: 5, signal: controller.signal
      }),
      (err) => err.name === 'AbortError'
    )
  })

  it('fires onPoll on each poll cycle', async () => {
    const seen = []
    const queue = [
      okJson({ status: 'in_progress' }),
      okJson({ status: 'completed', conclusion: 'success', run_id: 1, url: 'u' })
    ]
    const client = new CnaClient({ ...CREDS, fetch: stubFetch(queue) })
    await client.waitForCompletion('abc', {
      timeoutMs: 1000,
      intervalMs: 5,
      onPoll: (run) => seen.push(run.status)
    })
    assert.deepEqual(seen, ['in_progress', 'completed'])
  })
})

describe('CnaClient high-level operations', () => {
  it('reserveCve returns the cve_id', async () => {
    const queue = [
      okJson({ correlation_id: 'r1', status: 'queued' }),
      okJson({
        status: 'completed',
        conclusion: 'success',
        run_id: 7,
        url: 'u',
        result: { cve_id: 'CVE-2026-1234' }
      })
    ]
    const client = new CnaClient({ ...CREDS, fetch: stubFetch(queue) })
    const result = await client.reserveCve({ timeoutMs: 1000, intervalMs: 5 })
    assert.equal(result.cveId, 'CVE-2026-1234')
  })

  it('reserveCve throws CnaOperationError if the result has no cve_id', async () => {
    const queue = [
      okJson({ correlation_id: 'r1', status: 'queued' }),
      okJson({
        status: 'completed',
        conclusion: 'success',
        run_id: 7,
        url: 'u',
        result: { wat: true }
      })
    ]
    const client = new CnaClient({ ...CREDS, fetch: stubFetch(queue) })
    await assert.rejects(
      () => client.reserveCve({ timeoutMs: 1000, intervalMs: 5 }),
      (err) => err instanceof CnaOperationError && /no cve_id/.test(err.message)
    )
  })

  it('publishCve sends cve_id and cnaContainer in the dispatch body', async () => {
    let captured
    const queue = [
      (url, opts) => {
        if (url.endsWith('/dispatch')) {
          captured = JSON.parse(opts.body)
          return okJson({ correlation_id: 'p1', status: 'queued' })
        }
        return okJson({ status: 'in_progress' })
      },
      okJson({
        status: 'completed',
        conclusion: 'success',
        run_id: 8,
        url: 'u',
        result: { published: true }
      })
    ]
    const client = new CnaClient({ ...CREDS, fetch: stubFetch(queue) })
    const container = { descriptions: [{ lang: 'en', value: 'x' }] }
    await client.publishCve('CVE-2026-9999', container, { timeoutMs: 1000, intervalMs: 5 })
    assert.equal(captured.operation, 'publish-cve')
    assert.equal(captured.inputs.cve_id, 'CVE-2026-9999')
    assert.deepEqual(captured.inputs.cnaContainer, container)
  })

  it('listCves accepts both result shapes', async () => {
    // Shape 1: { cve_ids: [...] }
    let client = new CnaClient({
      ...CREDS,
      fetch: stubFetch([
        okJson({ correlation_id: 'l1', status: 'queued' }),
        okJson({
          status: 'completed',
          conclusion: 'success',
          run_id: 1,
          url: 'u',
          result: { cve_ids: ['CVE-A', 'CVE-B'] }
        })
      ])
    })
    assert.deepEqual(await client.listCves({ timeoutMs: 1000, intervalMs: 5 }), ['CVE-A', 'CVE-B'])

    // Shape 2: direct array
    client = new CnaClient({
      ...CREDS,
      fetch: stubFetch([
        okJson({ correlation_id: 'l2', status: 'queued' }),
        okJson({
          status: 'completed',
          conclusion: 'success',
          run_id: 2,
          url: 'u',
          result: ['CVE-X']
        })
      ])
    })
    assert.deepEqual(await client.listCves({ timeoutMs: 1000, intervalMs: 5 }), ['CVE-X'])
  })

  it('listCves reduces MITRE record stubs to CVE ids', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: stubFetch([
        okJson({ correlation_id: 'l3', status: 'queued' }),
        okJson({
          status: 'completed',
          conclusion: 'success',
          run_id: 3,
          url: 'u',
          result: [
            { cveMetadata: { cveId: 'CVE-2026-123828', state: 'RESERVED' } },
            { cveId: 'CVE-2026-123829' },
            { cve_id: ' CVE-2026-123862 ' },
            'CVE-2026-123863',
            { cveMetadata: {} },
            null
          ]
        })
      ])
    })
    assert.deepEqual(await client.listCves({ timeoutMs: 1000, intervalMs: 5 }), [
      'CVE-2026-123828', 'CVE-2026-123829', 'CVE-2026-123862', 'CVE-2026-123863'
    ])
  })
})

describe('CnaClient.poll', () => {
  it('maps a 502 run_result_unavailable to CnaOperationError', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => okJson({
        error: 'run_result_unavailable',
        message: 'no marker',
        run_id: 99
      }, 502)
    })
    await assert.rejects(
      () => client.poll('abc'),
      (err) => err instanceof CnaOperationError && err.runId === 99
    )
  })
})

describe('CnaClient supervised buckets (waiting for approval)', () => {
  const waiting = (runId = 55) => okJson({ status: 'waiting', run_id: runId })
  const success = (result = { cve_id: 'CVE-2026-4242' }) => okJson({
    status: 'completed', conclusion: 'success', run_id: 55, url: 'u', result
  })

  it('throws CnaPendingApprovalError on the first waiting status by default', async () => {
    let polls = 0
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => { polls += 1; return polls === 1 ? okJson({ status: 'in_progress', run_id: 55 }) : waiting() }
    })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 1000, intervalMs: 5 }),
      (err) => err instanceof CnaPendingApprovalError &&
        err.correlationId === 'abc' && err.runId === 55 && /coordinator approval/.test(err.message)
    )
    assert.equal(polls, 2, 'detaches immediately, no further polling')
  })

  it('reserveCve surfaces the dispatch correlation id on the pending error', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: stubFetch([okJson({ correlation_id: 'r9', status: 'queued' }), waiting(77)])
    })
    await assert.rejects(
      () => client.reserveCve({ timeoutMs: 1000, intervalMs: 5 }),
      (err) => err instanceof CnaPendingApprovalError && err.correlationId === 'r9' && err.runId === 77
    )
  })

  it('keeps polling with waitForApproval and does not count waiting towards the timeout', async () => {
    // 20 waiting polls at 5ms each comfortably exceed the 30ms timeout; only
    // the (paused) waiting time is spent, so the run must still resolve.
    const queue = [...Array.from({ length: 20 }, () => waiting()), okJson({ status: 'in_progress' }), success()]
    const client = new CnaClient({ ...CREDS, fetch: stubFetch(queue) })
    const run = await client.waitForCompletion('abc', { timeoutMs: 30, intervalMs: 5, waitForApproval: true })
    assert.equal(run.result.cve_id, 'CVE-2026-4242')
  })

  it('still times out on active (non-waiting) time with waitForApproval', async () => {
    const client = new CnaClient({ ...CREDS, fetch: async () => okJson({ status: 'in_progress', run_id: 3 }) })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 30, intervalMs: 5, waitForApproval: true }),
      (err) => err instanceof CnaTimeoutError && err.runId === 3
    )
  })

  it('hints at a coordinator rejection when a waiting run ends in failure', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: stubFetch([waiting(), okJson({ status: 'completed', conclusion: 'failure', run_id: 55 })])
    })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 1000, intervalMs: 5, waitForApproval: true }),
      (err) => err instanceof CnaOperationError && err.runId === 55 && /may have been rejected/.test(err.message)
    )
  })

  it('does not hint at a rejection when the run never waited', async () => {
    const client = new CnaClient({
      ...CREDS,
      fetch: async () => okJson({ status: 'completed', conclusion: 'failure', run_id: 1 })
    })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 1000, intervalMs: 5 }),
      (err) => err instanceof CnaOperationError && !/rejected/.test(err.message)
    )
  })

  it('timeout without any run_id hints that the run may have scrolled out', async () => {
    const client = new CnaClient({ ...CREDS, fetch: async () => okJson({ correlation_id: 'abc', status: 'pending' }) })
    await assert.rejects(
      () => client.waitForCompletion('abc', { timeoutMs: 20, intervalMs: 5 }),
      (err) => err instanceof CnaTimeoutError && err.runId === undefined && /never found a run/.test(err.message)
    )
  })

  it('resume polls an existing run without dispatching', async () => {
    const urls = []
    const client = new CnaClient({
      ...CREDS,
      fetch: async (url) => { urls.push(url); return success({ published: true }) }
    })
    const out = await client.resume('abc', { timeoutMs: 1000, intervalMs: 5 })
    assert.deepEqual(urls, ['https://worker.example.workers.dev/runs/abc'])
    assert.deepEqual(out, { correlationId: 'abc', runId: 55, run: out.run, result: { published: true } })
  })

  it('resume still detaches while the run is waiting', async () => {
    const client = new CnaClient({ ...CREDS, fetch: async () => waiting() })
    await assert.rejects(() => client.resume('abc', { timeoutMs: 1000, intervalMs: 5 }), CnaPendingApprovalError)
  })

  it('resumeReserveCve resolves like reserveCve', async () => {
    const client = new CnaClient({ ...CREDS, fetch: async () => success() })
    const out = await client.resumeReserveCve('abc', { timeoutMs: 1000, intervalMs: 5 })
    assert.equal(out.cveId, 'CVE-2026-4242')
    assert.equal(out.correlationId, 'abc')
    assert.equal(out.runId, 55)
  })

  it('poll fails fast when the Worker rejects the correlation id (400)', async () => {
    const client = new CnaClient({ ...CREDS, fetch: async () => okJson({ error: 'invalid_correlation_id' }, 400) })
    await assert.rejects(
      () => client.resume('not-a-uuid', { timeoutMs: 1000, intervalMs: 5 }),
      (err) => err instanceof CnaOperationError && /invalid_correlation_id/.test(err.message)
    )
  })
})
