// CnaClient — the transport layer for the OpenJS Foundation CNA API.
//
// The CNA API is a thin edge in front of a `workflow_dispatch`-backed GitHub
// Actions workflow. POST /dispatch returns a Worker-minted correlation_id;
// GET /runs/{id} polls the backing run and, once it completes, returns the
// operation's structured result extracted from the job log.
//
// Two layers:
//
//   * High-level methods (`reserveCve`, `publishCve`, `getCve`, `listCves`,
//     `updateCve`, `health`) dispatch, wait for completion, throw on failure,
//     and return the operation result.
//
//   * Low-level methods (`dispatch`, `poll`, `waitForCompletion`) expose the
//     three primitives for callers that want to bridge polling externally
//     (UIs, queues, retries, custom progress reporting).
//
//   * Resume methods (`resume`, `resumeReserveCve`) re-attach to a run
//     dispatched earlier, e.g. one held for coordinator approval on a
//     supervised bucket (see `waitForCompletion`).
//
// The constructor is non-allocating — no network, no fs, no subprocess. Token
// and base-url validation is deferred until the first operation (the
// self-replacing-getter pattern from node-core-utils).

import { createRequire } from 'node:module'
import {
  CnaAuthError,
  CnaTimeoutError,
  CnaOperationError,
  CnaPendingApprovalError
} from './errors.js'

const require = createRequire(import.meta.url)
const pkg = require('../package.json')

// Single identity string used as the User-Agent on every outbound HTTP
// request AND as `cna.x_generator.engine` on every container we publish.
// Pinning both to the same string means a downstream reader of a CVE
// record can find the exact `openjs-cna-tools <version>` that produced
// the call.
export const USER_AGENT = `${pkg.name} ${pkg.version}`

const DEFAULT_TIMEOUT_MS = 600_000 // 10 minutes; matches NCU's choice
const DEFAULT_POLL_INTERVAL_MS = 5_000

export class CnaClient {
  constructor ({ token, baseUrl, timeoutMs, pollIntervalMs, fetch: fetchImpl } = {}) {
    this._token = token
    this._baseUrl = baseUrl
    this._timeoutMs = timeoutMs ?? DEFAULT_TIMEOUT_MS
    this._pollIntervalMs = pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS
    // Injectable for tests; defaults to the runtime's global fetch.
    this._fetch = fetchImpl ?? globalThis.fetch
  }

  // Lazy validation. Reading `client.token` once is the only time we check
  // the configuration. Re-reads pay no cost; missing-token failures throw at
  // the exact moment the caller is about to make a network call, which is
  // also the moment the operator can act on the error.
  get token () {
    if (!this._token) {
      throw new CnaAuthError(
        'OPENJS_CNA_TOKEN is not configured. Run:\n' +
        '  openjs-cna-experimental config set -x openjs_cna_token "<bucket>:<hex-secret>"\n' +
        'or pass --token / set OPENJS_CNA_TOKEN in the environment.'
      )
    }
    return this._token
  }

  get baseUrl () {
    if (!this._baseUrl) {
      throw new CnaAuthError(
        'OPENJS_CNA_BASE_URL is not configured. Run:\n' +
        '  openjs-cna-experimental config set openjs_cna_base_url "https://cna.openjsf.org"\n' +
        'or pass --base-url / set OPENJS_CNA_BASE_URL in the environment.'
      )
    }
    return this._baseUrl.replace(/\/$/, '')
  }

  _authHeaders () {
    return {
      Authorization: `Bearer ${this.token}`,
      Accept: 'application/json',
      'User-Agent': USER_AGENT
    }
  }

  // Unauthenticated liveness probe. Useful for `openjs-cna-experimental health` and for
  // catching base-url misconfiguration without burning a workflow dispatch.
  async health () {
    const res = await this._fetch(`${this.baseUrl}/health`, {
      headers: { 'User-Agent': USER_AGENT }
    })
    if (!res.ok) {
      throw new CnaOperationError(`Health check failed: ${res.status} ${res.statusText}`)
    }
    return res.json()
  }

  // Low-level: POST /dispatch. Returns { correlation_id, status } from the
  // Worker. Throws CnaAuthError on 401 so the CLI can map to exit 2.
  async dispatch (operation, inputs = {}) {
    const res = await this._fetch(`${this.baseUrl}/dispatch`, {
      method: 'POST',
      headers: { ...this._authHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify({ operation, inputs })
    })
    if (res.status === 401) {
      throw new CnaAuthError(
        'The CNA API rejected the bearer token (401). Check that ' +
        '`openjs_cna_token` matches the bucket your CNA coordinator provisioned.',
        { status: 401 }
      )
    }
    let body
    try {
      body = await res.json()
    } catch (e) {
      throw new CnaOperationError(
        `Dispatch returned non-JSON response (${res.status}): ${e.message}`
      )
    }
    if (body?.error) {
      throw new CnaOperationError(`Dispatch failed (${operation}): ${body.error}`)
    }
    return body
  }

  // Low-level: GET /runs/{id}. Returns the run object, possibly with a
  // `result` field when the workflow has completed successfully.
  async poll (correlationId) {
    const res = await this._fetch(`${this.baseUrl}/runs/${correlationId}`, {
      headers: this._authHeaders()
    })
    if (res.status === 401) {
      throw new CnaAuthError('CNA API rejected the bearer token (401)', { status: 401 })
    }
    // 400: the Worker refused the correlation id itself (e.g. a mistyped id
    // passed to `--resume`). Polling again would never succeed.
    if (res.status === 400) {
      const body = await res.json().catch(() => ({}))
      throw new CnaOperationError(
        `CNA API rejected correlation id '${correlationId}': ${body?.error ?? 'bad request'}`,
        { correlationId }
      )
    }
    // 502 run_result_unavailable: completed+success but the Worker could not
    // extract the marker block. Surface as an operation error with the run
    // metadata still attached so the operator can retry with `openjs-cna-experimental status <correlation-id>`.
    if (res.status === 502) {
      const body = await res.json().catch(() => ({}))
      throw new CnaOperationError(
        body?.message ?? `CNA API returned 502 for run ${correlationId}`,
        {
          correlationId,
          runId: body?.run_id
        }
      )
    }
    return res.json()
  }

  // Poll until the run completes. Throws on timeout, on a non-success
  // conclusion, or on AbortSignal cancellation. `onPoll` lets callers update
  // a progress UI without owning the polling loop.
  //
  // Supervised buckets: a run that needs coordinator approval reports
  // `status: 'waiting'` (a GitHub environment protection rule) and can stay
  // there for hours. By default the first `waiting` throws
  // CnaPendingApprovalError so the caller can detach and collect the result
  // later with `resume()`. With `waitForApproval: true` polling continues
  // and the time spent in `waiting` does not count towards `timeoutMs`, so
  // the timeout only bounds the time the run is actually executing.
  async waitForCompletion (correlationId, opts = {}) {
    const {
      timeoutMs = this._timeoutMs,
      intervalMs = this._pollIntervalMs,
      signal,
      onPoll,
      waitForApproval = false
    } = opts
    let deadline = Date.now() + timeoutMs
    let runId
    let sawWaiting = false
    while (Date.now() < deadline) {
      if (signal?.aborted) throw new DOMException('aborted', 'AbortError')
      const run = await this.poll(correlationId)
      runId = run.run_id ?? runId
      if (typeof onPoll === 'function') onPoll(run)
      if (run.status === 'waiting') {
        sawWaiting = true
        if (!waitForApproval) {
          throw new CnaPendingApprovalError(
            `Run ${correlationId} is waiting for CNA coordinator approval (supervised bucket). ` +
            'The operation stays queued and runs once approved.',
            { correlationId, runId }
          )
        }
        // Pause the clock: push the deadline forward by the time spent
        // waiting for approval, so only active execution is bounded.
        const pausedAt = Date.now()
        await sleep(intervalMs)
        deadline += Date.now() - pausedAt
        continue
      }
      if (run.status === 'completed') {
        if (run.conclusion !== 'success') {
          // A coordinator rejection surfaces as a plain `failure`; the API
          // cannot tell it apart from a failed execution, so only hint.
          const rejectionHint = sawWaiting && run.conclusion === 'failure'
            ? ' This operation required coordinator approval and may have been rejected: ' +
              'the coordinator will contact you with what to fix. Dispatch a corrected ' +
              'operation instead of retrying this one blindly.'
            : ''
          throw new CnaOperationError(
            `Run ${correlationId} concluded with '${run.conclusion}'. ` +
            'Forward correlation_id and run_id to your CNA coordinator for inspection.' +
            rejectionHint,
            {
              correlationId,
              runId,
              conclusion: run.conclusion,
              result: run.result
            }
          )
        }
        return run
      }
      await sleep(intervalMs)
    }
    // The API answers `pending` (no run_id) for a run it cannot find, which
    // also happens when a finished run scrolled out of its 100-run window.
    const lostHint = runId
      ? ''
      : '. The CNA API never found a run for this correlation_id; if it was ' +
        'dispatched a while ago it may have scrolled out of the API window. ' +
        'Check `list` (reserve) or `get <cve-id>` (publish/update) for the outcome'
    throw new CnaTimeoutError(
      `Run ${correlationId} did not complete within ${timeoutMs}ms${lostHint}`,
      { correlationId, runId, timeoutMs }
    )
  }

  // Internal: dispatch + wait. Every high-level method funnels through here.
  async _runAndWait (operation, inputs, opts) {
    const dispatched = await this.dispatch(operation, inputs)
    return this._waitFor(dispatched.correlation_id, opts)
  }

  // Internal: wait for an already-dispatched run and tag the result with its
  // correlation id. Shared by fresh dispatches and resumes.
  async _waitFor (correlationId, opts) {
    const run = await this.waitForCompletion(correlationId, opts)
    return { ...run, correlationId }
  }

  // ----- High-level operations -----

  async reserveCve (opts = {}) {
    return reservedCve(await this._runAndWait('reserve-cve', {}, opts))
  }

  // Re-attach to a run dispatched earlier (typically one that was held for
  // coordinator approval) without dispatching anything new. Same options and
  // errors as the operation that dispatched it.
  async resume (correlationId, opts = {}) {
    const run = await this._waitFor(correlationId, opts)
    return { correlationId, runId: run.run_id, run, result: run.result }
  }

  // `resume` for a reserve-cve run: resolves like `reserveCve`.
  async resumeReserveCve (correlationId, opts = {}) {
    return reservedCve(await this._waitFor(correlationId, opts))
  }

  async publishCve (cveId, container, opts = {}) {
    const run = await this._runAndWait('publish-cve', {
      cve_id: cveId,
      cnaContainer: container
    }, opts)
    return { correlationId: run.correlationId, runId: run.run_id, run, result: run.result }
  }

  async updateCve (cveId, container, opts = {}) {
    const run = await this._runAndWait('update-cve', {
      cve_id: cveId,
      cnaContainer: container
    }, opts)
    return { correlationId: run.correlationId, runId: run.run_id, run, result: run.result }
  }

  async getCve (cveId, opts = {}) {
    const run = await this._runAndWait('get-cve', { cve_id: cveId }, opts)
    return run.result
  }

  async listCves (opts = {}) {
    const run = await this._runAndWait('list-cve', {}, opts)
    // Accepted result shapes:
    //   * { cve_ids: [...] }  — array of ids
    //   * [ ... ]              — direct array of ids, or of MITRE record
    //                            stubs ({ cveMetadata: { cveId, state } }),
    //                            which is what the workflow emits today
    // Always resolves to plain CVE id strings.
    const entries = run.result?.cve_ids ?? (Array.isArray(run.result) ? run.result : [])
    return entries.map(listedCveId).filter(Boolean)
  }
}

const sleep = (ms) => new Promise(resolve => setTimeout(resolve, ms))

// Shape a completed reserve-cve run into `{ cveId, correlationId, runId, run }`.
function reservedCve (run) {
  const cveId = run.result?.cve_id
  if (!cveId) {
    throw new CnaOperationError(
      'reserve-cve completed but no cve_id in the result. ' +
      'Forward correlation_id and run_id to your CNA coordinator.',
      {
        correlationId: run.correlationId,
        runId: run.run_id,
        result: run.result
      }
    )
  }
  return { cveId, correlationId: run.correlationId, runId: run.run_id, run }
}

function listedCveId (entry) {
  const id = entry?.cveMetadata?.cveId ?? entry?.cveId ?? entry?.cve_id ?? entry
  return typeof id === 'string' ? id.trim() : ''
}
