# OpenJS CNA Tools

[![npm](https://img.shields.io/npm/v/@ulisesgascon/openjs-cna-tools.svg?style=flat-square)](https://npmjs.org/package/@ulisesgascon/openjs-cna-tools)

EXPERIMENTAL CLI and library for operating the [OpenJS Foundation CNA API](https://cna.openjsf.org/api.html).

For project maintainers under the OpenJS CNA who need to reserve, publish, update, and inspect CVEs against the OpenJS CNA API (MITRE wrapper) without leaving their terminal.

<!-- TOC -->

- [Commands](#commands)
- [Usage](#usage)
  - [Install](#install)
  - [Setting up CNA credentials](#setting-up-cna-credentials)
  - [Protecting your credentials](#protecting-your-credentials)
  - [Typical workflow](#typical-workflow)
  - [Supervised buckets](#supervised-buckets)
  - [Troubleshooting](#troubleshooting)
- [Library](#library)
- [Design](#design)
- [License](#license)

<!-- /TOC -->

## Commands

`openjs-cna-experimental` is a single binary that dispatches subcommands.

| Command | Description |
|---|---|
| `openjs-cna-experimental reserve` | Reserve a CVE id and print it on stdout. |
| `openjs-cna-experimental publish <cve-id> -f container.json` | Publish a v5.2 CNA Container. Runs the reviewer first by default. |
| `openjs-cna-experimental publish -f a.json -f b.json …` | Batch publish. Reviews every record first and sends nothing unless all pass, then publishes each in order. `--skip-published` makes reruns idempotent, `--json` prints one result per record. |
| `openjs-cna-experimental update <cve-id> -f container.json` | Update a published CVE record. Same review semantics as `publish`. |
| `openjs-cna-experimental status <correlation-id>` | Check (or `--wait` for) an earlier operation, e.g. one held for coordinator approval on a [supervised bucket](#supervised-buckets). |
| `openjs-cna-experimental get <cve-id>` | Fetch a published CVE's container from MITRE. |
| `openjs-cna-experimental list` | List every CVE id in the bucket. |
| `openjs-cna-experimental convert <advisory-url>` | Turn a GitHub Security Advisory into a draft CNA Container. Accepts published per-repo URLs (`https://github.com/<owner>/<repo>/security/advisories/<GHSA>`) and global-database URLs (`https://github.com/advisories/<GHSA>`) for public ones. |
| `openjs-cna-experimental review <container.json> [more.json …]` | Run the offline reviewer against one or more records. Defaults to showing a preview + issues. Exits non-zero on blockers. With several files `--json` emits an array. |
| `openjs-cna-experimental preview <container.json>` | Print a compact summary of a container — title, description, affected, CVSS, CWE, credits, refs, etc. |
| `openjs-cna-experimental llm-review-prompt <record.json>` | Print a prompt for an LLM-driven editorial review of the record's title and description. The tool does not call an LLM; paste the prompt into the LLM of your choice. |
| `openjs-cna-experimental health` | Unauthenticated liveness check against the CNA API. |
| `openjs-cna-experimental config` | Read / write `openjs-cna-experimental` configuration. |

Run `openjs-cna-experimental <command> --help` for command-specific options.

## Usage

### Install

```sh
pnpm add -g @ulisesgascon/openjs-cna-tools
# or
npm install -g @ulisesgascon/openjs-cna-tools
```

To build from source:

```sh
git clone https://github.com/UlisesGascon/openjs-cna-tools.git
cd openjs-cna-tools
pnpm install
pnpm link --global
```

Requires Node.js **22.0.0** or newer. The package is ESM-only and uses native `fetch`, `node:util parseArgs`, and `node:readline/promises`. Runtime dependencies are [`ajv`](https://github.com/ajv-validator/ajv) and [`ajv-formats`](https://github.com/ajv-validator/ajv-formats), used solely for JSON Schema validation against MITRE's official v5.2 CNA Container schema.

### Setting up CNA credentials

`openjs-cna-experimental` needs two values to talk to the CNA API:

- `openjs_cna_token` — bearer in `bucket:secret` form. Your CNA coordinator issues this.
- `openjs_cna_base_url` — the API base URL (e.g. `https://cna.openjsf.org`).

Configure them with `openjs-cna-experimental config`:

```sh
openjs-cna-experimental config set openjs_cna_token    "<bucket>:<hex-secret>"
openjs-cna-experimental config set openjs_cna_base_url "https://cna.openjsf.org"
```

> **Stored values are not encrypted at rest.** They live as plaintext in `~/.config/openjs-cna/config.json` with file mode `0600`. If you'd rather not put a token on disk, pass them via environment variables instead:
>
> ```sh
> export OPENJS_CNA_TOKEN="<bucket>:<hex-secret>"
> export OPENJS_CNA_BASE_URL="https://cna.openjsf.org"
> ```

Configuration is layered. Precedence (highest first):

1. CLI flag (`--token`, `--base-url`)
2. Environment (`OPENJS_CNA_*`)
3. Project config (`./.openjs-cna.json` in CWD)
4. Global config (`~/.config/openjs-cna/config.json` or `$XDG_CONFIG_HOME/openjs-cna/config.json`)

### Protecting your credentials

Add the following to your [global `gitignore`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-coreexcludesFile) (or the per-repo `.gitignore` if you only need it locally):

```
# openjs-cna-tools project-scope config
.openjs-cna.json
```

The global config at `~/.config/openjs-cna/config.json` lives outside any repo, so it doesn't need a gitignore entry. The project-scope `.openjs-cna.json` does.

If you ever commit a token, revoke it with your CNA coordinator and request a new one.

### Typical workflow

```sh
# 1. Reserve a CVE id for an upcoming release.
CVE=$(openjs-cna-experimental reserve)
echo "Reserved $CVE"

# 2. Draft a container from a published GitHub Security Advisory.
#    `--cve` stamps cveMetadata.cveId into the container so step 5 can
#    cross-check the CLI argument against it.
openjs-cna-experimental convert https://github.com/owner/repo/security/advisories/GHSA-xxxx-xxxx-xxxx \
  --cve "$CVE" > container.json

# 3. (Optional) Editorial polish via an LLM. Pipes a prompt to your
#    clipboard; paste it plus container.json into the LLM of your choice.
openjs-cna-experimental llm-review-prompt container.json | pbcopy

# 4. Review before you publish. The output renders a preview of the
#    container plus the issues list (tip: edit visually at
#    https://vulnogram.org/#source).
openjs-cna-experimental review container.json

# 5. Publish. Review runs again automatically (strict, warnings block);
#    if `container.cveMetadata.cveId` is set, it must match "$CVE" or
#    publish aborts before sending anything to MITRE.
openjs-cna-experimental publish "$CVE" -f container.json
```

On a supervised bucket steps 1 and 5 wait for a CNA coordinator: see the
[supervised workflow](#typical-workflow-on-a-supervised-bucket).

Useful flags:

- `--no-strict` (on `review`, `publish`, `update`): let warnings pass as warnings. True blockers still abort.
- `--skip-review` (on `publish`, `update`): bypass the reviewer entirely. Discouraged.
- `--no-preview` (on `review`): drop the container summary; print issues only. Useful in CI.
- `--tier mitre-common|openjs-extra` (on `review`): filter the printed issues to a single tier without changing the exit code.
- `--yes` / `OPENJS_CNA_YES=1`: accept confirmation prompts non-interactively.
- `--skip-published` (on batch `publish`): ask the CNA first (`get-cve`, one sequential call per id) and skip ids that already have a published record, so a rerun after a partial failure only sends what is missing. Only a record-shaped answer counts as published; a failed or empty lookup sends the record, since a second publish fails loudly at the CNA while a wrong skip would silently send nothing.

Publishing a release with several CVEs from CI:

```sh
# Every record carries cveMetadata.cveId. Review all, send nothing on any
# blocker, otherwise publish each in order; exit 1 if anything failed.
openjs-cna-experimental review  records/*.json --no-preview
openjs-cna-experimental publish -f records/*.json --yes --skip-published --json > publish-result.json
```

How a batch behaves, and what to expect on a retry:

- **Everything is sequential.** Records are reviewed, checked and published
  one at a time, in the order given. There is no concurrency against the
  CNA API.
- **Without `--skip-published` the batch assumes a green field.** No lookup
  is made; every record is sent. An id that was already published fails at
  the CNA with its `correlation_id` / `run_id`, the remaining records still
  go out, and the exit code is 1. Nothing is ever published twice, MITRE
  rejects the second publish.
- **With `--skip-published` the batch is a safe retry.** Each id is looked
  up first with `get-cve`; ids that already have a published record are
  reported as `skipped`, the rest are sent, and the exit code only reflects
  what was sent. Use it whenever a run may repeat a previous one: a manual
  re-run after a partial failure, or a pipeline that triggers more than
  once for the same release. The lookups roughly double the run time.
- **Review blockers stop everything.** If any record has a blocker nothing
  is sent, with or without `--skip-published`.
- **Not supported on supervised buckets.** The batch stops at the first
  record held for coordinator approval: see
  [Supervised buckets](#supervised-buckets).

### Supervised buckets

Some buckets are *supervised*: a CNA coordinator approves each write
(`reserve`, `publish`, `update`; reads are never gated) before it reaches
MITRE. The API is the same, but the run sits in a `waiting` status until a
coordinator approves it, which can take hours. The CLI detects this and
does not block.

#### Typical workflow on a supervised bucket

Same steps as the [typical workflow](#typical-workflow), but the
reservation and the publish each wait for an approval. Each of those
commands stops with exit code 4 and prints the command that collects the
result once a coordinator has approved:

```sh
# 1. Request a CVE id. The request is queued for approval; note the
#    correlation id printed on stderr.
openjs-cna-experimental reserve
#   ⏸ Run <reserve-id> is waiting for CNA coordinator approval (supervised bucket). …
#     Collect the result once approved: openjs-cna-experimental reserve --resume <reserve-id>

# ... the coordinator approves the reservation (or contacts you if not) ...

# 2. Collect the CVE id. Still waiting? It exits 4 again; retry later, or
#    add --wait to block until the approval lands.
CVE=$(openjs-cna-experimental reserve --resume <reserve-id>)
echo "Reserved $CVE"

# 3. Draft, polish and review exactly as in the typical workflow.
openjs-cna-experimental convert https://github.com/owner/repo/security/advisories/GHSA-xxxx-xxxx-xxxx \
  --cve "$CVE" > container.json
openjs-cna-experimental review container.json

# 4. Publish. Review runs first as usual; the publish itself is queued
#    for approval. The coordinator sees the exact payload sent to MITRE.
openjs-cna-experimental publish "$CVE" -f container.json
#   ⏸ Run <publish-id> is waiting for CNA coordinator approval (supervised bucket). …
#     Collect the result once approved: openjs-cna-experimental publish <CVE> --resume <publish-id>

# ... the coordinator approves the publish ...

# 5. Confirm the outcome. Do not run `publish` again: the queued one goes
#    out on approval and a second one would be queued as well.
openjs-cna-experimental publish "$CVE" --resume <publish-id>
```

Updating a published record later works the same way: `update <cve-id> -f
container.json` queues it, `update <cve-id> --resume <update-id>` confirms it.

Several CVEs in one release: batch publish is not supported (see below),
so publish each record with its own `publish <cve-id> -f <file>` and
collect each with `--resume`. In non-interactive runs (CI) prefer
`--wait` with a generous `--timeout`, or `--json` to capture the
correlation id from stdout.

What the detach looks like:

```sh
$ CVE=$(openjs-cna-experimental reserve)
ℹ Reserving CVE…
ℹ run status: pending
ℹ run status: in_progress
⏸ Run <correlation-id> is waiting for CNA coordinator approval (supervised bucket). The operation stays queued and runs once approved.
  Forward to coordinator: correlation_id=<correlation-id>, run_id=<run-id>
  Collect the result once approved: openjs-cna-experimental reserve --resume <correlation-id>
$ echo $?
4
```

- **Exit code 4 means "queued, waiting for approval"**, not a failure. The
  operation runs as soon as it is approved; do not dispatch it again.
- **Collect the result later** with the printed command:
  `reserve --resume <id>` prints the CVE id on stdout exactly like
  `reserve`, `publish <cve-id> --resume <id>` / `update <cve-id> --resume <id>`
  report the outcome. `status <id>` is the generic variant. All of them
  exit 4 again while the run is still waiting.
- **`--wait` blocks instead** (`reserve`, single `publish`, `update`,
  `status`, `--resume`). Time spent waiting for approval does not count
  towards `--timeout`.
- **`--json` prints one shape whatever the outcome** (`reserve`, single
  `publish`, `update`, `status`, and their `--resume`), so a script can
  branch on `status` instead of parsing stderr:

  ```js
  // exit 0
  { "status": "completed", "correlation_id": "…", "run_id": 99, "cve_id": "CVE-2026-0042", "result": { … } }
  // exit 4
  { "status": "pending_approval", "correlation_id": "…", "run_id": 99 }
  ```

  Without `--json`, stdout is unchanged: the bare CVE id for `reserve`,
  the result JSON for `publish`, nothing for `update`, and for `status`
  the bare CVE id of a reservation or the result JSON otherwise.
- **Rejections** end the run with `conclusion: failure` (exit 1). The
  coordinator contacts you with what to fix; dispatch a corrected
  operation rather than retrying the rejected one.
- **Collect results promptly.** The CNA API finds a run that is still
  waiting at any time, but a completed run only while it is among the
  newest 100 dispatches. If `--resume` times out saying the API never found
  the run, check `list` (reservations) or `get <cve-id>` (publish/update).
- **Batch publish is not supported.** `publish -f a.json -f b.json …`
  stops at the first record held for approval: that record is queued
  (`pending_approval`), the rest are `not_sent`, and the command exits 4.
  Publish the remaining records one by one. Do not rerun the batch, even
  with `--skip-published`, before the queued record is published (check
  with `publish <cve-id> --resume <id>`): approval alone is not enough,
  the record goes out a minute or so later, and until then a rerun would
  send it a second time.

### Troubleshooting

- **Review reports schema blockers**: paste the container into <https://vulnogram.org/#source> to edit it visually; rerun `openjs-cna-experimental review` when done.
- **Publish fails with a CVE-id mismatch**: the CLI argument and `container.cveMetadata.cveId` disagree. Re-check which container you meant to publish before retrying.
- **Exit code 4 / "waiting for CNA coordinator approval"**: your bucket is supervised; see [Supervised buckets](#supervised-buckets).
- **An operation errors out**: the CLI prints `correlation_id` and `run_id`. Forward both to your CNA coordinator — that's everything they need to look up the underlying GitHub Actions run. (We deliberately don't surface the run URL because most operators don't have access to it.)

## Library

The same module powers the CLI and is importable for automation:

```js
import { CnaClient } from '@ulisesgascon/openjs-cna-tools/client'
import { reviewRecord } from '@ulisesgascon/openjs-cna-tools/review'
import { convertGhsaToRecord } from '@ulisesgascon/openjs-cna-tools/convert'

const cna = new CnaClient({
  token: process.env.OPENJS_CNA_TOKEN,
  baseUrl: process.env.OPENJS_CNA_BASE_URL
})

const { cveId } = await cna.reserveCve()

// `source` is a published GitHub advisory URL. References (including any
// vendor-advisory blog post you want surfaced on the CVE record) come
// from the advisory's own `references[]` — set them on GitHub, not via
// any per-call override here. Pass `cveId` to stamp it into `cveMetadata`.
const record = await convertGhsaToRecord({
  source: 'https://github.com/owner/repo/security/advisories/GHSA-xxxx-xxxx-xxxx',
  cveId
})

// reviewRecord is strict by default — warnings count as blockers.
// Pass `{ strict: false }` to surface warnings as warnings.
const report = reviewRecord(record)
if (report.summary.blockers > 0) {
  throw new Error('record is not ready to publish')
}

await cna.publishCve(cveId, record.containers.cna)
```

Error classes (`CnaAuthError`, `CnaTimeoutError`, `CnaOperationError`, `CnaPendingApprovalError`, `CnaReviewBlockedError`) are exported from the package root.

#### Supervised buckets

On a [supervised bucket](#supervised-buckets) `reserveCve`, `publishCve`
and `updateCve` throw `CnaPendingApprovalError` (carrying `correlationId`
and `runId`) as soon as the run is held for coordinator approval. Pass
`waitForApproval: true` to keep polling instead; the time spent waiting does
not count towards `timeoutMs`. Re-attach to a held run later without
dispatching again:

```js
import { CnaPendingApprovalError } from '@ulisesgascon/openjs-cna-tools'

try {
  const { cveId } = await cna.reserveCve()
} catch (error) {
  if (!(error instanceof CnaPendingApprovalError)) throw error
  saveForLater(error.correlationId)
}

// later: same errors as the original call, including CnaPendingApprovalError
const { cveId } = await cna.resumeReserveCve(correlationId)
const { result } = await cna.resume(correlationId) // publish / update / any run
```

### CVSS

Trackers such as HackerOne store only the CVSS vector, while MITRE requires
`baseScore` and `baseSeverity` on every metric block. The package ships a
dependency-free CVSS v3.0 / v3.1 base score calculator for that gap:

```js
import { calculateBaseScore } from '@ulisesgascon/openjs-cna-tools/cvss'

calculateBaseScore('CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N')
// { version: '3.0', vectorString: 'CVSS:3.0/…', baseScore: 6.5, baseSeverity: 'MEDIUM' }
```

Only the base metric group is scored; temporal and environmental components
are kept in the vector string and ignored. `parseCvssVector`, `roundUp` and
`severityFromScore` are exported as well. CVSS 4.0 is not supported yet.

### Batch review and publish

The CLI's multi-file mode is a thin wrapper over two library functions:

```js
import { reviewRecords, publishRecords } from '@ulisesgascon/openjs-cna-tools/batch'

const entries = files.map((file) => ({ file, record: JSON.parse(readFileSync(file, 'utf8')) }))

// [{ file, cveId, ready, summary, issues }] — a record without
// cveMetadata.cveId gets a `cve-id-present` blocker.
const review = reviewRecords(entries, { strict: true })

// Reviews again, sends nothing if any record has a blocker, then publishes
// each one; `results` is [{ file, cveId, status, correlationId, runId, error }]
// with status published | skipped | failed | pending_approval | not_sent.
// On a supervised bucket the batch stops at the first record held for
// approval (`pending_approval`), the rest are `not_sent`, and `stopped`
// is 'supervised' (null otherwise).
const { blocked, stopped, results } = await publishRecords(entries, {
  client: cna,
  skipPublished: true,
  onProgress: (event) => console.error(event.cveId, event.status)
})
```

### HackerOne weaknesses

HackerOne's REST API reports a finding's weakness as HackerOne's own numeric
`weakness_id`, not as a CWE number (weakness 26 is "Improper Access Control",
CWE-284). The taxonomy is shared by every program, so the mapping ships with
the package as data:

```js
import { hackerOneWeakness, hackerOneWeaknessProblemType } from '@ulisesgascon/openjs-cna-tools/hackerone'

hackerOneWeakness(26)
// { cwe: 'CWE-284', name: 'Improper Access Control - Generic' }
hackerOneWeakness(75)
// { cwe: null, name: 'Privilege Escalation' }   (a CAPEC entry on HackerOne's side)
hackerOneWeakness(999999)
// null                                          (unknown id)

// Ready-made problemTypes[] entry, or null when there is no CWE to put on the record.
hackerOneWeaknessProblemType(26)
```

`lib/hackerone/weaknesses.json` is regenerated with
`node scripts/build-hackerone-weaknesses.js <dump.json>` from the GraphQL
response the HackerOne web app loads for a report's weakness picker; the
script documents the shape it expects.

### Record helpers

Converters only know their own source. The parts of a record that are about
MITRE's format rather than the source live in one place, so no consumer
hardcodes the OpenJS CNA org id, the generator string or the CVSS block
layout:

```js
import { buildCvssMetric, buildDescription, buildProblemType, buildRecordEnvelope } from '@ulisesgascon/openjs-cna-tools/record'

const record = buildRecordEnvelope({
  cveId: 'CVE-2026-0001',
  cna: {
    title: '…',
    // plain text in `value`; the Markdown, if any, kept in supportingMedia
    descriptions: [buildDescription('A flaw in `dns.resolve()` allows **remote** attackers …')],
    affected: [/* … */],
    references: [/* … */],
    // id normalised to CWE-<number>; description is the name, or the id
    problemTypes: [buildProblemType({ cweId: 400, name: 'Uncontrolled Resource Consumption' })],
    // key (cvssV3_0 / cvssV3_1 / cvssV4_0) follows the vector prefix;
    // a missing v3.x score is computed, a v4.0 score must be passed in
    metrics: [buildCvssMetric('CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N')]
  }
})
// record.dataType / dataVersion / cveMetadata set, providerMetadata.orgId
// and x_generator.engine filled on the container unless already present.
```

The GHSA converter is built on the same helpers.

The same calculator backs two behaviours:

- the reviewer's `cvss-score-matches-vector` rule (blocker) recomputes the
  score of every v3.x block and rejects a `baseScore` that disagrees with its
  vector, since MITRE accepts the record as sent and never re-scores it;
- the GHSA converter fills `baseScore` and `baseSeverity` from the vector when
  the advisory carries a v3.1 vector without a score.

## Design

- **Two runtime dependencies.** Built on Node.js 22+ built-ins (`fetch`, `node:test`, `node:util parseArgs`, `node:readline/promises`) with [`ajv`](https://github.com/ajv-validator/ajv) + [`ajv-formats`](https://github.com/ajv-validator/ajv-formats) — used only for validating containers against MITRE's official v5.2 schema before publish.
- **Scores vectors itself.** A bundled CVSS v3.0 / v3.1 calculator (`lib/cvss.js`) lets the reviewer verify that every `baseScore` matches its vector and lets converters fill a missing score. No external calculator, no network.
- **Validates against MITRE's official schema.** The CVE Record Format schema and its companion files (CVSS v2/v3/v4, CNA/ADP/reference tags) ship bundled from the [CVE Project](https://github.com/CVEProject/cve-schema). `openjs-cna-experimental review` and the default behavior of `openjs-cna-experimental publish` catch anything that would fail at MITRE.
- **Two-tier rule classification.** Issues carry a `tier`: `mitre-common` (MITRE's schema itself would reject) or `openjs-extra` (OpenJS Foundation editorial preference, stricter than MITRE). The `--tier mitre-common` flag on `review` filters the printed list without changing the exit code.
- **Preview before commit.** `openjs-cna-experimental preview` and the default `openjs-cna-experimental review` render a full summary of the container (title, full description, every affected package, CVSS, CWE, credits, references) so an operator can see *exactly* what they're about to send. The output includes a tip to edit the JSON visually at <https://vulnogram.org/#source>.
- **Strict by default.** `review`, `publish`, and `update` treat warnings as blockers. Pass `--no-strict` only when you understand the warning is acceptable.
- **CVE-id consistency.** When `container.cveMetadata.cveId` is set and the CLI argument differs, `publish` and `update` abort before touching MITRE.
- **Multi-package advisories handled.** One CNA Container can carry every package an advisory affects (the lodash family of per-method packages is a common case). The converter expands GHSA's `vulnerabilities[]` array into MITRE's `affected[]` entries one-to-one.
- **GHSA descriptions are Markdown.** The converter declares `descriptions[].supportingMedia[]` with `type: 'text/markdown'` so the formatting isn't lost on the way to MITRE.
- **Identified at the source.** Every container the converter produces carries `cna.x_generator = { engine: '@ulisesgascon/openjs-cna-tools <version>' }`, and every outbound HTTP call uses the same string as `User-Agent`. A downstream reviewer can always trace a record back to the exact tool version that drafted it.
- **Operator-friendly error surfacing.** Failures emit `correlation_id` and `run_id` (not opaque GitHub URLs) so operators can forward a single line to a coordinator.
- **Stdout is data; stderr is the show.** Every command's primary output goes to stdout so `CVE=$(openjs-cna-experimental reserve)` works without flags. Spinners, prompts, and progress go to stderr.
- **The constructor does no I/O.** `new CnaClient()` makes zero network calls. Credentials are validated lazily on the first operation that needs them.

The design draws heavily on [`node-core-utils`](https://github.com/nodejs/node-core-utils) — lazy auth accessors, errors that double as setup instructions, yargs-as-router (`node:util parseArgs` here), stdout/stderr discipline, and no mocking library. A longer design write-up will land in `docs/` as the package matures.

## License

MIT. See [LICENSE](./LICENSE).
