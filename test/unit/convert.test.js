import { describe, it } from 'node:test'
import assert from 'node:assert/strict'

import {
  mapAdvisoryToRecord,
  parseAdvisoryUrl,
  ENGINE_ID,
  OPENJS_CNA_ADVISORIES_URL
} from '../../lib/convert/ghsa.js'

// Sample GHSA advisory in the shape the GitHub REST API returns. Tests
// override fields per case to focus the assertion.
const sampleAdvisory = () => ({
  ghsa_id: 'GHSA-xxxx-xxxx-xxxx',
  html_url: 'https://github.com/demo/demo/security/advisories/GHSA-xxxx-xxxx-xxxx',
  summary: 'demo: vulnerable to demonstration',
  description: (
    'A demonstration vulnerability that affects the demo package when ' +
    'the input is crafted in a particular way. The fix limits the input ' +
    'size to a reasonable bound.'
  ),
  vulnerabilities: [{
    package: { ecosystem: 'npm', name: 'demo' },
    vulnerable_version_range: '< 1.2.3',
    patched_versions: '1.2.3'
  }],
  cvss: {
    vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
    score: 7.5
  },
  cwes: [
    { cwe_id: 'CWE-400', name: 'Uncontrolled Resource Consumption' }
  ],
  credits: [
    { user: { login: 'reporter-handle' }, type: 'finder' },
    { user: { login: 'fix-handle' }, type: 'remediation_developer' }
  ],
  references: [
    { url: 'https://github.com/demo/demo/security/advisories/GHSA-xxxx-xxxx-xxxx' }
  ]
})

describe('parseAdvisoryUrl', () => {
  it('parses a per-repository advisory URL', () => {
    const result = parseAdvisoryUrl(
      'https://github.com/nodejs/undici/security/advisories/GHSA-vxpw-j846-p89q'
    )
    assert.deepEqual(result, {
      kind: 'repo',
      owner: 'nodejs',
      repo: 'undici',
      ghsaId: 'GHSA-vxpw-j846-p89q'
    })
  })

  it('parses a global database advisory URL', () => {
    const result = parseAdvisoryUrl(
      'https://github.com/advisories/GHSA-vxpw-j846-p89q'
    )
    assert.deepEqual(result, {
      kind: 'global',
      ghsaId: 'GHSA-vxpw-j846-p89q'
    })
  })

  it('parses per-repo URLs that have a trailing path or query', () => {
    const result = parseAdvisoryUrl(
      'https://github.com/expressjs/express/security/advisories/GHSA-aaaa-bbbb-cccc?utm=x'
    )
    assert.equal(result.kind, 'repo')
    assert.equal(result.owner, 'expressjs')
    assert.equal(result.repo, 'express')
    assert.equal(result.ghsaId, 'GHSA-aaaa-bbbb-cccc')
  })

  it('parses global URLs that have a trailing path or query', () => {
    const result = parseAdvisoryUrl(
      'https://github.com/advisories/GHSA-aaaa-bbbb-cccc?ref=registry'
    )
    assert.equal(result.kind, 'global')
    assert.equal(result.ghsaId, 'GHSA-aaaa-bbbb-cccc')
  })

  it('returns null for a bare GHSA id (URL is required now)', () => {
    assert.equal(parseAdvisoryUrl('GHSA-xxxx-xxxx-xxxx'), null)
  })

  it('returns null for a non-advisory URL', () => {
    assert.equal(parseAdvisoryUrl('https://example.com/foo'), null)
    assert.equal(parseAdvisoryUrl('https://github.com/nodejs/undici'), null)
  })

  it('returns null for non-string input', () => {
    assert.equal(parseAdvisoryUrl(undefined), null)
    assert.equal(parseAdvisoryUrl(null), null)
    assert.equal(parseAdvisoryUrl(42), null)
  })
})

describe('mapAdvisoryToRecord — shape', () => {
  it('leaves cveMetadata.cveId unset when the advisory carries no cve_id', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.cveMetadata?.cveId, undefined)
  })

  it('stamps cveMetadata.cveId automatically when advisory.cve_id is set', () => {
    const advisory = { ...sampleAdvisory(), cve_id: 'CVE-2026-3520' }
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.cveMetadata?.cveId, 'CVE-2026-3520')
  })

  it('lets caller pass cveId as a safety belt when advisory has none', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory(), { cveId: 'CVE-2026-9999' })
    assert.equal(c.cveMetadata?.cveId, 'CVE-2026-9999')
  })

  it('throws on cveId mismatch between caller and advisory.cve_id', () => {
    const advisory = { ...sampleAdvisory(), cve_id: 'CVE-2026-3520' }
    assert.throws(
      () => mapAdvisoryToRecord(advisory, { cveId: 'CVE-2026-0001' }),
      /CVE id mismatch/
    )
  })

  it('accepts caller cveId when it matches advisory.cve_id', () => {
    const advisory = { ...sampleAdvisory(), cve_id: 'CVE-2026-3520' }
    const c = mapAdvisoryToRecord(advisory, { cveId: 'CVE-2026-3520' })
    assert.equal(c.cveMetadata?.cveId, 'CVE-2026-3520')
  })

  it('sets x_generator.engine from the package name + version', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.ok(c.containers.cna.x_generator)
    assert.equal(c.containers.cna.x_generator.engine, ENGINE_ID)
    assert.match(c.containers.cna.x_generator.engine, /^@ulisesgascon\/openjs-cna-tools \d+\.\d+\.\d+/)
  })

  it('allows overriding x_generator.engine via engineId option', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory(), { engineId: 'custom-tool 1.2.3' })
    assert.equal(c.containers.cna.x_generator.engine, 'custom-tool 1.2.3')
  })

  it('keeps the title from the GHSA summary', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.containers.cna.title, 'demo: vulnerable to demonstration')
  })
})

describe('mapAdvisoryToRecord — descriptions (markdown)', () => {
  it('puts the description text in value', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.containers.cna.descriptions[0].lang, 'en')
    assert.match(c.containers.cna.descriptions[0].value, /demonstration vulnerability/)
  })

  it('strips Markdown from descriptions[0].value (plain text only)', () => {
    const advisory = sampleAdvisory()
    advisory.description = [
      '### Impact',
      '',
      'A **bug** affects `pkg` versions <1.2.3.',
      '',
      '### Patches',
      '',
      'Upgrade to `1.2.3`.',
      '',
      '### References',
      '',
      '- https://example.com/should-not-appear-in-description'
    ].join('\n')
    const c = mapAdvisoryToRecord(advisory)
    const value = c.containers.cna.descriptions[0].value
    assert.ok(!/^#{1,6}\s/m.test(value), 'no markdown headers')
    assert.ok(!/\*\*/.test(value), 'no bold markers')
    assert.ok(!/`/.test(value), 'no inline-code backticks')
    assert.ok(/Impact:/.test(value), 'header → "Impact:" label')
    assert.ok(/Patches:/.test(value), 'header → "Patches:" label')
    assert.ok(!/References:/i.test(value),
      'References section dropped (URLs belong in cna.references[])')
    assert.ok(!/should-not-appear-in-description/.test(value),
      'References URLs dropped from description value')
    assert.ok(/A bug affects pkg versions/.test(value), 'inline markdown collapsed')
  })

  it('drops the References section from supportingMedia too', () => {
    const advisory = sampleAdvisory()
    advisory.description = [
      '### Impact',
      '',
      'A **bug** affects `pkg`.',
      '',
      '### References',
      '',
      '- https://example.com/should-not-appear-in-supportingMedia'
    ].join('\n')
    const c = mapAdvisoryToRecord(advisory)
    const media = c.containers.cna.descriptions[0].supportingMedia?.[0]
    assert.ok(media, 'supportingMedia present (raw retained markdown structure)')
    assert.ok(!/References/i.test(media.value),
      'References heading dropped from supportingMedia value')
    assert.ok(!/should-not-appear-in-supportingMedia/.test(media.value),
      'References URLs dropped from supportingMedia value')
    assert.ok(/### Impact/.test(media.value),
      'non-References sections kept as raw Markdown')
  })

  it('does not copy the description References URLs into cna.references[]', () => {
    const advisory = sampleAdvisory()
    advisory.references = null
    advisory.description = [
      '### Impact',
      '',
      'A bug.',
      '',
      '### References',
      '',
      '- https://example.com/from-description-only'
    ].join('\n')
    const c = mapAdvisoryToRecord(advisory)
    const urls = (c.containers.cna.references ?? []).map(r => r.url)
    assert.ok(!urls.includes('https://example.com/from-description-only'),
      'references are always GHSA + CNA page, never scraped from prose')
  })

  it('preserves the original Markdown in supportingMedia[0]', () => {
    const advisory = sampleAdvisory()
    advisory.description = '### Impact\n\nA **bug**.'
    const c = mapAdvisoryToRecord(advisory)
    const media = c.containers.cna.descriptions[0].supportingMedia[0]
    assert.equal(media.type, 'text/markdown')
    assert.equal(media.base64, false)
    assert.equal(media.value, '### Impact\n\nA **bug**.')
  })

  it('omits supportingMedia when the source has no Markdown formatting', () => {
    const advisory = sampleAdvisory()
    advisory.description = 'Just plain text, no markdown at all.'
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.descriptions[0].supportingMedia, undefined,
      'no markdown → no supportingMedia entry')
  })

  it('falls back to summary when description is empty', () => {
    const advisory = sampleAdvisory()
    advisory.description = ''
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.descriptions[0].value, advisory.summary)
  })

  it('emits empty descriptions when both summary and description are blank', () => {
    const advisory = sampleAdvisory()
    advisory.description = ''
    advisory.summary = ''
    const c = mapAdvisoryToRecord(advisory)
    assert.deepEqual(c.containers.cna.descriptions, [])
  })
})

describe('mapAdvisoryToRecord — credits', () => {
  it('maps credits with the MITRE space-separated type vocabulary', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    const types = c.containers.cna.credits.map(cr => cr.type)
    assert.ok(types.includes('finder'))
    assert.ok(types.includes('remediation developer'))
  })

  it('puts the GitHub login in value (not user — user requires UUID)', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    const finder = c.containers.cna.credits.find(cr => cr.type === 'finder')
    assert.equal(finder.value, 'reporter-handle')
    assert.equal(finder.user, undefined)
  })

  it('maps every snake_case GHSA role to its MITRE space-separated form', () => {
    const advisory = sampleAdvisory()
    advisory.credits = [
      { user: { login: 'u1' }, type: 'reporter' },
      { user: { login: 'u2' }, type: 'analyst' },
      { user: { login: 'u3' }, type: 'remediation_reviewer' },
      { user: { login: 'u4' }, type: 'remediation_verifier' },
      { user: { login: 'u5' }, type: 'coordinator' }
    ]
    const c = mapAdvisoryToRecord(advisory)
    const types = c.containers.cna.credits.map(cr => cr.type).sort()
    assert.deepEqual(types, [
      'analyst', 'coordinator', 'remediation reviewer', 'remediation verifier', 'reporter'
    ])
  })

  it('falls back to "other" for unknown GHSA roles', () => {
    const advisory = sampleAdvisory()
    advisory.credits = [{ user: { login: 'u1' }, type: 'made_up_role' }]
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.credits[0].type, 'other')
  })

  it('handles credits whose user is already a string login', () => {
    const advisory = sampleAdvisory()
    advisory.credits = [{ user: 'plain-string-login', type: 'finder' }]
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.credits[0].value, 'plain-string-login')
  })

  it('reads the per-repo `{ login, type }` shape (no user wrapper)', () => {
    // Per-repo /security-advisories/{ghsa} returns credits as bare
    // { login, type } objects rather than the global API's
    // { user: { login }, type }.
    const advisory = sampleAdvisory()
    advisory.credits = [
      { login: 'reporter-login', type: 'reporter' },
      { login: 'fixer-login', type: 'remediation_developer' }
    ]
    advisory.credits_detailed = []
    const c = mapAdvisoryToRecord(advisory)
    const reporter = c.containers.cna.credits.find(cr => cr.type === 'reporter')
    const fixer = c.containers.cna.credits.find(cr => cr.type === 'remediation developer')
    assert.equal(reporter.value, 'reporter-login')
    assert.equal(fixer.value, 'fixer-login')
  })

  it('prefers credits_detailed over credits when both are present (per-repo richer shape)', () => {
    const advisory = sampleAdvisory()
    // Per-repo emits a thin `credits` AND a rich `credits_detailed`. We
    // should pick the rich one because it carries more.
    advisory.credits = [{ login: 'thin-login', type: 'finder' }]
    advisory.credits_detailed = [{ user: { login: 'rich-login' }, type: 'finder' }]
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.credits[0].value, 'rich-login')
  })

  it('omits credits when the advisory has no credits', () => {
    const advisory = sampleAdvisory()
    advisory.credits = []
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.credits, undefined)
  })
})

describe('mapAdvisoryToRecord — CVSS metrics', () => {
  it('emits format: CVSS + cvssV3_1.version 3.1', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.containers.cna.metrics[0].format, 'CVSS')
    assert.equal(c.containers.cna.metrics[0].cvssV3_1.version, '3.1')
  })

  it('carries the vectorString and baseScore', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.containers.cna.metrics[0].cvssV3_1.vectorString,
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H')
    assert.equal(c.containers.cna.metrics[0].cvssV3_1.baseScore, 7.5)
  })

  it('omits metrics when the advisory has no CVSS vector', () => {
    const advisory = sampleAdvisory()
    advisory.cvss = undefined
    advisory.cvss_v3 = undefined
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.metrics, undefined)
  })

  it('computes baseScore and baseSeverity from the v3.1 vector when GHSA omits the score', () => {
    const advisory = sampleAdvisory()
    advisory.cvss = { vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.metrics[0].cvssV3_1.baseScore, 7.5)
    assert.equal(c.containers.cna.metrics[0].cvssV3_1.baseSeverity, 'HIGH')
  })

  it('keeps the score GHSA provides even when it disagrees with the vector', () => {
    const advisory = sampleAdvisory()
    advisory.cvss.score = 9.9
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.metrics[0].cvssV3_1.baseScore, 9.9)
  })

  it('passes an unparseable v3 vector through without a score', () => {
    const advisory = sampleAdvisory()
    advisory.cvss = { vector_string: 'CVSS:3.1/AV:N/AC:L' }
    const c = mapAdvisoryToRecord(advisory)
    assert.deepEqual(c.containers.cna.metrics[0].cvssV3_1, {
      version: '3.1',
      vectorString: 'CVSS:3.1/AV:N/AC:L'
    })
  })
})

describe('mapAdvisoryToRecord — problemTypes (CWE)', () => {
  it('maps CWE to v5.2 problemTypes shape', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    const description = c.containers.cna.problemTypes[0].descriptions[0]
    assert.equal(description.cweId, 'CWE-400')
    assert.equal(description.type, 'CWE')
    assert.equal(description.lang, 'en')
  })

  it('omits problemTypes when the advisory has no CWE entries', () => {
    const advisory = sampleAdvisory()
    advisory.cwes = []
    const c = mapAdvisoryToRecord(advisory)
    assert.equal(c.containers.cna.problemTypes, undefined)
  })
})

describe('mapAdvisoryToRecord — affected (with versionType)', () => {
  it('emits versionType: semver on every entry', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.containers.cna.affected[0].versions[0].versionType, 'semver')
  })

  it('maps affected with vendor=npm and expands the vulnerable_version_range', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.equal(c.containers.cna.affected[0].vendor, 'npm')
    assert.equal(c.containers.cna.affected[0].product, 'demo')
    assert.equal(c.containers.cna.affected[0].defaultStatus, 'unaffected')
    // The sample advisory uses '< 1.2.3'. The parser at
    // lib/convert/version-range.js expands that to a structured pair
    // with `version: '0'` as the implicit lower bound and `lessThan`
    // as the upper.
    assert.deepEqual(c.containers.cna.affected[0].versions, [{
      version: '0',
      lessThan: '1.2.3',
      status: 'affected',
      versionType: 'semver'
    }])
  })
})

describe('mapAdvisoryToRecord — references (always GHSA + CNA page)', () => {
  const html = 'https://github.com/demo/demo/security/advisories/GHSA-xxxx-xxxx-xxxx'

  it('lists the advisory page (vendor-advisory) and the OpenJS CNA page', () => {
    const c = mapAdvisoryToRecord(sampleAdvisory())
    assert.deepEqual(c.containers.cna.references, [
      { url: html, tags: ['vendor-advisory'] },
      { url: OPENJS_CNA_ADVISORIES_URL }
    ])
  })

  it('emits both pages for an advisory with no references and no References section', () => {
    // The fast-uri GHSA-333x-w4r6-6crp case: this used to convert to an
    // empty references[], which MITRE rejects.
    const advisory = {
      ...sampleAdvisory(),
      references: null,
      description: '### Impact\n\nSome impact text.'
    }
    const urls = mapAdvisoryToRecord(advisory).containers.cna.references.map(r => r.url)
    assert.deepEqual(urls, [html, OPENJS_CNA_ADVISORIES_URL])
  })

  it('ignores the advisory references[] and the description References section', () => {
    const advisory = {
      ...sampleAdvisory(),
      references: [{ url: 'https://example.com/api-ref' }, 'https://example.com/raw-ref'],
      description: [
        '### Impact',
        '',
        'Some impact text.',
        '',
        '### References',
        '',
        '- https://example.com/from-description',
        `- ${OPENJS_CNA_ADVISORIES_URL}`
      ].join('\n')
    }
    const urls = mapAdvisoryToRecord(advisory).containers.cna.references.map(r => r.url)
    assert.deepEqual(urls, [html, OPENJS_CNA_ADVISORIES_URL])
  })

  it('uses the global advisory page when that is the html_url', () => {
    const global = 'https://github.com/advisories/GHSA-xxxx-xxxx-xxxx'
    const advisory = { ...sampleAdvisory(), html_url: global }
    const c = mapAdvisoryToRecord(advisory)
    assert.deepEqual(c.containers.cna.references[0], { url: global, tags: ['vendor-advisory'] })
  })

  it('keeps only the CNA page when the advisory has no html_url', () => {
    const advisory = { ...sampleAdvisory(), html_url: undefined }
    const urls = mapAdvisoryToRecord(advisory).containers.cna.references.map(r => r.url)
    assert.deepEqual(urls, [OPENJS_CNA_ADVISORIES_URL])
  })
})

describe('convertGhsaToRecord — fetch (no gh subprocess)', () => {
  it('routes per-repo URLs to /repos/.../security-advisories/<GHSA>', async () => {
    const calls = []
    const fetchImpl = async (url) => {
      calls.push(url)
      return { ok: true, json: async () => sampleAdvisory() }
    }
    await import('../../lib/convert/ghsa.js').then(({ convertGhsaToRecord }) =>
      convertGhsaToRecord({
        source: 'https://github.com/nodejs/undici/security/advisories/GHSA-xxxx-xxxx-xxxx',
        fetchImpl
      })
    )
    assert.equal(calls[0],
      'https://api.github.com/repos/nodejs/undici/security-advisories/GHSA-xxxx-xxxx-xxxx')
  })

  it('routes global URLs to /advisories/<GHSA>', async () => {
    const calls = []
    const fetchImpl = async (url) => {
      calls.push(url)
      return { ok: true, json: async () => sampleAdvisory() }
    }
    await import('../../lib/convert/ghsa.js').then(({ convertGhsaToRecord }) =>
      convertGhsaToRecord({
        source: 'https://github.com/advisories/GHSA-xxxx-xxxx-xxxx',
        fetchImpl
      })
    )
    assert.equal(calls[0], 'https://api.github.com/advisories/GHSA-xxxx-xxxx-xxxx')
  })

  it('throws on non-2xx with a message that points operators at the public-only limitation', async () => {
    const fetchImpl = async () => ({ ok: false, status: 404, json: async () => ({}) })
    const { convertGhsaToRecord } = await import('../../lib/convert/ghsa.js')
    await assert.rejects(
      () => convertGhsaToRecord({
        source: 'https://github.com/advisories/GHSA-xxxx-xxxx-xxxx',
        fetchImpl
      }),
      /GitHub returned 404.*public advisories/s
    )
  })
})

describe('mapAdvisoryToRecord — input validation', () => {
  it('throws when advisory is not an object', () => {
    assert.throws(() => mapAdvisoryToRecord(null), TypeError)
    assert.throws(() => mapAdvisoryToRecord('not-an-object'), TypeError)
  })
})
