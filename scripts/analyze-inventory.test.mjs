import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyzeInventory } from './analyze-inventory.mjs';

test('offline inventory analysis summarizes TLS, API candidates, and response headers', (context) => {
  const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'recon-inventory-'));
  context.after(() => fs.rmSync(outputDir, { recursive: true, force: true }));

  fs.mkdirSync(path.join(outputDir, 'alive'), { recursive: true });
  fs.mkdirSync(path.join(outputDir, 'crawl'), { recursive: true });
  fs.mkdirSync(path.join(outputDir, 'js', 'downloads'), { recursive: true });
  fs.writeFileSync(path.join(outputDir, 'alive', 'httpx.jsonl'), [
    JSON.stringify({
      url: 'https://inventory.invalid/',
      tls: { version: 'TLS 1.3', subject_cn: 'inventory.invalid' },
      response_header: 'content-type: text/html\r\nstrict-transport-security: max-age=31536000\r\n',
    }),
    JSON.stringify({
      url: 'https://inventory.invalid/health',
      response_header: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
        'permissions-policy': 'camera=()',
      },
    }),
  ].join('\n'));
  fs.writeFileSync(path.join(outputDir, 'crawl', 'all_urls.txt'), [
    'https://inventory.invalid/api/v1/status',
    'https://inventory.invalid/home',
  ].join('\n'));
  fs.writeFileSync(path.join(outputDir, 'js', 'downloads', 'fixture.js'), 'const path = "/graphql";');

  const result = analyzeInventory(outputDir);
  assert.equal(result.tls.tls_metadata_records, 1);
  assert.equal(result.api.endpoint_candidates, 2);
  assert.equal(result.misconfig.findings, 1);

  const apiEndpoints = fs.readFileSync(path.join(outputDir, 'api', 'endpoints.txt'), 'utf8');
  assert.match(apiEndpoints, /\/api\/v1\/status/);
  assert.match(apiEndpoints, /\/graphql/);
  const findings = JSON.parse(fs.readFileSync(path.join(outputDir, 'misconfig', 'findings.json'), 'utf8'));
  assert.deepEqual(findings.findings[0].missing_headers, [
    'content-security-policy',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
  ]);
});
