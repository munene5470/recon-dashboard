import test from 'node:test';
import assert from 'node:assert/strict';
import { createScanReportPdf } from './reportPdf.js';

test('creates a multipage PDF with scan and pipeline details', async () => {
  const scan = {
    id: 42,
    target: 'example.com',
    status: 'completed_with_warnings',
    created_at: '2025-01-01 10:00:00',
    updated_at: '2025-01-01 10:05:00',
    summary: JSON.stringify({
      summary: {
        subdomains: 12,
        resolved_hosts: 8,
        alive_urls: 4,
        open_ports: 2,
        crawl_urls: 31,
        js_urls: 3,
        tls_metadata: 4,
        api_candidates: 5,
        header_findings: 1,
        nuclei_findings: 2,
      },
    }),
  };
  const stages = Array.from({ length: 16 }, (_, index) => ({
    phase: index + 1,
    name: `Stage ${index + 1}`,
    status: index === 10 ? 'skipped' : 'completed',
    message: `Stage ${index + 1} completed with useful inventory details.`,
  }));
  stages[10].name = 'Active injection checks (disabled)';

  const pdf = await createScanReportPdf(scan, stages, [
    'https://www.example.com/',
    'https://api.example.com/status',
  ]);

  assert.ok(pdf.subarray(0, 5).equals(Buffer.from('%PDF-')));
  assert.ok(pdf.includes(Buffer.from('%%EOF')));
  assert.match(pdf.toString('latin1'), /\/Type \/Pages/);
  assert.match(pdf.toString('latin1'), /\/Count [2-9]/);
});

test('creates a report when summary JSON is malformed', async () => {
  const pdf = await createScanReportPdf(
    { id: 7, target: 'example.test', status: 'failed', summary: '{invalid' },
    [],
  );
  assert.ok(pdf.subarray(0, 5).equals(Buffer.from('%PDF-')));
});
