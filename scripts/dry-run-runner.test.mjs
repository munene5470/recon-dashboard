import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));

test('offline runner emits synthetic phase events and zero-check fixture artifacts', (context) => {
  const outputDir = fs.mkdtempSync(path.join(os.tmpdir(), 'recon-dry-run-'));
  context.after(() => fs.rmSync(outputDir, { recursive: true, force: true }));

  const result = spawnSync(process.execPath, [
    path.join(scriptDir, 'dry-run-runner.mjs'),
    'demo.example.invalid',
    outputDir,
  ], { encoding: 'utf8' });

  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /STAGE_EVENT\|11-injection\|simulated/);
  assert.match(result.stdout, /STAGE_EVENT\|12-access-control\|simulated/);
  assert.match(result.stdout, /STAGE_EVENT\|13-takeover\|simulated/);
  assert.match(result.stdout, /STAGE_EVENT\|14-secrets\|simulated/);
  assert.match(result.stdout, /STAGE_EVENT\|15-nuclei\|skipped/);

  const summary = JSON.parse(fs.readFileSync(path.join(outputDir, 'findings', 'findings.json'), 'utf8'));
  assert.equal(summary.mode, 'offline-simulation');
  assert.equal(summary.summary.simulated_security_checks, 0);

  const simulatedPhases = JSON.parse(fs.readFileSync(path.join(outputDir, 'findings', 'simulation-phases.json'), 'utf8'));
  assert.equal(simulatedPhases.phases.length, 4);
  assert.ok(simulatedPhases.phases.every((phase) => phase.checks_performed === 0 && phase.findings.length === 0));
  assert.match(fs.readFileSync(path.join(outputDir, 'report', 'report.md'), 'utf8'), /No network requests or security checks were performed/);
});
