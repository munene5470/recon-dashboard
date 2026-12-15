import fs from 'node:fs';
import path from 'node:path';
import { analyzeInventory } from './analyze-inventory.mjs';

const [target, outputDir] = process.argv.slice(2);
if (!target || !outputDir || !/^[A-Za-z0-9.-]{1,253}$/.test(target)) {
  console.error('Usage: node dry-run-runner.mjs <domain> <output-directory>');
  process.exit(2);
}

const phases = [
  ['01-subdomains', 'Synthetic subdomain phase'],
  ['02-dns', 'Synthetic DNS phase'],
  ['03-alive', 'Synthetic HTTP phase'],
  ['04-ports', 'Synthetic port inventory phase'],
  ['05-crawl', 'Synthetic crawl phase'],
  ['06-params', 'Synthetic parameter phase'],
  ['07-tech', 'Synthetic JavaScript inventory phase'],
  ['08-tls', 'Synthetic TLS metadata phase'],
  ['09-api', 'Synthetic API inventory phase'],
  ['10-misconfig', 'Synthetic response-header phase'],
  ['11-injection', 'Injection phase simulation only; no checks performed'],
  ['12-access-control', 'Access-control phase simulation only; no checks performed'],
  ['13-takeover', 'Takeover phase simulation only; no checks performed'],
  ['14-secrets', 'Secrets phase simulation only; no checks performed'],
  ['16-report', 'Synthetic report phase'],
];

const directories = [
  'subs/raw', 'dns', 'alive', 'ports', 'crawl', 'params', 'tech', 'tls',
  'api', 'misconfig', 'vulns', 'js/downloads', 'findings', 'report', 'simulation',
];
for (const directory of directories) {
  fs.mkdirSync(path.join(outputDir, directory), { recursive: true });
}

function write(relativePath, contents) {
  fs.writeFileSync(path.join(outputDir, relativePath), contents);
}

function emit(stage, status, message) {
  console.log(`STAGE_EVENT|${stage}|${status}|${message}`);
}

for (const [stage, description] of phases.slice(0, 7)) {
  emit(stage, 'running', description);
  emit(stage, 'simulated', 'Synthetic fixture only; no network request or scan performed.');
}

write('subs/all.txt', 'demo.example.invalid\napi.example.invalid\n');
write('dns/resolved.txt', 'demo.example.invalid\napi.example.invalid\n');
write('alive/alive.txt', 'https://demo.example.invalid/\n');
write('alive/httpx.jsonl', `${JSON.stringify({
  url: 'https://demo.example.invalid/',
  tls: { version: 'SIMULATED TLS 1.3', subject_cn: 'demo.example.invalid' },
  response_header: 'content-type: text/html\r\n',
})}\n`);
write('ports/summary.json', '{"simulation_only":true,"hosts":2,"open_ports":0}\n');
write('crawl/all_urls.txt', [
  'https://demo.example.invalid/',
  'https://demo.example.invalid/api/v1/status',
].join('\n') + '\n');
write('params/params.txt', 'id=SIMULATED\n');
write('tech/summary.json', '{"simulation_only":true,"js_urls":1}\n');
write('js/downloads/synthetic.js', 'const endpoint = "/graphql";\n');

for (const [stage, description] of phases.slice(7, 10)) {
  emit(stage, 'running', description);
  emit(stage, 'simulated', 'Synthetic fixture only; no network request or check performed.');
}
analyzeInventory(outputDir);

for (const [stage, description] of phases.slice(10, 14)) {
  emit(stage, 'running', description);
  write(`simulation/${stage}.json`, `${JSON.stringify({
    mode: 'offline-simulation',
    stage,
    checks_performed: 0,
    findings: [],
    note: 'This artifact is synthetic and does not represent a target assessment.',
  })}\n`);
  emit(stage, 'simulated', 'Simulation path exercised; no security check was performed.');
}

emit('15-nuclei', 'skipped', 'Nuclei is not run in offline simulation mode.');
emit('16-report', 'running', 'Generating synthetic dry-run report');

const summary = {
  mode: 'offline-simulation',
  pipeline_status: 'simulation',
  target,
  generated: new Date().toISOString(),
  summary: {
    subdomains: 2,
    resolved_hosts: 2,
    alive_urls: 1,
    open_ports: 0,
    crawl_urls: 2,
    js_urls: 1,
    tls_metadata: 1,
    api_candidates: 2,
    header_findings: 1,
    simulated_security_checks: 0,
  },
};
write('findings/findings.json', `${JSON.stringify(summary, null, 2)}\n`);
write('findings/simulation-phases.json', `${JSON.stringify({
  mode: 'offline-simulation',
  phases: phases.slice(10, 14).map(([stage]) => ({
    stage,
    checks_performed: 0,
    findings: [],
  })),
}, null, 2)}\n`);
write('report/report.md', `# Offline Dry Run — Synthetic Data Only

**This is not a scan. No network requests or security checks were performed.**

Requested label: ${target}
Generated: ${summary.generated}
Mode: offline-simulation

## Synthetic inventory

- Hosts: 2
- HTTP URLs: 1
- TLS metadata records: 1 (synthetic)
- API candidates: 2 (synthetic)
- Header observations: 1 (synthetic)

## Simulated security phases

Injection, access-control, takeover, and secrets phase output is fixture-only. Each phase performed zero checks and generated zero findings.

Nuclei was skipped because this mode is offline.
`);
emit('16-report', 'simulated', 'Synthetic dry-run report generated; no scan performed.');
console.log(`OFFLINE_SIMULATION_COMPLETE|${path.join(outputDir, 'findings', 'findings.json')}`);
