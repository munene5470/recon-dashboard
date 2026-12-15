import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));

function installMock(binDir, name, contents) {
  const file = path.join(binDir, name);
  fs.writeFileSync(file, `#!/usr/bin/env bash\nset -Eeuo pipefail\n${contents}\n`);
  fs.chmodSync(file, 0o755);
}

test('only DNS-resolved, HTTP-live Wayback discoveries proceed to later stages', (context) => {
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'recon-live-gate-'));
  context.after(() => fs.rmSync(tempDir, { recursive: true, force: true }));
  const binDir = path.join(tempDir, 'bin');
  const outputDir = path.join(tempDir, 'output');
  const logDir = path.join(tempDir, 'mock-log');
  fs.mkdirSync(binDir);
  fs.mkdirSync(logDir);

  installMock(binDir, 'curl', 'exit 1');
  installMock(binDir, 'jq', `node -e 'for (const line of require("fs").readFileSync(process.argv[1], "utf8").split(/\\r?\\n/)) { if (!line) continue; const item = JSON.parse(line); console.log(item.url || item.input || ""); }' "$3"`);
  installMock(binDir, 'subfinder', 'printf "%s\\n" "passive.example.invalid"');
  installMock(binDir, 'gau', 'printf "%s\\n" "https://live.example.invalid/archive" "https://dns-only.example.invalid/old" "https://outside.invalid/archive"');
  installMock(binDir, 'waybackurls', 'cat >/dev/null; printf "%s\\n" "https://live.example.invalid/older/path"');
  installMock(binDir, 'dnsx', `
while [[ $# -gt 0 ]]; do
  case "$1" in
    -l) input="$2"; shift 2 ;;
    -o) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
grep -Fx "live.example.invalid" "$input" > "$output" || :`);
  installMock(binDir, 'httpx', `
while [[ $# -gt 0 ]]; do
  case "$1" in
    -l) input="$2"; shift 2 ;;
    -o) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cp "$input" "$MOCK_LOG/httpx-input.txt"
while IFS= read -r host; do
  [[ -n "$host" ]] || continue
  printf '{"url":"https://%s/","tls":{"version":"TLS 1.3"},"response_header":"content-type: text/html\\\\r\\\\n"}\\n' "$host" >> "$output"
done < "$input"`);
  installMock(binDir, 'nmap', `
while [[ $# -gt 0 ]]; do
  case "$1" in
    -iL) cat "$2" >> "$MOCK_LOG/nmap-input.txt"; shift 2 ;;
    -oA) prefix="$2"; shift 2 ;;
    -oN) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ -n "\${prefix:-}" ]]; then
  : > "\${prefix}.nmap"
  : > "\${prefix}.xml"
  : > "\${prefix}.gnmap"
fi
if [[ -n "\${output:-}" ]]; then : > "$output"; fi`);
  installMock(binDir, 'katana', `
while [[ $# -gt 0 ]]; do
  case "$1" in
    -u) url="$2"; shift 2 ;;
    -o) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf "%s\\n" "$url" >> "$MOCK_LOG/katana-input.txt"
printf "%s\\n" "$url" > "$output"`);
  installMock(binDir, 'nuclei', `
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) output="$2"; shift 2 ;;
    *) shift ;;
  esac
done
: > "$output"`);

  const env = {
    ...process.env,
    PATH: `${binDir}:${process.env.PATH}`,
    MOCK_LOG: logDir,
    RUN_NMAP_VULN: 'false',
  };
  const result = spawnSync('bash', [
    path.join(scriptDir, 'recon-runner.sh'),
    'example.invalid',
    '--out',
    outputDir,
  ], { encoding: 'utf8', env, timeout: 30_000 });

  assert.equal(result.status, 0, `${result.stderr}\n${result.stdout}`);
  assert.deepEqual(fs.readFileSync(path.join(logDir, 'httpx-input.txt'), 'utf8').trim().split('\n'), ['live.example.invalid']);
  assert.deepEqual(fs.readFileSync(path.join(logDir, 'nmap-input.txt'), 'utf8').trim().split('\n'), ['live.example.invalid', 'live.example.invalid']);
  assert.deepEqual(fs.readFileSync(path.join(logDir, 'katana-input.txt'), 'utf8').trim().split('\n'), ['https://live.example.invalid/']);

  const candidates = fs.readFileSync(path.join(outputDir, 'subs', 'all.txt'), 'utf8');
  assert.match(candidates, /live\.example\.invalid/);
  assert.match(candidates, /dns-only\.example\.invalid/);
  assert.doesNotMatch(candidates, /outside\.invalid/);
  assert.match(fs.readFileSync(path.join(outputDir, 'subs', 'raw', 'gau.urls'), 'utf8'), /\/archive/);
  const liveUrls = fs.readFileSync(path.join(outputDir, 'report', 'live-urls.txt'), 'utf8');
  assert.match(liveUrls, /https:\/\/live\.example\.invalid\//);
  assert.doesNotMatch(liveUrls, /dns-only\.example\.invalid/);
  const report = fs.readFileSync(path.join(outputDir, 'report', 'report.md'), 'utf8');
  assert.match(report, /Live HTTP URLs confirmed by httpx/);
  assert.match(report, /https:\/\/live\.example\.invalid\//);
  assert.match(fs.readFileSync(path.join(outputDir, 'findings', 'findings.json'), 'utf8'), /completed_with_warnings/);
});
