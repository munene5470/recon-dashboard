import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SECURITY_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
];
const API_ROOT_PATH = /\/(?:api|graphql|graphiql|openapi(?:\.json)?|swagger(?:\.json)?)(?=\/|[?#]|$)/i;

function readLines(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split(/\r?\n/).filter(Boolean);
}

function parseHeaders(observation) {
  const raw = observation.response_header ?? observation.headers ?? observation.header;
  if (!raw) return {};
  if (typeof raw === 'object' && !Array.isArray(raw)) {
    return Object.fromEntries(Object.entries(raw).map(([key, value]) => [key.toLowerCase(), String(value)]));
  }
  if (typeof raw !== 'string') return {};
  return Object.fromEntries(raw.split(/\r?\n/)
    .map((line) => line.match(/^([^:]+):\s*(.*)$/))
    .filter(Boolean)
    .map(([, key, value]) => [key.toLowerCase(), value]));
}

function collectApiCandidates(outputDir) {
  const candidates = new Set();
  for (const value of readLines(path.join(outputDir, 'crawl', 'all_urls.txt'))) {
    try {
      const url = new URL(value);
      if (API_ROOT_PATH.test(url.pathname)) {
        candidates.add(url.href);
      }
    } catch {
      continue;
    }
  }

  const jsDirectory = path.join(outputDir, 'js', 'downloads');
  if (fs.existsSync(jsDirectory)) {
    for (const entry of fs.readdirSync(jsDirectory, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith('.js')) continue;
      const content = fs.readFileSync(path.join(jsDirectory, entry.name), 'utf8');
      const matches = content.matchAll(/["'`]\s*(\/(?:api|graphql|graphiql|openapi(?:\.json)?|swagger(?:\.json)?)(?:\/[^"'`\s?#]*)?(?:[?#][^"'`\s]*)?)["'`]/gi);
      for (const [, endpoint] of matches) candidates.add(endpoint);
    }
  }
  return [...candidates].sort();
}

export function analyzeInventory(outputDir, phase = 'all') {
  const httpxFile = path.join(outputDir, 'alive', 'httpx.jsonl');
  const observations = readLines(httpxFile).flatMap((line) => {
    try { return [JSON.parse(line)]; } catch { return []; }
  });
  const artifacts = {};

  if (phase === 'all' || phase === 'tls') {
    const tlsObservations = observations
      .filter((item) => item.tls && (item.url || item.input))
      .map((item) => ({ url: item.url || item.input, tls: item.tls }));
    const tlsDir = path.join(outputDir, 'tls');
    fs.mkdirSync(tlsDir, { recursive: true });
    fs.writeFileSync(path.join(tlsDir, 'observations.jsonl'), tlsObservations.map((item) => JSON.stringify(item)).join('\n') + (tlsObservations.length ? '\n' : ''));
    const summary = { https_observations: observations.filter((item) => String(item.url || item.input || '').startsWith('https://')).length, tls_metadata_records: tlsObservations.length };
    fs.writeFileSync(path.join(tlsDir, 'summary.json'), `${JSON.stringify(summary)}\n`);
    artifacts.tls = summary;
  }

  if (phase === 'all' || phase === 'api') {
    const endpoints = collectApiCandidates(outputDir);
    const apiDir = path.join(outputDir, 'api');
    fs.mkdirSync(apiDir, { recursive: true });
    fs.writeFileSync(path.join(apiDir, 'endpoints.txt'), endpoints.join('\n') + (endpoints.length ? '\n' : ''));
    const summary = { endpoint_candidates: endpoints.length, source: 'crawl URLs and locally collected JavaScript' };
    fs.writeFileSync(path.join(apiDir, 'summary.json'), `${JSON.stringify(summary)}\n`);
    artifacts.api = summary;
  }

  if (phase === 'all' || phase === 'misconfig') {
    const findings = observations.flatMap((item) => {
      const headers = parseHeaders(item);
      if (Object.keys(headers).length === 0) return [];
      const url = item.url || item.input || '';
      const missingHeaders = SECURITY_HEADERS.filter((header) => !(header in headers));
      return missingHeaders.length ? [{ url, type: 'missing_security_headers', missing_headers: missingHeaders }] : [];
    });
    const misconfigDir = path.join(outputDir, 'misconfig');
    fs.mkdirSync(misconfigDir, { recursive: true });
    fs.writeFileSync(path.join(misconfigDir, 'findings.json'), `${JSON.stringify({ findings, assessed_responses: observations.filter((item) => Object.keys(parseHeaders(item)).length > 0).length })}\n`);
    artifacts.misconfig = { findings: findings.length };
  }

  return artifacts;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const [, , outputDir, phase = 'all'] = process.argv;
  if (!outputDir || !['all', 'tls', 'api', 'misconfig'].includes(phase)) {
    console.error('Usage: node analyze-inventory.mjs <scan-output-directory> [all|tls|api|misconfig]');
    process.exitCode = 2;
  } else {
    try {
      console.log(JSON.stringify(analyzeInventory(outputDir, phase)));
    } catch (error) {
      console.error(`Inventory analysis failed: ${error.message}`);
      process.exitCode = 1;
    }
  }
}
