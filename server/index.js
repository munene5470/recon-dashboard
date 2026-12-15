import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import sqlite3 from 'sqlite3';
import express from 'express';
import cors from 'cors';
import { spawn } from 'child_process';
import { ScanManager } from './scanManager.js';
import { createScanReportPdf } from './reportPdf.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');
const DATA_DIR = path.join(ROOT_DIR, 'data');
const OUTPUT_ROOT = path.resolve(ROOT_DIR, 'recon-output');
const DB_PATH = path.join(DATA_DIR, 'recon.db');
const PORT = Number(process.env.PORT || 4000);
const RECON_DRY_RUN = process.env.RECON_DRY_RUN === 'true';
const MAX_CONCURRENT_SCANS = Number(process.env.MAX_CONCURRENT_SCANS || 1);
const SCAN_TIMEOUT_MS = Number(process.env.SCAN_TIMEOUT_MS || 45 * 60 * 1000);
if (!Number.isInteger(MAX_CONCURRENT_SCANS) || MAX_CONCURRENT_SCANS < 1 || MAX_CONCURRENT_SCANS > 4) {
  throw new Error('MAX_CONCURRENT_SCANS must be an integer from 1 to 4.');
}
if (!Number.isInteger(SCAN_TIMEOUT_MS) || SCAN_TIMEOUT_MS < 60_000 || SCAN_TIMEOUT_MS > 24 * 60 * 60 * 1000) {
  throw new Error('SCAN_TIMEOUT_MS must be an integer from 60000 to 86400000.');
}
const app = express();

const STAGES = [
  ['01-subdomains', 'Passive subdomain enumeration', 'HIGH'], ['02-dns', 'DNS resolution', 'HIGH'],
  ['03-alive', 'Live HTTP service discovery', 'HIGH'], ['04-ports', 'Bounded port and service inventory', 'HIGH'],
  ['05-crawl', 'Bounded URL discovery', 'HIGH'], ['06-params', 'Parameter inventory', 'MEDIUM'],
  ['07-tech', 'JavaScript asset inventory', 'MEDIUM'], ['08-tls', 'TLS metadata inventory', 'LOW'],
  ['09-api', 'API and GraphQL URL inventory', 'LOW'], ['10-misconfig', 'HTTP security-header observations', 'LOW'],
  ['11-injection', 'Active injection checks (disabled)', 'LOW'], ['12-access-control', 'Access-control checks (disabled)', 'LOW'],
  ['13-takeover', 'Takeover checks (disabled)', 'LOW'], ['14-secrets', 'Secret checks (disabled)', 'LOW'],
  ['15-nuclei', 'Limited exposure and misconfiguration templates', 'MEDIUM'], ['16-report', 'Report aggregation', 'HIGH'],
];

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(OUTPUT_ROOT, { recursive: true });
const db = new sqlite3.Database(DB_PATH);

app.use(cors());
app.use(express.json({ limit: '2mb' }));
const cleanTarget = (value) => String(value || '').trim().replace(/^https?:\/\//i, '').replace(/\/$/, '');
const validTarget = (value) => /^[a-zA-Z0-9.-]+$/.test(value) && value.length <= 253 && !value.startsWith('.') && !value.endsWith('.');
const outputName = (scanId, target) => path.join('recon-output', `scan_${scanId}_${target.slice(0, 60)}`);
const absoluteOutput = (scan) => {
  const output = path.resolve(ROOT_DIR, scan.output_dir || '');
  return output.startsWith(`${OUTPUT_ROOT}${path.sep}`) ? output : null;
};
const safeArtifactPath = (scan, artifact) => {
  const root = absoluteOutput(scan);
  if (!root) return null;
  const file = path.resolve(root, artifact || '');
  if (!file.startsWith(`${root}${path.sep}`)) return null;
  try {
    const realRoot = fs.realpathSync(root);
    const realFile = fs.realpathSync(file);
    return realFile.startsWith(`${realRoot}${path.sep}`) ? realFile : null;
  } catch {
    return null;
  }
};

function updateScan(id, fields) { const keys = Object.keys(fields); if (!keys.length) return; db.run(`UPDATE scans SET ${keys.map((key) => `${key} = ?`).join(', ')}, updated_at = ? WHERE id = ?`, [...keys.map((key) => fields[key]), new Date().toISOString(), id]); }
function updateStage(scanId, key, fields) { const keys = Object.keys(fields); if (!keys.length) return; db.run(`UPDATE scan_stages SET ${keys.map((field) => `${field} = ?`).join(', ')} WHERE scan_id = ? AND stage_key = ?`, [...keys.map((field) => fields[field]), scanId, key]); }
function createStages(scanId) { const statement = db.prepare('INSERT OR IGNORE INTO scan_stages (scan_id, stage_key, phase, name, priority) VALUES (?, ?, ?, ?, ?)'); STAGES.forEach(([key, name, priority], index) => statement.run(scanId, key, index + 1, name, priority)); statement.finalize(); }
function readJsonIfExists(filePath) { if (!fs.existsSync(filePath)) return '{}'; try { return fs.readFileSync(filePath, 'utf8'); } catch { return '{}'; } }

function signalProcess(proc, signal) {
  if (process.platform !== 'win32' && proc.pid) {
    try {
      process.kill(-proc.pid, signal);
    } catch (error) {
      if (error.code !== 'ESRCH') throw error;
    }
    return;
  }
  proc.kill(signal);
}

function startScan(scan) {
  const runner = path.join(ROOT_DIR, 'scripts', RECON_DRY_RUN ? 'dry-run-runner.mjs' : 'recon-runner.sh');
  const configuredOutput = absoluteOutput(scan);
  let output;
  try {
    if (!configuredOutput) throw new Error('Output directory is outside recon-output.');
    fs.mkdirSync(configuredOutput, { recursive: true });
    const realRoot = fs.realpathSync(OUTPUT_ROOT);
    output = fs.realpathSync(configuredOutput);
    if (!output.startsWith(`${realRoot}${path.sep}`)) throw new Error('Output directory resolves outside recon-output.');
  } catch (error) {
    const message = `Refusing to start scan: ${error.message}`;
    updateScan(scan.id, { status: 'failed', log: message });
    return { promise: Promise.resolve({ status: 'failed' }), cancel() {} };
  }
  if (!fs.existsSync(runner)) {
    const message = `Missing runner: ${runner}`;
    updateScan(scan.id, { status: 'failed', log: message });
    return { promise: Promise.resolve({ status: 'failed' }), cancel() {} };
  }

  let logBuffer = '';
  const stageStatuses = new Map();
  let pendingStdoutLine = '';
  let proc;
  let settled = false;
  let cancelRequested = false;
  let timedOut = false;
  let timeoutTimer;
  let killTimer;

  const promise = new Promise((resolve) => {
    updateScan(scan.id, { status: 'running', log: `Starting staged scan for ${scan.target}` });
    const finish = (code, errorMessage = '') => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutTimer);
      clearTimeout(killTimer);
      if (errorMessage) logBuffer = `${logBuffer}\n${errorMessage}`.slice(-30000);

      const failedStage = [...stageStatuses.values()].includes('failed');
      const warningStage = ['failed', 'skipped'].some((status) => [...stageStatuses.values()].includes(status));
      let isSimulation = false;
      try {
        isSimulation = JSON.parse(readJsonIfExists(path.join(output, 'findings', 'findings.json'))).mode === 'offline-simulation';
      } catch {
        isSimulation = false;
      }
      const status = timedOut ? 'timed_out'
        : cancelRequested ? 'cancelled'
          : code !== 0 ? 'failed'
            : isSimulation ? 'simulated'
              : warningStage ? 'completed_with_warnings' : 'completed';
      if (status !== 'completed') {
        db.run("UPDATE scan_stages SET status = 'failed', message = ?, completed_at = ? WHERE scan_id = ? AND status = 'running'", [
          status === 'timed_out' ? 'Scan timed out.' : status === 'cancelled' ? 'Scan cancelled.' : 'Runner exited before this stage completed.',
          new Date().toISOString(),
          scan.id,
        ]);
      }
      if (status === 'failed' && !failedStage) {
        logBuffer = `${logBuffer}\nRunner exited with code ${code}`.slice(-30000);
      }
      const summary = readJsonIfExists(path.join(output, 'findings', 'findings.json'));
      updateScan(scan.id, { status, summary, log: logBuffer });
      resolve({ status });
    };

    try {
      const command = RECON_DRY_RUN ? process.execPath : 'bash';
      const args = RECON_DRY_RUN
        ? [runner, scan.target, output]
        : [runner, scan.target, '--out', output];
      proc = spawn(command, args, {
        cwd: ROOT_DIR,
        detached: process.platform !== 'win32',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (error) {
      finish(1, error.message);
      return;
    }

    const processLine = (line) => {
      if (!line.startsWith('STAGE_EVENT|')) return;
      const [, key, status, ...messageParts] = line.split('|');
      if (!['running', 'completed', 'failed', 'skipped', 'simulated'].includes(status)) return;
      const message = messageParts.join('|');
      stageStatuses.set(key, status);
      const payload = { status, message };
      if (status === 'running') payload.started_at = new Date().toISOString();
      if (['completed', 'failed', 'skipped', 'simulated'].includes(status)) payload.completed_at = new Date().toISOString();
      updateStage(scan.id, key, payload);
    };
    const handleStream = (chunk) => {
      const text = String(chunk);
      logBuffer = `${logBuffer}${text}`.slice(-30000);
      updateScan(scan.id, { log: logBuffer });
    };

    proc.stdout.on('data', (chunk) => {
      const text = String(chunk);
      handleStream(chunk);
      pendingStdoutLine += text;
      const lines = pendingStdoutLine.split(/\r?\n/);
      pendingStdoutLine = lines.pop() || '';
      lines.forEach(processLine);
    });
    proc.stderr.on('data', handleStream);
    proc.on('error', (error) => finish(1, error.message));
    proc.on('close', (code) => {
      if (pendingStdoutLine) processLine(pendingStdoutLine);
      finish(code ?? 1);
    });

    timeoutTimer = setTimeout(() => {
      timedOut = true;
      signalProcess(proc, 'SIGTERM');
      killTimer = setTimeout(() => signalProcess(proc, 'SIGKILL'), 5000);
      killTimer.unref();
    }, SCAN_TIMEOUT_MS);
    timeoutTimer.unref();
  });

  return {
    promise,
    cancel() {
      if (settled || cancelRequested) return;
      cancelRequested = true;
      signalProcess(proc, 'SIGTERM');
      killTimer = setTimeout(() => signalProcess(proc, 'SIGKILL'), 5000);
      killTimer.unref();
    },
  };
}

function findFiles(dir, prefix = '') {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.isSymbolicLink()) return [];
    const relative = path.join(prefix, entry.name);
    return entry.isDirectory()
      ? findFiles(path.join(dir, entry.name), relative)
      : [{ path: relative.replaceAll(path.sep, '/'), size: fs.statSync(path.join(dir, entry.name)).size }];
  });
}

const scanManager = new ScanManager({
  concurrency: MAX_CONCURRENT_SCANS,
  run: startScan,
  onFinished(scan, result) {
    if (result.status === 'failed' && result.error) {
      updateScan(scan.id, { status: 'failed', log: result.error });
    }
  },
});

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', output_dir TEXT, aggressive INTEGER NOT NULL DEFAULT 0, scope_file TEXT, resume_dir TEXT, diff_dir TEXT, log TEXT DEFAULT '', summary TEXT DEFAULT '{}', created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  db.run(`CREATE TABLE IF NOT EXISTS scan_stages (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL, stage_key TEXT NOT NULL, phase INTEGER NOT NULL, name TEXT NOT NULL, priority TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'queued', message TEXT DEFAULT '', input_files TEXT DEFAULT '[]', output_files TEXT DEFAULT '[]', started_at DATETIME, completed_at DATETIME, exit_code INTEGER, FOREIGN KEY(scan_id) REFERENCES scans(id), UNIQUE(scan_id, stage_key))`);
  db.run("UPDATE scans SET status = 'failed', log = COALESCE(log, '') || char(10) || 'Interrupted by server restart; start a new scan to retry.', updated_at = CURRENT_TIMESTAMP WHERE status = 'running'");
  db.run("UPDATE scan_stages SET status = 'failed', message = 'Interrupted by server restart.', completed_at = CURRENT_TIMESTAMP WHERE status = 'running'");
  db.all("SELECT * FROM scans WHERE status = 'queued' ORDER BY created_at, id", [], (error, rows) => {
    if (error) {
      console.error(`Unable to restore queued scans: ${error.message}`);
      return;
    }
    rows.forEach((scan) => {
      createStages(scan.id);
      scanManager.enqueue(scan);
    });
  });
});

app.get('/api/health', (_, res) => res.json({ ok: true, service: 'elite-recon-dashboard' }));
app.get('/api/scans', (_, res) => db.all('SELECT * FROM scans ORDER BY created_at DESC', [], (error, rows) => error ? res.status(500).json({ error: error.message }) : res.json({ scans: rows })));
app.get('/api/scans/:id', (req, res) => db.get('SELECT * FROM scans WHERE id = ?', [req.params.id], (error, scan) => { if (error) return res.status(500).json({ error: error.message }); if (!scan) return res.status(404).json({ error: 'Scan not found' }); db.all('SELECT * FROM scan_stages WHERE scan_id = ? ORDER BY phase', [req.params.id], (stageError, stages) => stageError ? res.status(500).json({ error: stageError.message }) : res.json({ scan, stages })); }));
app.get('/api/scans/:id/report.pdf', (req, res) => db.get('SELECT * FROM scans WHERE id = ?', [req.params.id], (error, scan) => {
  if (error) return res.status(500).json({ error: error.message });
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  if (['queued', 'running'].includes(scan.status)) return res.status(409).json({ error: 'The PDF report is available after the scan finishes.' });
  if (!absoluteOutput(scan)) return res.status(400).json({ error: 'Invalid scan output directory.' });
  db.all('SELECT * FROM scan_stages WHERE scan_id = ? ORDER BY phase', [scan.id], async (stageError, stages) => {
    if (stageError) return res.status(500).json({ error: stageError.message });
    try {
      const liveUrlsPath = safeArtifactPath(scan, 'alive/alive.txt');
      const liveUrls = liveUrlsPath && fs.existsSync(liveUrlsPath)
        ? fs.readFileSync(liveUrlsPath, 'utf8').split(/\r?\n/).filter(Boolean)
        : [];
      const pdf = await createScanReportPdf(scan, stages, liveUrls);
      const filename = `recon-report-${String(scan.target).replace(/[^a-zA-Z0-9.-]/g, '-')}-${scan.id}.pdf`;
      res.set({ 'Content-Type': 'application/pdf', 'Content-Disposition': `attachment; filename="${filename}"` }).send(pdf);
    } catch (pdfError) {
      console.error(`Unable to generate report for scan ${scan.id}: ${pdfError.message}`);
      if (!res.headersSent) res.status(500).json({ error: 'Unable to generate the PDF report.' });
    }
  });
}));
app.get('/api/scans/:id/artifacts', (req, res) => db.get('SELECT * FROM scans WHERE id = ?', [req.params.id], (error, scan) => { if (error) return res.status(500).json({ error: error.message }); if (!scan) return res.status(404).json({ error: 'Scan not found' }); const output = absoluteOutput(scan); if (!output) return res.status(400).json({ error: 'Invalid scan output directory.' }); res.json({ artifacts: findFiles(output) }); }));
app.get('/api/scans/:id/artifacts/*', (req, res) => db.get('SELECT * FROM scans WHERE id = ?', [req.params.id], (error, scan) => { if (error) return res.status(500).json({ error: error.message }); if (!scan) return res.status(404).json({ error: 'Scan not found' }); const file = safeArtifactPath(scan, req.params[0]); if (!file || !fs.existsSync(file) || !fs.statSync(file).isFile()) return res.status(404).json({ error: 'Artifact not found' }); const stat = fs.statSync(file); if (stat.size > 2 * 1024 * 1024) return res.status(413).json({ error: 'Artifact is too large to display' }); res.type(path.extname(file) === '.json' ? 'application/json' : 'text/plain').send(fs.readFileSync(file, 'utf8')); }));
app.post('/api/scans/:id/cancel', (req, res) => db.get('SELECT * FROM scans WHERE id = ?', [req.params.id], (error, scan) => {
  if (error) return res.status(500).json({ error: error.message });
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  if (!['queued', 'running'].includes(scan.status)) return res.status(409).json({ error: `Cannot cancel a ${scan.status} scan.` });
  const result = scanManager.cancel(scan.id);
  if (result === 'queued') {
    db.run("UPDATE scan_stages SET status = 'skipped', message = 'Cancelled before execution.', completed_at = CURRENT_TIMESTAMP WHERE scan_id = ? AND status = 'queued'", [scan.id]);
    updateScan(scan.id, { status: 'cancelled', log: `${scan.log || ''}\nCancelled before execution.` });
    return res.json({ status: 'cancelled' });
  }
  if (result === 'running') return res.status(202).json({ status: 'cancelling' });
  return res.status(409).json({ error: 'Scan is no longer queued or running.' });
}));

app.delete('/api/scans/:id', (req, res) => db.get('SELECT * FROM scans WHERE id = ?', [req.params.id], (error, scan) => {
  if (error) return res.status(500).json({ error: error.message });
  if (!scan) return res.status(404).json({ error: 'Scan not found' });
  if (['queued', 'running'].includes(scan.status)) return res.status(409).json({ error: 'Cancel the scan before deleting it.' });
  const output = absoluteOutput(scan);
  if (!output) return res.status(400).json({ error: 'Invalid scan output directory.' });
  fs.rm(output, { recursive: true, force: true }, (removeError) => {
    if (removeError) return res.status(500).json({ error: removeError.message });
    db.run('DELETE FROM scan_stages WHERE scan_id = ?', [scan.id], (stageError) => {
      if (stageError) return res.status(500).json({ error: stageError.message });
      db.run('DELETE FROM scans WHERE id = ?', [scan.id], (deleteError) => {
        if (deleteError) return res.status(500).json({ error: deleteError.message });
        res.json({ deleted: scan.id });
      });
    });
  });
}));

app.post('/api/scans', (req, res) => {
  const { target } = req.body || {}; const cleaned = cleanTarget(target);
  if (!validTarget(cleaned)) return res.status(400).json({ error: 'Enter a valid domain such as example.com.' });
  const queuedLog = `Queued staged scan for ${cleaned}`;
  db.run('INSERT INTO scans (target, status, log, summary) VALUES (?, ?, ?, "{}")', [cleaned, 'queued', queuedLog], function (error) {
    if (error) return res.status(500).json({ error: error.message });
    const scan = { id: this.lastID, target: cleaned, status: 'queued', output_dir: outputName(this.lastID, cleaned), log: queuedLog };
    db.run('UPDATE scans SET output_dir = ? WHERE id = ?', [scan.output_dir, scan.id], (updateError) => {
      if (updateError) return res.status(500).json({ error: updateError.message });
      createStages(scan.id);
      scanManager.enqueue(scan);
      res.status(201).json({ scan });
    });
  });
});

if (fs.existsSync(path.join(ROOT_DIR, 'dist'))) { app.use(express.static(path.join(ROOT_DIR, 'dist'))); app.get('*', (req, res, next) => req.path.startsWith('/api') ? next() : res.sendFile(path.join(ROOT_DIR, 'dist', 'index.html'))); }
app.listen(PORT, () => console.log(`Recon dashboard API running on http://localhost:${PORT}`));
export default app;
