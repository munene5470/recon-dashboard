# Architecture

The application has a React dashboard, an Express API, a SQLite job/stage store, and a Bash runner. The browser requests API resources; scanner subprocesses run on the server.

## Components

- `src/App.jsx` — scan submission, job status, stage progress, logs, and artifact viewing.
- `server/index.js` — API routes, SQLite persistence, output-path checks, job lifecycle, and subprocess handling.
- `server/scanManager.js` — bounded in-process queue with cancellation and concurrency control.
- `scripts/recon-runner.sh` — passive and bounded inventory pipeline; reports unavailable stages/tools honestly.
- `data/recon.db` — created automatically at startup.
- `recon-output/` — per-scan logs, intermediate artifacts, JSON summary, and Markdown report.

## Scan lifecycle

1. A validated domain is recorded as `queued`; stage records are created.
2. The in-process queue launches up to `MAX_CONCURRENT_SCANS` runner process groups.
3. `STAGE_EVENT` lines update stage state; stdout/stderr are retained as a bounded log.
4. The runner writes its output under `recon-output/`.
5. Terminal states distinguish successful completion, warnings, failure, cancellation, and timeout.
6. On restart, queued work is restored and formerly running jobs are marked interrupted/failed.

The queue is single-instance only. Use a durable external queue and coordinated workers before horizontal scaling.

## API

- `GET /api/health`
- `GET /api/scans`
- `POST /api/scans`
- `GET /api/scans/:id`
- `GET /api/scans/:id/artifacts`
- `GET /api/scans/:id/artifacts/*`
- `POST /api/scans/:id/cancel`
- `DELETE /api/scans/:id` (terminal scans only)

The API is intended for a trusted private network, not public exposure. Keep generated output local and apply least privilege to the service account.
