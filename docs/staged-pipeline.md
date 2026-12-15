# Staged recon workflow

The dashboard runs bounded inventory jobs and stores their status, logs, and artifacts in SQLite and `recon-output/`.

## Implemented coverage

- Passive subdomain collection from Certificate Transparency, Subfinder, and Assetfinder when available.
- DNS resolution with `dnsx`.
- Live HTTP service discovery with bounded `httpx` settings.
- A limited Nmap port/service inventory.
- Bounded URL crawling with Katana, parameter extraction, and JavaScript URL collection.
- TLS metadata captured by `httpx` and written to `tls/observations.jsonl`.
- API/GraphQL endpoint candidates derived from crawl URLs and already-downloaded JavaScript.
- Basic security-header observations derived from response headers already collected by `httpx`.
- An optional Nuclei pass restricted to exposure, misconfiguration, and technology templates.
- A Markdown report and a JSON summary that identify skipped and failed stages.

The injection, access-control, takeover, and secrets phases remain disabled. The API phase reports URL candidates only; it does not probe candidate paths. Header observations are informational and are not vulnerability validation. A scan with skipped or failed phases ends as `completed_with_warnings`, not `completed`.

For dashboard testing, set `RECON_DRY_RUN=true`. Submitted jobs then use `scripts/dry-run-runner.mjs`, which creates synthetic artifacts, emits simulated stage events for those phases, records zero checks/findings, and makes no network requests. The resulting job is labeled `simulated`; it does not validate scanner behavior or assess the submitted domain. Set the variable back to `false` before ordinary authorized inventory runs.

## Job management

- `MAX_CONCURRENT_SCANS` controls concurrent jobs (default `1`, allowed range `1`–`4`).
- `SCAN_TIMEOUT_MS` controls the per-scan timeout (default 45 minutes; allowed range 60 seconds to 24 hours).
- Queued jobs are restored when the server restarts. Jobs that were running during a restart are marked failed as interrupted; they are not silently reported as successful.
- Cancel a queued or running scan from the dashboard or with `POST /api/scans/:id/cancel`. Running child-process groups receive `SIGTERM` and then `SIGKILL` after a grace period.
- Active scans cannot be deleted. Cancel and wait for a terminal state before deleting their records and output.

## Run locally

```bash
npm install
npm run build
npm test
npm run dev
```

`npm run dry-run` executes the synthetic runner and verifies TLS/API/header analysis without making network requests.

The API listens on port `4000` by default. Keep it bound to a private development or trusted network; the current dashboard API is not intended for public exposure.

## Run with Docker

```bash
docker compose build
docker compose up
```

The compose file persists `data/` and `recon-output/`. Do not publish the service to an untrusted network.

## Still needed

- Recovery/retry of interrupted jobs (currently they are explicitly marked failed).
- A durable queue for multi-instance deployments (the current queue is in-process).
- Integration tests for API lifecycle and clean restart scenarios.
- Deeper passive TLS and API metadata coverage.
- A pinned and reproducible scanner-tool inventory in the container.
