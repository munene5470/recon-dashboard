# Recon Dashboard

React/Vite dashboard and Node/Express API for running bounded inventory scans against domains you are authorized to assess. Scan records and stage progress are stored in SQLite; generated artifacts are written beneath `recon-output/`.

## Requirements

- Node.js 20+
- Bash and common command-line utilities
- Optional scanners such as Subfinder, Assetfinder, dnsx, httpx, Nmap, Katana, and Nuclei for the corresponding inventory stages

When using Docker, the image installs scanner tools. The local runner reports unavailable tools rather than treating fallback data as verified results.

## Local development

```bash
npm ci
npm run build
npm test
npm run dev
```

The API listens on port `4000` by default. Keep the service on a trusted local network. The dashboard API is not configured for public exposure.

## Docker

```bash
docker compose build
docker compose up
```

Docker Compose binds the dashboard to `127.0.0.1:4000` and persists the SQLite database and scan outputs in local `data/` and `recon-output/` directories.

## Scan controls

- Jobs are queued and run one at a time by default. `MAX_CONCURRENT_SCANS` can be set from `1` to `4`.
- Per-scan timeout is 45 minutes by default; configure `SCAN_TIMEOUT_MS` (60 seconds to 24 hours).
- Set `RECON_DRY_RUN=true` to make dashboard-submitted jobs use the offline synthetic runner instead of contacting targets. The UI and reports label these jobs `simulated`.
- Queued jobs survive server restarts. A scan that was running during restart is marked failed as interrupted.
- Cancel queued or running work from the dashboard. Running process groups are terminated with a grace period.
- A scan with skipped or failed phases is marked `completed_with_warnings`.
- After a scan reaches a terminal state, use **Download PDF** in its scan details to generate a formatted report with coverage metrics, confirmed live HTTP URLs, stage outcomes, and scope limitations. The report stage also exposes the complete URL list as `report/live-urls.txt`.

## Coverage and limitations

Current coverage is passive subdomain collection (including Gau/Wayback URL sources) plus bounded DNS, HTTP, port/service, crawl, parameter, and JavaScript asset inventory. Archived URLs only contribute scope-filtered candidate hostnames; candidates must resolve and respond to HTTP before they can feed later stages. Nmap uses only HTTP-live hosts, with no DNS-only fallback. TLS metadata, API/GraphQL endpoint candidates, and security-header observations are derived from collected responses and artifacts. An optional, restricted Nuclei pass may run when installed. Injection, access-control, takeover, and secrets checks remain disabled; `RECON_DRY_RUN=true` simulates their dashboard/report path with zero checks and zero findings. Run `npm run dry-run` to test offline behavior, including the host-liveness gate. See [the staged pipeline notes](docs/staged-pipeline.md).

Do not use the project against systems without permission. The current in-process queue is for a single server instance and is not a distributed job queue.
