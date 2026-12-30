# LogSift — Structured Log Filter & Query Playground

A zero-dependency Cloudflare Worker utility for testing structured JSON and `key=value` log queries, regex capture extractors, and live p50/p95 latency aggregations.

## Features
- **Multi-format parsing**: Automatically parses JSON Lines (NDJSON), `key=value` logs, and plain text.
- **Query language**: Supports `field=val`, `field!=val`, `field>=num`, `field<=num`, `field>num`, `field<num`, `field~regex`, and `-exclude` terms.
- **Regex extractor**: Extract named (`(?<name>...)`) or numbered capture groups from matched lines.
- **Live telemetry**: Computes level distributions (`ERROR`, `WARN`, `INFO`, `DEBUG`) and `min` / `p50` / `p95` / `max` latency stats.

## Endpoints
- `GET /` — Interactive dark/light web playground
- `GET /health` — Health check (`{"ok":true}`)
- `POST /api/query` — Evaluates filter expressions and regex extractors against raw log payloads