# Architecture

## Components

| Component | Responsibility |
|-----------|----------------|
| `bt-server.js` | Local HTTP server, JSON API, static UI and report generation |
| `bt-collector.ps1` | WinRT BLE discovery and GATT operations |
| `bt-pentest.ps1` | Pentest-mode operations used by the UI |
| `bt-etw.ps1` | ETW helper for Bluetooth tracing |
| `lib/fingerprint.js` | Device classification and findings engine |
| `lib/recon-model.js` | Normalised recon model used by the UI and reports |
| `lib/llm-advisor.js` | Optional Anthropic advisor for structured reports |
| `db/*.json` | OUI, company ID and service UUID lookup tables |
| `test/fingerprint.test.js` | Unit tests for the fingerprint engine |

## Data flow

```text
Browser UI
   │  HTTP/JSON, 127.0.0.1
   ▼
bt-server.js
   │  spawn PowerShell
   ▼
bt-collector.ps1 / bt-pentest.ps1
   │  JSON on stdout
   ▼
recon-model + fingerprint
   │
   ├─► UI
   ├─► Markdown / JSON / CSV report
   └─► optional LLM advisor (structured report only)
```

The server starts the collector and the pentest worker on startup. Runtime
state is written to `data/` and is intentionally excluded from git.

## Security boundaries

- The HTTP server listens on `127.0.0.1` only.
- There is no authentication layer; the tool is designed for a local desktop.
- GATT operations are limited to the capabilities reported by the collector;
  raw TX and sniffing are not implemented.
- The LLM advisor receives a structured recon report, not a raw device dump.
- Lookup tables are read-only JSON files.

## Extending

Add new heuristics in `lib/fingerprint.js` and cover them in
`test/fingerprint.test.js`. Keep new HTTP routes inside `bt-server.js` and
document user-visible behaviour in `docs/USAGE.md`.
