# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | yes       |

## Reporting a vulnerability

Open a private GitHub Security Advisory in this repository. Do not publish
exploit details, real device dumps or personal data in a public issue.

## Authorized use

GATTScope is a local testing tool. Use it only on devices that you own or on
devices for which you have written permission to test. Scanning third-party
devices, interfering with radio traffic and bypassing access controls without
authorization may violate law and is not supported.

## Data handling

- The HTTP server binds to `127.0.0.1` and has no authentication. Do not expose
  the port to a network.
- Runtime state is stored locally in `data/` and is excluded from git.
- The optional LLM advisor sends a structured recon report to Anthropic only
  when a key is configured. Raw dumps are not sent by the advisor module.
- No telemetry is collected.

## Secrets

Keep `ANTHROPIC_API_KEY` in an environment variable or in `data/config.json`.
Never commit the key, a `.env` file or `data/config.json`.
