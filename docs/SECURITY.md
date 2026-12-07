# Security model

## Scope

GATTScope is a local desktop tool for authorized BLE testing. It is not a
network service and must not be exposed to untrusted networks.

## Trust boundaries

| Boundary | Control |
|----------|---------|
| Browser to server | HTTP on `127.0.0.1`, no authentication |
| Server to PowerShell | Local process spawn with fixed scripts |
| Server to Anthropic | Optional HTTPS request with a structured report |
| Repository | No runtime data, keys or scan history |

## Local server

The server binds to `127.0.0.1`. There is no login, CSRF token or TLS because the
tool is intended for a single-user desktop. Do not change the bind address or
put the port behind a reverse proxy without adding authentication.

## Data retention

`data/pt-history.json` and `data/config.json` are local runtime files and are
ignored by git. Delete them to reset the tool. Reports exported from the UI are
written wherever the browser saves them; treat them as sensitive.

## LLM advisor

The advisor is opt-in. When enabled, it sends a structured recon report to
`api.anthropic.com`. The report can contain device names, MAC addresses and
characteristic values. Do not enable the advisor for devices or data that must
not leave the machine.

## Authorized use

Use GATTScope only on devices you own or have written permission to test.
Interfering with third-party devices, bypassing access controls or disrupting
radio traffic without authorization is out of scope and may be illegal.

## Reporting

Open a private GitHub Security Advisory for vulnerabilities in GATTScope. Do
not include real target data in a public report.
