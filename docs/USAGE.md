# Usage

## Pentest mode

1. Start the server with `.\start.cmd` or `node bt-server.js --open-pentest`.
2. Open `http://127.0.0.1:8787/pentest`.
3. Wait for the device list to populate.
4. Select a device to inspect its services, characteristics and descriptors.
5. Use read, write and subscribe actions where the profile allows them.
6. Review findings and export the report.

## Observer mode

```powershell
node bt-server.js
```

Open `http://127.0.0.1:8787/` for the Bluetooth monitor without the pentest
workflow. This mode is useful for a quick inventory of nearby devices.

## Static mockup

```powershell
.\PREVIEW-UI.cmd
```

Opens `pentest-mockup.html` without a backend. Use it for design review only;
live data is not available.

## Reports

The pentest UI can export:

- Markdown — human-readable summary with findings.
- JSON — structured data for further processing.
- CSV — flat table of devices and findings.

Reports are generated locally. Review them before sharing: they can contain
device names, MAC addresses and characteristic values.

## LLM advisor

The advisor is optional. Configure `ANTHROPIC_API_KEY` or save a key in the UI.
When configured, the advisor receives a structured recon report and returns an
explanation plus suggested next steps. It does not receive raw packets and
cannot control the device directly.

## Authorized testing

Use the tool only on devices you own or have written permission to test. See
[../SECURITY.md](../SECURITY.md).
