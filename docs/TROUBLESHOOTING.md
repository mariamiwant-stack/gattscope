# Troubleshooting

## Port is busy

The default port is `8787`. Start on another port:

```powershell
$env:PORT = "8788"
node bt-server.js --open-pentest
```

The startup message prints the actual URL.

## Node.js is not found

Install Node.js 18 or newer and reopen the terminal. Check:

```powershell
node --version
```

## PowerShell scripts are blocked

The server spawns `.ps1` files. If execution is blocked, start the server from a
session with a process-scoped policy:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

## No BLE devices are visible

- Check that Bluetooth is enabled in Windows.
- Check that the adapter is present in Device Manager.
- Move closer to the device and restart the scan.
- Some devices stop advertising when connected to another host.

## Vendor database is missing

`db/oui.json` is included in the repository. If it is missing, rebuild it:

```powershell
node build-db.js
```

This requires `manuf.txt` at the repository root. See
[../db/README.md](../db/README.md).

## LLM advisor is not configured

Set `ANTHROPIC_API_KEY` in the environment or save a key in the UI. The rest of
the tool works without it.

## `npm` is blocked by PowerShell

Use the Windows command wrapper:

```powershell
npm.cmd start
```

Or call Node directly:

```powershell
node bt-server.js --open-pentest
```
