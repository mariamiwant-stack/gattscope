# Setup

## Requirements

- Windows 10 or 11.
- Node.js 18 or newer.
- PowerShell 5.1 or newer.
- An enabled Bluetooth adapter.

## Install

```powershell
git clone https://github.com/mariamiwant-stack/gattscope.git
cd gattscope
node --version
```

No npm dependencies are required. `npm install` is not needed.

## Run

```powershell
.\start.cmd
```

The script checks Node.js, builds the vendor database if `db/oui.json` is
missing, starts the server and opens `http://127.0.0.1:8787/pentest`.

Manual start:

```powershell
node bt-server.js --open-pentest
```

Observer mode without opening a browser:

```powershell
node bt-server.js
```

## Verify

```powershell
node test/fingerprint.test.js
```

Expected result: `7 passed, 0 failed`.

## Optional: rebuild the lookup tables

See [db/README.md](../db/README.md). The prebuilt JSON files are enough for
normal use.

## Optional: LLM advisor

Set a key in the environment:

```powershell
$env:ANTHROPIC_API_KEY = "sk-ant-..."
node bt-server.js --open-pentest
```

Or save it through the UI. The key is stored in `data/config.json`, which is
ignored by git.

## PowerShell execution policy

If script execution is blocked, run the server from a PowerShell session with a
process-scoped policy:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Do not change the machine-wide policy unless you understand the consequences.
