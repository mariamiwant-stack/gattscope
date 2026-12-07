# Data files

The `db/` directory contains prebuilt lookup tables:

| File | Contents |
|------|----------|
| `oui.json` | MAC OUI prefix to vendor name |
| `companies.json` | Bluetooth SIG company identifiers |
| `services.json` | Bluetooth SIG service UUID names |

The tool works out of the box with these files. They are generated data, not
source code.

## Sources

- `oui.json` is generated from the Wireshark `manuf` file.
- `companies.json` is generated from Bluetooth SIG company identifiers.
- `services.json` is generated from Bluetooth SIG service UUID definitions.

Check the upstream licenses before redistributing the source data files.

## Rebuild

`manuf.txt` is not shipped with the repository. To rebuild the OUI table:

1. Download the `manuf` file from the Wireshark automated data directory.
2. Place it at the repository root as `manuf.txt`.
3. Put `company_identifiers.yaml` and `service_uuids.yaml` in `%TEMP%` if you
   need to refresh company and service names.
4. Run:

```powershell
node build-db.js
```

If the YAML files are absent, `build-db.js` keeps the existing
`companies.json` and `services.json` instead of overwriting them with empty
objects.
