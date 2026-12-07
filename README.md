# Evolution RAT Configuration Extractor

`extract_evolution_config.py` is a static, offline parser for the Evolution RAT configuration record found in a PE file’s `.cfg` section. It reports the configured C2 host and port, the optional Startup-copy flag, PE type, record offsets, and the input file’s SHA-256 hash.

The script reads files only. It does not execute them, contact the configured server, or require third-party Python packages.

## Requirements

- Python 3.9 or later
- Windows, macOS, or Linux

## Usage

Run these commands from the directory containing the script, or replace `extract_evolution_config.py` with its full path.

### Extract from one file

```powershell
python .\extract_evolution_config.py "C:\samples\suspect.bin"
```

The extension does not matter. The script checks whether the file is a valid PE and whether it contains the expected configuration record. This lets you scan `.bin`, `.dll`, `.exe`, or other named files without an extension filter.

### Scan a folder

```powershell
python .\extract_evolution_config.py "C:\samples\evolution"
```

By default, the scan checks files directly inside the specified folder. Add `--recursive` to include files in its subfolders:

```powershell
python .\extract_evolution_config.py "C:\samples\evolution" --recursive
```

Every file is checked; non-PE files and PE files without the expected `.cfg` record are reported as `no_match`.

### Write results to a file

Use `--output` (or `-o`) to save the results. Without `--json`, the output is formatted text:

```powershell
python .\extract_evolution_config.py "C:\samples\evolution" --recursive --output "C:\analysis\config-results.txt"
```

Add `--json` to write machine-readable JSON instead:

```powershell
python .\extract_evolution_config.py "C:\samples\evolution" --recursive --json --output "C:\analysis\config-results.json"
```

The output file’s parent directories are created if needed. If no output path is given, results are printed to the console.

### Defang the hostname

Add `--defang` to replace dots in matched hostnames with `[.]`, for example `example[.]duckdns[.]org`:

```powershell
python .\extract_evolution_config.py "C:\samples\evolution" --json --defang --output "C:\analysis\config-results.json"
```

This changes only the reported hostname; it does not alter the scanned file.

## What the parser checks

The extractor validates the DOS and PE signatures, PE optional-header type, section table, and section bounds. It then looks for a section named `.cfg` and checks for the expected markers:

| Field | Location in the configuration record | Meaning |
|---|---:|---|
| Record start | `##CFG_START##` | Begins the configuration record |
| C2 hostname | `+0x10`, up to `0x80` bytes | Null-terminated ASCII hostname |
| C2 port | `+0x90`, 2 bytes | Little-endian port number |
| Startup-copy flag | `+0x92`, 1 byte | `0` disabled; `1` enabled |
| Record end | `+0x93` | `##CFG_END####` marker |
| Record size | `0xA0` bytes | Expected record length |

The parser accepts a record only when the hostname is valid ASCII, the port is between 1 and 65535, and the Startup-copy flag is `0` or `1`. If it finds no valid record, or finds more than one, it reports a failure instead of guessing which configuration to use. The transport is reported as TCP, as encoded by this parser’s current format assumption.

## Output fields

Successful JSON results are returned as an array of objects. Each matched object includes:

- `input_file`: resolved path to the scanned file
- `sha256`: SHA-256 of the complete input file
- `pe_type`: `PE executable` or `DLL`, based on the PE characteristics flag
- `section`: `.cfg`
- `host`, `port`, and `transport`: configured C2 endpoint
- `startup_copy_enabled` and `startup_flag_raw`: interpreted and raw Startup-copy values
- `record_file_offset`: configuration record’s offset from the start of the file
- `record_rva`: record’s offset from the start of the `.cfg` section
- `section_file_offset`: file offset of the `.cfg` section
- `host_field_offset`, `port_field_offset`, `startup_flag_offset`, and `port_bytes_le`: field layout details
- `status`: `matched`

Files without a valid configuration produce a `no_match` object containing `input_file`, the SHA-256 when the file can be read, and an `error` explaining why it did not match. JSON output is an array of these matched and no-match objects; the formatted text output also includes a scan count.

## Exit status

- `0`: at least one file matched, or all scanned files completed with a mix of matches and no-matches
- `1`: the input path could not be processed, the output could not be written, or no scanned file contained a valid configuration

## Example result

```json
[
  {
    "section": ".cfg",
    "pe_type": "PE executable",
    "sha256": "<sha256 of the scanned file>",
    "record_file_offset": 1652224,
    "record_rva": 0,
    "host": "c2-host.example",
    "port": 4782,
    "transport": "TCP",
    "startup_copy_enabled": false,
    "startup_flag_raw": 0,
    "host_field_offset": 16,
    "port_field_offset": 144,
    "startup_flag_offset": 146,
    "port_bytes_le": "AE 12",
    "input_file": "C:\\samples\\suspect.bin",
    "section_file_offset": 1652224,
    "status": "matched"
  }
]
```

## Limitations

- This parser targets the observed Evolution RAT `.cfg` layout; it is not a general PE configuration extractor.
- A valid PE without the expected section, markers, or record layout will not match.
- A PE timestamp, filename, or extension is not used to decide whether a file is Evolution RAT.
- A successful parse identifies configuration data; it does not establish that the configured server is reachable or active.
