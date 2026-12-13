# KeyWatch                                                                                                  **A lightweight, read-only Windows keylogger indicator scanner.**                                           
KeyWatch checks a small set of defensive indicators that may be associated with keylogging software: suspicious process names/command lines, common Windows Run-key startup entries, Startup-folder names, scheduled-task text, and filenames in selected user-writable locations.                                                  
> **Important:** KeyWatch is a heuristic triage helper, not antivirus software. An alert is not proof of malware, and no alerts do not prove a system is clean.
                                                      ## Features
                                                      - Read-only checks; it does not modify system settings.
- Process and common persistence indicator checks.
- Human-readable terminal report.
- JSON and CSV report export.
- No keystroke capture, monitoring hooks, stealth, or automatic process termination.

## Requirements

- Windows 10 or Windows 11
- Python 3.10+
- Optional dependency: `psutil` (installed through `requirements.txt`)

## Installation

```powershell
git clone https://github.com/YOUR-USERNAME/keywatch.git
cd keywatch
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
```

## Run

```powershell
py scanner.py
```

Export a JSON report:

```powershell
py scanner.py --json keywatch-report.json
```

Export a CSV report:

```powershell
py scanner.py --csv keywatch-findings.csv
```

You can run the scanner from a normal terminal. Running as Administrator may expose more process and system information, but do not elevate tools unless you understand and trust the code.

## How it works

1. Enumerates accessible processes and checks names, executable paths, and command-line text against a short indicator list.
2. Checks selected Windows Run registry keys.
3. Checks the current-user and all-users Startup folders for suspicious names.
4. Queries scheduled tasks and looks for indicator terms in returned text.
5. Performs a shallow filename-only check in selected temporary and local application-data folders.

The indicator list is intentionally small and visible in `keywatch/scanner.py`. It is not a malware signature database.

## Interpreting results

- **MEDIUM / LOW:** investigate the named process or persistence item. Confirm its publisher, signature, installation source, path, and whether you expect it.
- **INFO:** a scan component could not run or an optional dependency is missing.
- **No findings:** means only that these particular checks did not find a match.

Do not delete files, registry entries, or scheduled tasks solely because KeyWatch flags them. Verify first and preserve evidence if you suspect compromise.

## Limitations

- Windows-focused; non-Windows systems receive only limited process inspection.
- Does not inspect kernel drivers, memory, browser extensions, raw input APIs, or every persistence location.
- Does not perform signature verification, reputation lookups, behavioral analysis, or cloud scanning.
- Can miss renamed or obfuscated malware and can flag legitimate accessibility, automation, or remote-support tools.
- Scheduled-task output can vary by Windows version and permissions.

For suspected compromise, disconnect from untrusted networks if appropriate, run Microsoft Defender Offline or another reputable updated security product, and consider professional incident-response help for sensitive systems.

## Security and privacy

KeyWatch does not transmit scan results. Reports are written only when you explicitly pass `--json` or `--csv`. Review reports before sharing them because process paths and command lines can contain personal information.

## Development

```powershell
py -m pip install -r requirements.txt
py scanner.py
```

Contributions are welcome. Please include reproducible steps and avoid submitting personal scan reports or sensitive system details.

## License

MIT. See [LICENSE](LICENSE).