"""                                                   KeyWatch - defensive, read-only Windows keylogger indicator scanner.

This tool does NOT capture keystrokes, install hooks, terminate processes, or modify
system settings. It reports indicators that should be reviewed by a human.                                  """                                                   from __future__ import annotations                    
import argparse
import csv
import ctypes
import json
import os
import platform
import re
import subprocess
import sys                                            from dataclasses import asdict, dataclass             from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil
except ImportError:
    psutil = None


@dataclass
class Finding:
    severity: str
    category: str
    title: str
    detail: str
    evidence: str
    recommendation: str


SUSPICIOUS_TERMS = (
    "keylog", "keylogger", "keystroke", "pynput", "pyHook",
    "keyboard_listener", "logkeys", "input_capture",
)

def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_command(args: list[str], timeout: int = 12) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True,
                                timeout=timeout, errors="replace", shell=False)
        return result.stdout.strip()
    except Exception:
        return ""


def scan_processes(findings: list[Finding]) -> None:
    if psutil is None:
        findings.append(Finding(
            "INFO", "processes", "Process inspection unavailable",
            "The optional psutil package is not installed.",
            "ImportError: psutil", "Install dependencies with: pip install -r requirements.txt"
        ))
        return

    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
        try:
            info = proc.info
            name = info.get("name") or "unknown"
            exe = info.get("exe") or ""
            cmdline = " ".join(info.get("cmdline") or [])
            haystack = f"{name} {exe} {cmdline}".lower()
            matched = [term for term in SUSPICIOUS_TERMS if term.lower() in haystack]
            if matched:
                findings.append(Finding(
                    "MEDIUM", "processes", "Process contains a keylogging-related indicator",
                    f"Process '{name}' (PID {info.get('pid')}) contains a term commonly associated "
                    "with keyboard monitoring. This can also be legitimate software.",
                    f"PID={info.get('pid')}; name={name}; path={exe}; matched_terms={matched}",
                    "Verify the publisher, file location, digital signature, and whether you installed it."
                ))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue


def scan_run_keys(findings: list[Finding]) -> None:
    if os.name != "nt":
        return
    try:
        import winreg
    except ImportError:
        return

    locations = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ]
    for hive, subkey in locations:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                        index += 1
                    except OSError:
                        break
                    text = f"{name} {value}"
                    if any(term.lower() in text.lower() for term in SUSPICIOUS_TERMS):
                        findings.append(Finding(
                            "MEDIUM", "persistence", "Suspicious-looking startup entry",
                            "A Run-key startup entry contains a keyboard-monitoring-related term.",
                            f"Registry key={subkey}; value_name={name}; value={value}",
                            "Check whether the entry belongs to software you trust. Do not delete it solely based on this alert."
                        ))
        except OSError:
            continue


def scan_startup_folders(findings: list[Finding]) -> None:
    if os.name != "nt":
        return
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("PROGRAMDATA")
    folders = []
    if appdata:
        folders.append(Path(appdata) / r"Microsoft\Windows\Start Menu\Programs\Startup")
    if programdata:
        folders.append(Path(programdata) / r"Microsoft\Windows\Start Menu\Programs\StartUp")
    for folder in folders:
        if not folder.exists():
            continue
        try:
            for item in folder.iterdir():
                if any(term.lower() in item.name.lower() for term in SUSPICIOUS_TERMS):
                    findings.append(Finding(
                        "LOW", "persistence", "Startup item has a suspicious name",
                        "A file or shortcut in a Startup folder has a keyboard-monitoring-related name.",
                        str(item), "Inspect its target and publisher before taking action."
                    ))
        except OSError:
            continue


def scan_scheduled_tasks(findings: list[Finding]) -> None:
    if os.name != "nt":
        return
    output = run_command(["schtasks", "/Query", "/FO", "LIST", "/V"])
    if not output:
        findings.append(Finding(
            "INFO", "persistence", "Scheduled task scan unavailable",
            "Windows did not return scheduled-task details.",
            "schtasks query returned no output", "Run from a terminal with suitable permissions and scan again."
        ))
        return
    for line in output.splitlines():
        if any(term.lower() in line.lower() for term in SUSPICIOUS_TERMS):
            findings.append(Finding(
                "LOW", "persistence", "Scheduled task text contains a suspicious indicator",
                "A scheduled-task field contains a keyboard-monitoring-related term.",
                line.strip(), "Review the full task in Task Scheduler; names alone are not proof of malware."
            ))


def scan_known_locations(findings: list[Finding]) -> None:
    if os.name != "nt":
        return
    candidates = []
    for base in (os.environ.get("TEMP"), os.environ.get("LOCALAPPDATA")):
        if base:
            candidates.append(Path(base))
    # Deliberately shallow and filename-only; no recursive disk crawl or file execution.
    for base in candidates:
        try:
            if not base.exists():
                continue
            for item in list(base.iterdir())[:3000]:
                if any(term.lower() in item.name.lower() for term in SUSPICIOUS_TERMS):
                    findings.append(Finding(
                        "LOW", "files", "File or folder name matches a suspicious indicator",
                        "A top-level item in a common user-writable location has a keyboard-monitoring-related name.",
                        str(item), "Inspect file metadata, signature, origin, and reputation. Do not open unknown files."
                    ))
        except OSError:
            continue


def build_report() -> dict[str, Any]:
    findings: list[Finding] = []
    scan_processes(findings)
    scan_run_keys(findings)
    scan_startup_folders(findings)
    scan_scheduled_tasks(findings)
    scan_known_locations(findings)

    rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    findings.sort(key=lambda f: rank.get(f.severity, 9))
    return {
        "tool": "KeyWatch",
        "version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "system": {"platform": platform.platform(), "admin": is_admin()},
        "summary": {
            "total_findings": len(findings),
            "by_severity": {level: sum(f.severity == level for f in findings)
                            for level in ("HIGH", "MEDIUM", "LOW", "INFO")},
        },
        "findings": [asdict(f) for f in findings],
        "limitations": [
            "Heuristic indicators can produce false positives and false negatives.",
            "This scanner does not inspect raw keyboard input, loaded kernel drivers, memory, or every persistence mechanism.",
            "A clean result does not prove that a device is free of keyloggers.",
            "Run a reputable, updated endpoint security scan for stronger coverage."
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="KeyWatch: read-only keylogger indicator scanner")
    parser.add_argument("--json", dest="json_path", help="Write report to a JSON file")
    parser.add_argument("--csv", dest="csv_path", help="Write findings to a CSV file")
    args = parser.parse_args()

    report = build_report()
    print(f"\nKeyWatch {report['version']} — defensive scan")
    print(f"Platform: {report['system']['platform']}")
    print(f"Findings: {report['summary']['total_findings']}")
    for finding in report["findings"]:
        print(f"\n[{finding['severity']}] {finding['title']}")
        print(f"  {finding['detail']}")
        print(f"  Evidence: {finding['evidence']}")
        print(f"  Next step: {finding['recommendation']}")
    print("\nReminder: heuristic alerts are not proof of infection.")

    if args.json_path:
        Path(args.json_path).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nJSON report saved to {args.json_path}")
    if args.csv_path:
        with Path(args.csv_path).open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(Finding.__dataclass_fields__))
            writer.writeheader()
            writer.writerows(report["findings"])
        print(f"CSV report saved to {args.csv_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())