# WinPerm-Auditor

A lightweight, read-only Windows permission auditing tool built with Python.

## Features
- Inspect Windows file and directory Access Control Lists (ACLs).
- Identify accounts associated with access rules.
- Display ALLOW and DENY access entries.
- Identify inherited permissions.
- Display raw access masks.
- No modifications to permissions or security settings.

## Requirements
- Windows
- Python 3
- pywin32

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```powershell
python winperm_auditor.py "C:\Users\Public"
```

## Disclaimer

WinPerm-Auditor is designed for read-only security auditing. It does not modify file permissions, account memberships, or ownership.

