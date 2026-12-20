# Mini Security Tool

![Tests](https://github.com/Hannaberhe/mini-security-tool/actions/workflows/tests.yml/badge.svg)

A small Python tool that reads scan data, finds risky open ports,
and suggests a fix for each one.

## What it checks

| Port | Service | Severity | Fix |
|------|---------|----------|-----|
| 21 | FTP | Medium | Disable FTP, use SFTP instead |
| 23 | Telnet | High | Disable Telnet, use SSH instead |
| 445 | SMB | High | Block SMB from the internet and keep systems patched |
| 1433 | MSSQL | Medium | Do not expose the database to the internet |
| 3306 | MySQL | Medium | Do not expose the database to the internet |
| 3389 | RDP | High | Close RDP to the internet, use VPN instead |
| 5900 | VNC | Medium | Close VNC to the internet, use a VPN or SSH tunnel |
| 6379 | Redis | High | Bind Redis to localhost and require a password |
| 27017 | MongoDB | High | Turn on authentication |

## How to run

```
python cli.py
python cli.py path/to/scan_data.txt
python cli.py scan/sample_data.txt -o my_report.txt
python cli.py --format json
python cli.py --help
```

By default the tool reads `scan/sample_data.txt` and writes `report.txt`.
With `--format json` it writes `report.json`.

## Example output

```
Risky ports found: ['3389']
[High] Port 3389 (RDP): Close RDP to the internet, use VPN instead.
Report saved to report.txt
```

## JSON report

```
[
  {
    "port": "3389",
    "service": "RDP",
    "severity": "High",
    "fix": "Close RDP to the internet, use VPN instead."
  }
]
```

## Severity

| Level | Ports | Why |
|-------|-------|-----|
| High | 3389, 23, 445, 6379, 27017 | Often used by attackers for direct access |
| Medium | 21, 1433, 3306, 5900 | Risky when open to the internet |
| Low | other known ports | Lower risk |

## Run the tests

```
python -m unittest -v
```

## Roadmap

- [x] Choose the input file from the command line
- [ ] Show the host for each risky port
- [x] Add more risky ports
- [x] Add tests
- [x] Severity levels
- [x] JSON report
- [ ] HTML report
