# LinuxGuard — Linux System Hardening Auditor

**v1.0 | Python 3.11+ | Local web dashboard | Read-only checks**

LinuxGuard is a defensive security assessment portfolio project that evaluates selected Linux configuration controls and presents evidence, statuses and remediation guidance. Designed for Kali and Debian-family Linux systems, it requires no third-party Python packages.

## Features

- 14 security checks across file permissions, kernel parameters, privileged accounts, SSH, firewall presence and cached package updates.
- PASS / WARN / FAIL / UNKNOWN states with evidence and practical recommendations.
- Assessed pass rate with unknown controls excluded; this is not a compliance score.
- Synthetic demo, live local read-only audit, JSON export and browser print-to-PDF.
- No automatic remediation, sudo invocation, package installation or network scans.

## Quick start (Kali Linux)

Open a terminal in the repository and run:

```bash
python3 run.py
```

Open **http://127.0.0.1:5002** in your browser. Keep the terminal running. The initial dashboard uses synthetic demonstration data, clearly labeled. Click **Audit this Linux host** to inspect the current machine, then **Export JSON** if you need a report. Press Ctrl+C in the terminal to stop. Change the port with `python3 run.py --port 5012` if necessary.

### CLI mode

```bash
python3 auditor.py
python3 auditor.py > linuxguard-report.json
```

### Tests

```bash
python3 -m unittest discover -s tests -v
```

Tests use temporary fixtures and mock command outputs. They do not change host settings.

## Architecture

```mermaid
flowchart LR
  A[Local file metadata and sysctl values] --> C[Read-only audit engine]
  B[Supported local status commands] --> C
  C --> D[Classify evidence]
  D --> E[Local dashboard or CLI JSON]
```

| Category | Checks |
|---|---|
| File permissions | Root ownership and selected permission bits for passwd, shadow and sudoers |
| Kernel | ASLR, kernel pointer restriction, dmesg restriction |
| Network | IPv4 redirect acceptance, source routing and firewall presence |
| Accounts | Number of local UID 0 accounts |
| SSH | Global effective root login, password authentication and empty password settings |
| Maintenance | Pending upgrades from existing APT cache |

## Interpreting results

PASS means the limited observed criterion is met. WARN indicates a configuration to review, FAIL indicates a specific checked criterion is not met, and UNKNOWN means it could not be assessed. A host can pass every check and still be vulnerable. Firewall presence does not establish rule effectiveness. SSH Match blocks, PAM settings, all per-interface parameters, ACLs and security-specific package update classification are outside scope. APT results depend on cached package metadata and do not refresh it.

Run as your ordinary user. Some checks may be UNKNOWN without privileges or installed tools; this is expected. Do not blindly follow suggested configuration changes, especially on remote systems where SSH or firewall changes can lock you out. This is not an official CIS benchmark, security certification or comprehensive hardening solution.

## Security and privacy

Only assess systems you own or are authorized to inspect. The HTTP server binds to loopback, and no audit data is sent to an external service. The tool reads file metadata for sensitive files rather than reading password hashes. Do not publish real audit results. See [SECURITY.md](SECURITY.md).

## License

MIT. Review and test the source before deploying or presenting it as your work. Be transparent about AI assistance and describe your own changes and technical understanding when using this project in a portfolio.
