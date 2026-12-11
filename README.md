# JRBA Section 2 - Cybersecurity Analyst Practical Assessment

## Project Overview

This project demonstrates practical cybersecurity analyst skills through log analysis, threat detection, phishing email analysis and vulnerability risk assessment.

## Requirements

- Python 3.12+
- pytest
- PyYAML

## Run the Assessment Tasks

Run these commands from the project directory with the virtual environment activated.

| Task | Command |
|---|---|
| Task 1 - Log Analysis | `python triage.py` |
| Task 2 - Threat Detection and MITRE ATT&CK Mapping | `python detections.py` |
| Task 3 - Phishing Email Analysis | `python phishing.py` |
| Task 3 - CVSS Vulnerability Assessment | `python vulnreview.py` |
| Automated Tests | `python -m pytest -v` |
| Task 4 - Security Helper Bug Analysis | `python -m pytest -v` |
## Output

Generated reports and CSV files are saved in the `out/` directory.

- `timeline.csv` - Incident timeline
- `alerts.csv` - Threat detection alerts
- `iocs.csv` - Indicators of Compromise
- `risk_register.csv` - CVSS vulnerability risk register

## Security Analysis

## Security Analysis

## Security Analysis

The assessment covers SSH authentication attacks, suspicious web requests, phishing emails, MITRE ATT&CK mapping, CVSS 3.1 scoring and security remediation recommendations.

See [BUGS.md](BUGS.md) for the six bugs identified, fixes applied, and regression tests.