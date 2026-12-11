# AI Usage Log – JRBA Cybersecurity Analyst Assessment

## Task 1 – Log Analysis and Incident Triage

**AI Tool:** ChatGPT

**Purpose:**
- Understand the assessment requirements.
- Get guidance on parsing authentication and web access logs.
- Understand incident timeline creation and report structure.
- Debug Python code and interpret test outputs.

**AI assistance used:**
- Received explanations and implementation guidance for log parsing, event summaries, compromised login identification, and incident timeline generation.

**What I kept:**
- Python implementation ideas for parsing and summarizing synthetic log data.
- Guidance for structuring the incident report.

**My review and decisions:**
- Ran the Python program locally.
- Compared the output against the assessment's expected results.
- Reviewed the incident timeline and report before retaining the implementation.

## Task 2 – Detection Rules and MITRE ATT&CK Mapping

**AI Tool:** ChatGPT

**Purpose:**
- Understand the six required detection rules.
- Get help implementing Python detection functions.
- Understand precision, recall, and threshold evaluation.
- Draft Sigma-style YAML rules and MITRE ATT&CK mappings.

**AI assistance used:**
- Guidance and code for SSH brute force, password spraying, successful login after brute force, local account creation, credential stuffing, and suspicious web request detection.
- Help with threshold analysis and CSV alert output.
- Drafting and correction guidance for six Sigma-style YAML files.
- Assistance preparing the detection and MITRE ATT&CK section of the incident report.

**What I kept:**
- Reviewed Python implementation and detection logic.
- Detection-rule structure and severity mappings.
- Sigma-style rule drafts and report explanations.

**My review and decisions:**
- Executed `python -m py_compile detections.py`.
- Ran `python detections.py` and compared its output with the expected assessment output.
- Verified all six YAML files using PyYAML syntax validation.
- Reviewed and saved the incident report section.
- Selected a brute-force threshold of 10 failures within five minutes based on the supplied synthetic ground truth evaluation.

## Student Responsibility

AI was used as an assistance tool for learning, coding guidance, debugging, and documentation. I reviewed the generated material, executed the code locally, checked the outputs, and made decisions based on the assessment data. I remain responsible for the submitted implementation and report.
## Task 3 – Phishing Analysis and Vulnerability Risk Assessment

**AI Tool:** ChatGPT

**Purpose:**
- Understand phishing email analysis requirements.
- Implement email authentication, sender-domain, URL and attachment analysis.
- Understand brand lookalike detection and phishing risk scoring.
- Implement CVSS 3.1 scoring and SSH/Nginx configuration audits.

**AI assistance used:**
- Guidance for parsing email headers, extracting URLs, checking link mismatches and identifying attachments.
- Help implementing phishing scoring, verdict classification and IOC CSV generation.
- Guidance for CVSS 3.1 formulas, vector validation and vulnerability risk-register generation.
- Debugging guidance for the `defang()` and `roundup()` helper functions.
- Assistance preparing the phishing and vulnerability sections of the incident report.

**What I kept:**
- Reviewed email-analysis and vulnerability-assessment implementations.
- Phishing verdicts and IOC extraction logic.
- CVSS calculations and configuration audit findings.
- Remediation recommendations and incident-report explanations.

**My review and decisions:**
- Ran `python -m py_compile triage.py detections.py phishing.py vulnreview.py sec_utils.py`.
- Executed `python phishing.py` and verified all four expected email verdicts and nine IOC records.
- Executed `python vulnreview.py` and verified 12 findings and their severity distribution.
- Tested URL/IP defanging and CVSS roundup edge cases.
- Ran `python -m pytest -v`; all 18 available automated tests passed.
- Reviewed the generated CSV files and incident-report content.

## Task 4 – Security Helper Bug Analysis

AI assistance:
- Helped identify and explain the six bugs in `sec_utils.py`.
- Suggested fixes for syslog timestamp parsing, RFC1918 IP validation, URL defanging, Shannon entropy, CVSS Roundup, and CVSS severity boundaries.
- Suggested regression tests, including invalid IP input using `pytest.raises`.
- Helped prepare the GitHub Actions workflow and bug analysis documentation.

My verification:
- Ran the regression tests and checked the fixes.
- Ran the complete test suite locally: 29 tests passed.
- Reviewed the report and bug documentation.
- The GitHub Actions result will be verified after pushing the changes.

AI assistance was used for debugging ideas, code suggestions, and test guidance. I ran the commands and verified the results myself.
