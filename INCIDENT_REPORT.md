
# Incident Report: Sembaruthi Pharmacy (pharm-web01)

To: Arul Selvam

## Summary

On 17â€“18 November 2026 (IST), 203[.]0[.]113[.]77 probed the web shop using sensitive-file discovery, SQL injection-style, path traversal and XSS-style requests. IP 203[.]0[.]113[.]45 made 41 failed SSH login attempts before successfully logging in as `backup`. A `support` account was subsequently created, its password was changed, and a login using that account was accepted. This indicates a likely server compromise requiring urgent investigation.

## Timeline

| First | Last | Source | IP | Activity | Count | Detail |
|---|---|---|---|---:|---|
| 2026-11-17 22:14:02 | 2026-11-17 22:14:54 | web | 203.0.113.77 | GET 404 | 14 | /.env |
| 2026-11-17 22:14:58 | 2026-11-17 22:15:06 | web | 203.0.113.77 | GET 500 | 3 | SQL injection-style request |
| 2026-11-17 22:15:10 | 2026-11-17 22:15:14 | web | 203.0.113.77 | GET 400 | 2 | Directory traversal request |
| 2026-11-17 22:15:18 | 2026-11-17 22:19:31 | web | 203.0.113.77 | GET 200 | 3 | XSS-style search request |
| 2026-11-18 02:10:03 | 2026-11-18 02:17:23 | auth | 203.0.113.45 | failed | 41 | root |
| 2026-11-18 02:19:07 | 2026-11-18 02:19:07 | auth | 203.0.113.45 | accepted | 1 | backup |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | sudo | 1 | Create support account |
| 2026-11-18 02:21:40 | 2026-11-18 02:21:40 | auth | - | new_user | 1 | support |
| 2026-11-18 02:22:05 | 2026-11-18 02:24:10 | auth | - | sudo | 2 | Change support password |
| 2026-11-18 02:47:30 | 2026-11-18 02:47:30 | auth | 203.0.113.45 | accepted | 1 | support |
| 2026-11-18 10:05:12 | 2026-11-18 10:05:12 | auth | - | sudo | 1 | Restart Nginx |

The final Nginx restart row is not confirmed as part of the attack. It has no attacker IP and occurred several hours after the last suspicious login, so it may be routine administrator maintenance. Verify with the administrator.

### IP Address Analysis â€“ Top 5 Failed Login Sources

| IP Address | Classification | Possible Activity | Recommended Action |
|---|---|---|---|
| 203.0.113.45 | External | 41 failures followed by successful logins as backup and support | Block after preserving evidence; investigate |
| 198.51.100.23 | External | 24 slow failed attempts, one per user | Monitor and investigate |
| 198.51.100.9 | External | 14 failed attempts; intent unknown | Monitor |
| 10.20.0.31 | Internal | Pharmacist office PC with 8 failed attempts | Verify with staff |
| 198.51.100.110 | External | 4 failed attempts; insufficient evidence | Monitor |

A successful login after many failures is more serious because it may indicate that valid credentials were obtained. The subsequent account creation and successful support login increase the risk of unauthorized access.
## Detection Rules and MITRE ATT&CK Mapping

### 1. Detection Rules and ATT&CK Mapping

Six detection rules were created to identify suspicious SSH authentication activity, account creation, credential stuffing, and web attacks.

| Detection Rule | MITRE ATT&CK ID | Technique | Severity | Reason for Mapping |
|---|---|---|---|---|
| SSH_BRUTE_FORCE | T1110.001 | Password Guessing | High | Detects repeated password guesses against SSH accounts. |
| SSH_PASSWORD_SPRAY | T1110.003 | Password Spraying | Medium | Detects one IP attempting authentication against multiple usernames. |
| LOGIN_AFTER_BRUTE_FORCE | T1078 | Valid Accounts | Critical | Detects successful use of an account after repeated failed login attempts. |
| NEW_LOCAL_ACCOUNT | T1136.001 | Create Account: Local Account | High | Detects creation of a new local Linux account. |
| WEB_CREDENTIAL_STUFFING | T1110.004 | Credential Stuffing | High | Detects repeated failed shop login attempts from one IP. |
| WEB_ATTACK_PATTERN | T1190 | Exploit Public-Facing Application | High | Identifies suspicious web requests containing attack patterns such as traversal, SQL injection, and XSS. |

The rules are mapped to MITRE ATT&CK so that analysts can understand the attacker techniques and respond consistently.

### 2. Brute-Force Threshold Analysis

The brute-force rule was tested with different thresholds using a five-minute time window.

| Threshold | True Positive | False Positive | False Negative | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| 3 | 2 | 16 | 0 | 0.11 | 1.00 |
| 5 | 2 | 1 | 0 | 0.67 | 1.00 |
| 10 | 2 | 0 | 0 | 1.00 | 1.00 |
| 20 | 1 | 0 | 1 | 1.00 | 0.50 |

**Recommended threshold: 10 failed SSH logins within 5 minutes.**

At threshold 5, the office PC IP `10.20.0.31` was also detected, creating a false positive. This demonstrates that a lower threshold can generate unnecessary alerts.

At threshold 20, the attacker IP `198.51.100.9`, which had 14 failed attempts, was missed. This demonstrates that a very high threshold can miss genuine attacks.

Threshold 10 provided the best balance in this synthetic dataset, detecting both confirmed brute-force IPs without false positives.

### 3. False Positive and Evasion / Blind Spot

**False Positive:** The office PC IP `10.20.0.31` generated repeated failed SSH login attempts. This could be caused by a legitimate employee forgetting a password or using an outdated saved credential. SOC analysts should verify the activity with the system administrator before treating it as an attack.

**Evasion / Blind Spot:** An attacker could distribute login attempts across multiple IP addresses or keep attempts below the configured threshold. Such low-and-slow activity may avoid detection by a rule that groups failures by a single IP. Monitoring account-level activity and using additional correlation rules can help reduce this blind spot.

### 4. Credential Stuffing â€“ Successful Logins and Response

The credential-stuffing detection identified 12 IP addresses. Evaluation against the supplied ground truth produced precision 1.00 and recall 1.00.

Two successful shop login requests were identified:

- `198.51.100.53`
- `198.51.100.58`

These successful logins are concerning because the accounts may have been accessed using compromised credentials.

**Recommended customer response:**

1. Force password resets for the affected customer accounts.
2. Enable or enforce multi-factor authentication (MFA).
3. Invalidate existing login sessions and authentication tokens.
4. Notify affected customers about the suspicious account activity.
5. Monitor the affected accounts for further suspicious logins and unauthorized changes.

These actions can reduce the risk of continued unauthorized access and protect affected customer accounts.
## Impact

The logs show successful SSH access using the `backup` account, followed by creation and password modification of the `support` account. This suggests possible privileged access to the server. However, the available logs do not prove which customer records or files were accessed or stolen. The web requests show suspicious vulnerability testing, but their responses alone do not prove successful exploitation.


## Containment

- Preserve authentication and web logs before making changes.
- Restrict external SSH access and block suspicious source IPs.
- Investigate and disable unauthorized accounts after preserving evidence.
- Review active sessions and isolate the server if unauthorized activity continues.
- Notify the incident response team and management.

## Eradication and recovery

Remove unauthorized accounts after preserving evidence. Review SSH keys, cron jobs, services and sudo permissions. Rotate potentially exposed credentials. Patch identified weaknesses and rebuild or restore the server from a verified clean backup if its integrity is affected. Monitor logs closely after recovery.

## Lessons learned

Enable multi-factor authentication, restrict SSH access, and use strong unique passwords. Alert on repeated login failures followed by successful logins. Review privileged account creation, password changes and server configurations regularly. Keep systems patched and monitor logs continuously.

# 5. Phishing Email Analysis and CVSS Vulnerability Risk Assessment

## 5.1 Phishing Email Analysis

Four emails were analysed using SPF, DKIM, DMARC, sender-domain checks, URL inspection, attachment hashes and phishing indicators.

| Email | Verdict | Two strongest reasons |
|---|---|---|
| mail1.eml | Phishing (20) | SPF and DMARC failed; visible link domain differs from destination. |
| mail2.eml | Clean (0) | SPF, DKIM and DMARC passed; no suspicious indicators were detected. |
| mail3.eml | Suspicious (4) | SPF softfail; unencrypted HTTP link and prize-related subject. |
| mail4.eml | Phishing (6) | Sender domain is a brand lookalike; body requests a financial transfer or gift card. |

### Why mail4 is phishing even though authentication passes

Mail4 passed SPF, DKIM and DMARC. These checks indicate that the email passed the configured sender-authentication policies. They do not prove that the sender is a genuine employee or that the message is safe.

The sender address uses `sembaruthl.example`, which resembles the trusted `sembaruthi` brand but substitutes the final character. Its subject asks for confidential payment today, and its body requests a financial action. These are strong social-engineering indicators. Therefore, mail4 is classified as phishing despite passing all three authentication checks.

### Relationship between mail1 and the server compromise

Mail1's originating IP is `203.0.113.45`. The authentication logs also show 41 failed SSH attempts from this same IP, followed by successful access to the `backup` account. A `support` account was then created and used successfully.

This shared IP is a significant correlation between the phishing evidence and the server intrusion. However, the available evidence does not prove that the email attachment was opened or that the email directly caused the SSH compromise. Further investigation of endpoint activity, attachment execution and authentication records is required.

### Staff awareness tips

1. Verify unusual payment requests through a known telephone number or a separate trusted communication channel.
2. Inspect sender addresses and link destinations carefully, even when an email passes SPF, DKIM and DMARC.
3. Do not open unexpected HTML or executable attachments; report suspicious messages to the IT/security team.

## 5.2 Indicators of Compromise

The phishing analysis generated 9 IOC records in `out/iocs.csv`. These include the originating IP, suspicious sender/link domains, URLs and attachment hashes from emails classified as phishing.

The attachment SHA-256 hash provides a repeatable identifier that can be used for safe searching across endpoint and email-security logs.

## 5.3 CVSS 3.1 Vulnerability Risk Assessment

The SSH and Nginx configurations and the two application behaviours were assessed using CVSS 3.1 base-score calculations.

### Top five risks

| ID | Finding | CVSS | Severity | Recommended remediation |
|---|---|---:|---|---|
| APP-2 | SQL text in `/product?id=` causes HTTP 500 | 9.8 | Critical | Use parameterised SQL queries and validate product IDs as numbers. |
| SSH-2 | Password authentication enabled | 9.1 | Critical | Disable password authentication and use SSH keys only. |
| SSH-1 | Root login permitted | 8.1 | High | Set `PermitRootLogin no`. |
| WEB-1 | Nginx directory listing enabled | 7.5 | High | Disable autoindex, especially in backup directories. |
| WEB-3 | No login rate-limiting directive | 6.5 | Medium | Configure rate limiting on `/api/login`. |



Other findings include missing SSH account restrictions, X11 forwarding, outdated TLS protocols, exposed server version information, missing HSTS and reflected XSS behaviour in the search endpoint.

### Two priority fixes for preventing the observed SSH compromise

1. **Disable SSH password authentication:** Set `PasswordAuthentication no` and require key-based authentication. This directly addresses the password-guessing method seen in the logs.
2. **Restrict SSH account access:** Set `PermitRootLogin no` and configure `AllowUsers` with only authorised administrator accounts. This reduces the accounts an external attacker can target.

These controls would substantially reduce the observed SSH attack path. They cannot guarantee prevention of every possible compromise, particularly if authorised SSH keys are stolen.

The SQL injection and XSS findings also require urgent remediation, but they are separate web-application risks; the available evidence does not establish that they caused the SSH intrusion.

## 5.4 Overall Risk and Response Priorities

The assessment identifies both an apparent server compromise and multiple weaknesses in the web and SSH configurations.

Immediate priorities are to preserve evidence, investigate the `backup` and `support` accounts, rotate potentially exposed credentials, restrict external SSH access, and remediate the critical SQL injection and authentication weaknesses. The phishing emails should be quarantined and affected staff informed.

All findings should be retested after remediation. The incident response team should also review endpoint telemetry and email gateway records to determine whether either phishing attachment was opened or executed.

## 5.5 Security Helper Bug Fixes and Testing

Six bugs in `sec_utils.py` were identified and fixed. The hardest bug was CVSS v3.1 Roundup: Python's normal `round()` does not follow the required always-round-up rule. I found it by testing boundary values such as 4.02 and 7.51, then verified the corrected implementation with pytest.

The complete project test suite passed all 28 tests locally. GitHub Actions CI verification and its successful-run screenshot will be added after pushing the workflow to GitHub.


### GitHub Actions CI Evidence

![GitHub Actions successful test run](screenshots/github-actions-green.png)
