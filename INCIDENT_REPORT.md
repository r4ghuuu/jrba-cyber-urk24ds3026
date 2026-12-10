
# Incident Report: Sembaruthi Pharmacy (pharm-web01)

To: Arul Selvam

## Summary

On 17–18 November 2026 (IST), 203[.]0[.]113[.]77 probed the web shop using sensitive-file discovery, SQL injection-style, path traversal and XSS-style requests. IP 203[.]0[.]113[.]45 made 41 failed SSH login attempts before successfully logging in as `backup`. A `support` account was subsequently created, its password was changed, and a login using that account was accepted. This indicates a likely server compromise requiring urgent investigation.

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

### IP Address Analysis – Top 5 Failed Login Sources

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

### 4. Credential Stuffing – Successful Logins and Response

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
