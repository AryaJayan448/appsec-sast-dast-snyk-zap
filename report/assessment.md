# Application Security Assessment Report

## 1. Management overview
The application was assessed with Snyk (SAST) and OWASP ZAP (DAST).
- **SAST:** 12 critical/high code-level issues, including SQL injection, command injection, XXE and insecure deserialization. These could lead to data theft, unauthorized access and full system compromise. How widespread they are suggests secure-development principles were not applied consistently.
- **DAST:** 6 high-severity runtime issues, including path traversal, several SQL injection variants, a vulnerable JavaScript library and XSS in JSON responses.

**Verdict:** the application is not ready for production. A remediation plan built on secure coding and hardened configuration is required.

## 2. Method

### SAST: Snyk
1. Chose the CLI integration in the Snyk console and installed the Snyk CLI on Windows.
2. Authenticated the CLI with `snyk auth`.
3. Ran `snyk test --file=pom.xml` against the Maven project to cover dependencies, plus code analysis.
4. Reviewed results by severity (critical / high / medium).

### DAST: OWASP ZAP
1. Deployed the application locally.
2. Ran ZAP spidering and an active scan against it.
3. Triaged high-severity alerts and recorded evidence (request, parameter, attack, evidence, and ZAP's recommended solution).

## 3. SAST findings
| ID | Finding | CWE | Severity | Where | Business impact |
|---|---|---|---|---|---|
| S1 | SQL injection | 89 | Critical | Login, profile, data retrieval | Data breach, auth bypass, compliance fines |
| S2 | XSS | 79 | High | Profile, comments, messaging, search | Session hijack, phishing, defacement |
| S3 | Command injection | 78 | Critical | File processing, admin, reports | Server takeover, pivoting, malware |
| S4 | XXE | 611 | Critical | Document import, API, data exchange | File disclosure, SSRF, DoS |
| S5 | Insecure deserialization | 502 | High | Import/export, API, sessions | RCE, tampering, auth bypass |
| S6 | Path traversal | 22 | High | Document mgmt, downloads | Config and credential exposure |
| S7 | Hard-coded credentials | 798 | Critical | Config, DB modules, integrations | Unauthorized access, no rotation |
| S8 | Weak cryptography | 327 | High | Auth, data protection | Password cracking, data exposure |
| S9 | Open redirect | 601 | High | Auth flow, navigation | Phishing, credential theft |
| S10 | Insufficient authentication | 287 | Critical | Login and session handling | Account takeover |
| S11 | Unrestricted file upload | 434 | High | Documents, profile | RCE, malware distribution |
| S12 | CSRF | 352 | High | State-changing forms and APIs | Unauthorized actions as the user |

## 4. DAST findings
| ID | Finding | CWE | Severity | Evidence summary |
|---|---|---|---|---|
| D1 | Path traversal | 22 | High | Multiple endpoints accepted traversal sequences in path parameters |
| D2 | SQL injection: SQLite | 89 | High | Time-based blind: injected expression raised response time from ~74 ms to ~176 ms |
| D3 | SQL injection: Hypersonic SQL | 89 | High | Error-based: database "unexpected token" error returned |
| D4 | SQL injection: generic RDBMS | 89 | High | `org.hibernate` error leaked from a form parameter |
| D5 | Vulnerable JS library | 1395 | High | underscore.js 1.10.2 (CVE-2021-23358) |
| D6 | XSS in JSON response | 79 | High | User input reflected unencoded in JSON |

Remediation code for every class is in [`../remediation/README.md`](../remediation/README.md).

## 5. SAST vs DAST
| Aspect | SAST (Snyk) | DAST (ZAP) |
|---|---|---|
| When | Development | Test / pre-production |
| Sees | Source code and dependencies | Runtime behaviour and configuration |
| Strength | Early, precise location, full code coverage | Confirms exploitability, no source needed, fewer false positives |
| Limitation | False positives, no runtime context | Partial coverage, no root-cause location, later in the lifecycle |

SQL injection and XSS were found by both tools, which confirms them. Hard-coded secrets and deserialization were found only by SAST. Runtime and client-library issues were found only by DAST. **Use both across the SDLC.**

## 6. Secure coding vs patching
| Secure coding | Patching |
|---|---|
| Proactive, fixes root causes | Reactive, often fixes symptoms |
| Prevents whole vulnerability classes | Fixes individual instances |
| Cheaper long-term (production fixes can cost ~30x more) | Disruptive emergency changes |
| Reduces security debt and builds team expertise | Accumulates security debt |
| Supports GDPR / PCI-DSS / SOC 2 secure-development expectations | Compliance gaps between patches |

## 7. STRIDE threat model
- **Spoofing:** weak auth (S10), mitigated by MFA, password policy, lockout, secure sessions and auth logging.
- **Tampering:** injection and deserialization (S1, S5, D2–D4), mitigated by parameterized queries, schema-validated JSON and integrity checks.
- **Repudiation:** limited audit logging, mitigated by tamper-evident logs of auth and data-access events.
- **Information disclosure:** path traversal and hard-coded secrets (S6, S7, D1), mitigated by path canonicalization and a secrets manager.
- **Denial of service:** XXE entity expansion (S4), mitigated by disabling DTDs and adding resource limits.
- **Elevation of privilege:** command injection and file upload (S3, S11), mitigated by no shell calls, content validation and least privilege.

## 8. Conclusion
The application has systemic weaknesses in input handling, authentication and secret management. Fix the critical items first (S1, S3, S4, S7, S10), then add SAST and DAST as CI/CD gates and train developers in secure coding so the same classes of flaw don't return.
