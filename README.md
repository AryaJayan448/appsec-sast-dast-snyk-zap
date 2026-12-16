# Application Security Assessment: SAST (Snyk) + DAST (OWASP ZAP)

An end-to-end security assessment of a Java web application. I combined **static analysis with Snyk** and **dynamic scanning with OWASP ZAP**, mapped every finding to a CWE, assessed business impact, wrote secure-code fixes based on the OWASP Security Knowledge Framework, and built a **STRIDE** threat model.

> MSc Cybersecurity, Dublin Business School. Module: Cybersecurity for Software Development, B9CY104 (2025).

---

## At a glance

| | SAST (Snyk) | DAST (OWASP ZAP) |
|---|---|---|
| Critical/High findings | **12** | **6** |
| Focus | Source code and dependencies | Running application |
| Headline issues | SQLi, command injection, XXE, insecure deserialization, hard-coded secrets | Path traversal, SQLi (SQLite / HSQL / Hibernate), vulnerable JS library, XSS in JSON |

## SAST findings (Snyk)

| ID | Vulnerability | CWE | Severity | Primary fix |
|---|---|---|---|---|
| S1 | SQL injection | CWE-89 | Critical | Parameterized queries |
| S2 | Cross-site scripting | CWE-79 | High | Context-aware output encoding, CSP |
| S3 | Command injection | CWE-78 | Critical | Avoid shell, allow-list validation |
| S4 | XML external entity (XXE) | CWE-611 | Critical | Disable DTD / external entities |
| S5 | Insecure deserialization | CWE-502 | High | JSON + type binding, class allow-list |
| S6 | Path traversal | CWE-22 | High | Canonicalize and validate paths |
| S7 | Hard-coded credentials | CWE-798 | Critical | Env vars / secrets manager |
| S8 | Weak cryptography (MD5/SHA-1) | CWE-327 | High | bcrypt / Argon2, AES-256 |
| S9 | Open redirect | CWE-601 | High | Domain allow-list, relative redirects |
| S10 | Insufficient authentication | CWE-287 | Critical | MFA, lockout, secure sessions |
| S11 | Unrestricted file upload | CWE-434 | High | Content-type validation, safe storage |
| S12 | Cross-site request forgery | CWE-352 | High | Anti-CSRF tokens, SameSite cookies |

## DAST findings (OWASP ZAP)

| ID | Vulnerability | CWE | Severity | Primary fix |
|---|---|---|---|---|
| D1 | Path traversal | CWE-22 | High | Path canonicalization, input validation |
| D2 | SQL injection: SQLite (time-based blind) | CWE-89 | High | Prepared statements |
| D3 | SQL injection: Hypersonic SQL (error-based) | CWE-89 | High | Parameterized queries, generic errors |
| D4 | SQL injection: generic RDBMS / Hibernate | CWE-89 | High | HQL named parameters |
| D5 | Vulnerable JS library: underscore.js 1.10.2 (CVE-2021-23358) | CWE-1395 | High | Upgrade, SCA, SRI |
| D6 | XSS reflected in JSON response | CWE-79 | High | JSON library encoding, `textContent` not `innerHTML` |

## Secure-code fixes

Before/after remediation examples in Java for every finding class are in [`remediation/`](remediation/):
parameterized JDBC and Hibernate queries, XXE-safe `DocumentBuilderFactory`, safe file paths, bcrypt hashing, CSRF tokens, upload validation, redirect allow-lists, and more.

## SAST vs DAST: what I learned

- **Each found issues the other missed.** SAST caught hard-coded credentials and insecure deserialization. DAST caught runtime and configuration issues such as a vulnerable client-side library.
- **Overlap confirms risk.** SQL injection and XSS were flagged by both, which gave high confidence that they were real.
- **SAST** works early and pinpoints the exact line, but has more false positives and no runtime context.
- **DAST** confirms exploitability and needs no source code, but only covers the paths it exercises and can't point to the root-cause code.
- **Secure coding beats patching:** it addresses root causes and whole vulnerability classes, and costs far less than fixing in production.

## Threat model (STRIDE)

| Category | Threat | Linked findings |
|---|---|---|
| Spoofing | Account takeover via weak auth | S10 |
| Tampering | Data modification via injection / deserialization | S1, S5, D2–D4 |
| Repudiation | Actions not attributable (insufficient logging) | S10 |
| Information disclosure | File and DB exposure | S6, S7, D1 |
| Denial of service | XXE entity expansion, resource exhaustion | S4 |
| Elevation of privilege | RCE via command injection / file upload | S3, S11 |

Full write-up: [`report/assessment.md`](report/assessment.md)

## Evidence

| | |
|---|---|
| ![Snyk](screenshots/01-snyk-test-output.png) | ![Snyk summary](screenshots/03-snyk-summary.png) |
| Snyk CLI scan | Snyk scan summary |
| ![ZAP path traversal](screenshots/04-zap-path-traversal.png) | ![ZAP SQLi](screenshots/07-zap-sqli-generic-hibernate.png) |
| ZAP: path traversal alert | ZAP: SQL injection (Hibernate) |

## Tools

`Snyk CLI` · `OWASP ZAP` · `OWASP Security Knowledge Framework` · `Java / Maven` · `STRIDE`

## Skills demonstrated

SAST and DAST · CWE / OWASP Top 10 mapping · secure Java coding · threat modelling (STRIDE) · business-impact analysis · developer-facing remediation · technical reporting
