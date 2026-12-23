# security-engineer

`security-engineer` is an Agent Skill that turns an AI coding agent into a structured security auditor covering web applications, APIs, mobile apps, multi-language backends, databases, cloud configurations, DevSecOps pipelines, and AI/LLM integrations.

Ad-hoc security reviews tend to miss entire classes of bugs because the reviewer checks whatever looks obvious in the first few files and skips transport probing, database permissions, or compliance gaps. This skill prevents that drift by combining six core audit pillars (Auth, API, cURL, Database, Security UX, and SQL Injection) with a 220-item cybersecurity engineering matrix, stack-specific mobile and backend playbooks, enterprise compliance checklists, and mandatory bilingual reporting in both Markdown and print-ready A4 PDF formats.

## Repository Contents

```text
security-engineer/
├── SKILL.md                                         # Core workflow, safety boundaries, and report output rules
├── README.md                                        # Installation and usage guide
└── references/
    ├── core-pillars-playbook.md                     # Deep-dive checks and commands for the 6 Core Pillars
    ├── skills-matrix-220.md                         # Numbered 220-skill matrix across 20 security domains (#001 to #220)
    ├── mobile-and-multilang-playbook.md             # Platform checks for Android, iOS, Flutter, RN, Ionic, MAUI, and 9 backend stacks
    ├── enterprise-compliance-standards.md           # Readiness checklist for ISO 27001, SOC 2 Type II, PCI-DSS v4.0, NIST CSF 2.0, GDPR, and UU PDP
    └── report-template-bilingual.md                 # Standardized EN and ID report structure with CVSS, CWE, OWASP, and PoC blocks
```

The reference files are loaded progressively. The agent reads only the playbooks relevant to the target stack rather than loading every checklist into context on every run.

## Prerequisites

1. An AI coding agent that supports Agent Skills and can read files and run terminal commands.
2. Standard CLI networking tools (`curl`, `dig`) for non-destructive HTTP, TLS, header, CORS, and DNS probing when auditing running services or live domains.
3. Google Chrome (`google-chrome`) or Chromium on `PATH` for mandatory headless A4 PDF generation (`--print-to-pdf`).
4. Optional ecosystem audit tools (`npm audit`, `pip-audit`, `govulncheck`, `cargo audit`) if you want automated dependency vulnerability scans included in the report.
5. Explicit ownership or written authorization for any staging or production domain you ask the agent to probe.

## Installation

### Install via `skills` CLI

```bash
npx skills add husnizayyin/security-engineer
```

### Manual Installation

Clone the repository into your global skills folder:

```bash
git clone https://github.com/husnizayyin/security-engineer.git ~/.gemini/config/skills/security-engineer
```

Verify that both `SKILL.md` and the `references/` directory are intact inside `~/.gemini/config/skills/security-engineer/`.

## How to Trigger and Use

Trigger the skill by asking for a security audit, penetration test assessment, code review, SQLi/Auth/API/DB/UX check, mobile security review, or cURL probe.

White-box audit of a local repository:

```text
Run a full security-engineer audit on this Next.js and Postgres repository. Generate both English and Indonesian Markdown and PDF reports under target slug my-app.
```

Grey-box or black-box passive assessment of a live domain you own:

```text
Use security-engineer to audit https://staging.example.com. I own this domain. Keep live probing strictly passive and non-destructive (headers, TLS, DNS, cookies, CORS, exposed source maps).
```

Focused mobile application review:

```text
Use security-engineer to review this Flutter and Android project for hardcoded secrets, insecure storage, WebView exposure, deep-link validation, and TLS pinning.
```

Compliance readiness review alongside technical findings:

```text
Run security-engineer against our backend API and map any missing controls against ISO 27001, SOC 2 Type II, and UU PDP.
```

## Step-by-Step Audit Workflow

### Step 0: Scope, Asset Discovery, and Threat Profile

The agent first identifies what it is auditing: source code (white-box SAST and manual code review), a running web or API URL (black-box or grey-box DAST with `curl` and `dig`), a mobile project or binary (APK, AAB, IPA, Flutter, React Native, Ionic, .NET MAUI), or database and infrastructure configs (migrations, ORM schemas, Dockerfiles, IaC, CI/CD).

Before sending probes to any live or production public domain, the agent stops at a mandatory Live Domain Authorization Checkpoint to confirm that you own or have authorization to test the target and whether probes must stay strictly passive. It then fingerprints the stack (languages, frameworks, auth provider, ORM, database, API protocol, hosting, WAF) and selects matching domains from `references/skills-matrix-220.md`.

### Step 1: Audit the 6 Core Pillars

Following `references/core-pillars-playbook.md`, the agent systematically audits six areas:

1. Authentication and Session (`Auth`): password hashing (Argon2id or bcrypt), JWT validation (`alg`, `exp`, `iss`, `aud`, key rotation), OAuth2/OIDC PKCE and `state` checks, MFA and passkeys, session fixation and revocation, account lockout and rate limiting, and RBAC/ABAC enforcement.
2. API Security (`API`): OWASP API Top 10 vectors including BOLA/IDOR, BFLA, Mass Assignment (BOPLA), GraphQL introspection, query depth and batching limits, gRPC auth and TLS, WebSocket origin and auth validation, pagination and rate limits, CORS, SSRF, and shadow or legacy endpoints.
3. HTTP, DNS, and Transport Probing (`cURL`): non-destructive `curl` and `dig` checks for TLS and HSTS, security headers (CSP, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), server banners (`Server`, `X-Powered-By`), CORS reflection, HTTP verb tampering (`OPTIONS`, `TRACE`), cookie attributes (`HttpOnly`, `Secure`, `SameSite`), `Cache-Control` on sensitive responses, exposed `.js.map` source maps, DNS and email records (`SPF`, `DMARC`, `CAA`), and stacktrace leakage.
4. Database Security (`Database`): least-privilege database roles, TLS in transit, encryption at rest, parameterized queries and ORM safety, row-level security (RLS), exposed admin ports, secret leaks in migrations or seed files, and backup and audit logging.
5. Security UX (`UX`): neutral login error messages to prevent account enumeration, password manager and passkey compatibility (`autocomplete`), MFA enrollment and recovery flows, session timeout warnings that preserve state, PII masking, just-in-time permission prompts, anti-clickjacking protection, absence of privacy dark patterns, and secure-by-default sharing visibility.
6. SQL Injection and Injection Family (`SQLi`): static and dynamic checks for raw SQL, string interpolation in queries, ORM escape hatches (`$queryRawUnsafe`, `extra()`, `raw()`, `ORDER BY` and identifier injection), second-order SQLi, NoSQL operator injection (`$ne`, `$gt`, `$where`), and Command, LDAP, SSTI, XXE, and Path Traversal injection.

### Step 2: Mobile and Multi-Language Deep Dive

When the target includes mobile clients or specialized backend runtimes, the agent loads `references/mobile-and-multilang-playbook.md`:

- Android (Kotlin, Java, NDK): `AndroidManifest.xml` flags (`debuggable`, `allowBackup`, exported components), Android Keystore vs plaintext SharedPreferences, WebView JS bridge exposure, deep-link validation, SSL pinning, ProGuard/R8, and Frida/root resilience.
- iOS (Swift, Objective-C): `Info.plist` and ATS exceptions, Keychain accessibility attributes, URL schemes and Universal Links, biometric fallback bypasses, Mach-O hardening, and jailbreak resilience.
- Flutter and Dart: hardcoded secrets in `libapp.so`, `flutter_secure_storage` vs `shared_preferences`, `MethodChannel` validation, and Dart TLS pinning.
- React Native: Hermes bytecode vs plaintext JS bundles, `react-native-keychain` vs AsyncStorage, and native module bridge exposure.
- Ionic, Capacitor, and .NET MAUI: WebView file access and CSP, .NET IL assembly protection, and `SecureStorage`.
- Multi-language backends: prototype pollution and `eval` (Node/TS), pickle, SSTI, and subprocess (Python), goroutine races and SQL formatting (Go), `unsafe` blocks (Rust), deserialization and SpEL (Java), type juggling, LFI, and `unserialize` (PHP), mass assignment and ERB (Ruby), ViewState and XXE (.NET), and buffer overflows or undefined behavior (C/C++).

### Step 3: Extended Domain Coverage and Compliance Readiness

The agent cross-checks remaining applicable domains from `references/skills-matrix-220.md`: cryptography and hardcoded secrets scanning, cloud/containers/Kubernetes/IaC, DevSecOps and supply chain audits (`npm audit`, `pip-audit`, `govulncheck`, `cargo audit`, SBOM), AI/LLM security (prompt injection, insecure output handling, excessive agency, PII leakage), and business logic abuse cases.

Controls are then mapped against `references/enterprise-compliance-standards.md` covering ISO/IEC 27001/27017/27018/27701, SOC 2 Type II, PCI-DSS v4.0, NIST CSF 2.0 / Zero Trust, OWASP ASVS/MASVS, and GDPR / UU PDP. Every control marked `Partial` or `Not Met` includes a plain-language explanation of what is missing and the exact requirement needed to satisfy it.

### Step 4: Triage, Risk Scoring, and Remediation

Before writing any finding, the agent cross-verifies across files to eliminate false positives (for example, checking whether an auth or rate-limit middleware is enforced at a parent router, API gateway, or reverse proxy, and excluding dead or dev-only code unless shipped to production). Each finding is tagged `Confirmed` or `Potential / Needs Manual Verification` and includes:

- Severity (`Critical` 9.0 to 10.0, `High` 7.0 to 8.9, `Medium` 4.0 to 6.9, `Low` 0.1 to 3.9, or `Informational`).
- CVSS v3.1 vector and score, CWE ID, and OWASP category (Web, API, MASVS, or LLM).
- Exact evidence (file path and line numbers, redacted `curl` or `dig` output, or config snippet).
- Concrete before-and-after code or config remediation plus a verification command or test.

If you ask the agent to patch vulnerabilities directly in the local codebase, it runs the project's build, typecheck, and test suite (such as `npx tsc --noEmit`, `npm run build`, `pytest`, or `go test ./...`) to confirm zero regressions.

### Step 5 and Step 6: Bilingual Markdown and A4 PDF Reports

Using `references/report-template-bilingual.md`, the agent writes two standalone Markdown reports (never mixing English and Indonesian prose in the same file) and renders two print-ready A4 PDFs via headless Chrome with `@page { size: A4; margin: 16mm; }`, severity badges, wrapped code blocks, and `page-break-inside: avoid` on finding cards. It verifies all four files with `ls -lh` and returns an executive summary with severity counts, P0 fixes, and clickable `file://` links.

## Output Structure and Naming Conventions

```text
~/Documents/report-web/
└── <target-slug>/
    └── security-audit/
        └── <YYYY-MM-DD>/
            ├── Report_<YYYY-MM-DD>_security_<target-slug>_EN.md
            ├── Report_<YYYY-MM-DD>_security_<target-slug>_ID.md
            ├── Report_<YYYY-MM-DD>_security_<target-slug>_EN.pdf
            └── Report_<YYYY-MM-DD>_security_<target-slug>_ID.pdf
```

If you run multiple assessments for the same target on the same day, append `-2`, `-3`, and so on to the date directory.

## Safety Boundaries

1. Authorized scope only: the skill audits only repositories, local setups, staging environments, or production targets that you own or have explicit permission to test.
2. Non-destructive verification: all PoCs are read-only or benign (header checks, static review, safe `curl` probes). Destructive payloads (`DROP TABLE`, data exfiltration, DoS floods, or unauthorized modification of live user data) are strictly forbidden.
3. Access and anti-bot respect: the skill never bypasses CAPTCHAs, login barriers, or external access controls. Supply test credentials or run against a local/staging instance when authenticated testing is needed.
4. Secret hygiene: real credentials, JWTs, API keys, and PII are always redacted in generated reports (for example, `eyJhbGci...<REDACTED>`).

## Customizing the Skill

- Add internal security standards or custom rules to `references/enterprise-compliance-standards.md` if your organization audits against HIPAA, FedRAMP, or sector-specific Indonesian regulations (such as OJK or BSSN guidelines).
- Extend `references/core-pillars-playbook.md` with internal gateway headers, custom auth schemes, or proprietary ORM helpers used across your repositories.
- Edit `references/report-template-bilingual.md` if you want to adjust severity labels, add internal Jira ticket fields, or export only one language.
