# Enterprise & Big-Tech Security Standards Readiness Playbook

Use this playbook during **Step 3** and **Step 5** of the `security-engineer` workflow to evaluate how well the audited target aligns with the core security & compliance standards used by major technology companies (e.g., Google, Meta, TikTok/ByteDance) and enterprise organizations.

> **Plain-Language Reporting Rule**: Whenever a standard or control is marked **Partial** (`Sebagian`) or **Not Met** (`Belum Terpenuhi`), you MUST clearly explain in plain, easy-to-understand language:
> 1. **What is missing right now** (the exact gap observed in code, config, or live posture), and
> 2. **What must be fulfilled** (concrete, step-by-step requirements to close the gap and achieve `Met` / `Terpenuhi`).

---

## Status Legend

- **MET (`Terpenuhi`)**: Control is properly implemented and verified via code, config, or live probe evidence.
- **PARTIAL (`Sebagian`)**: Control exists in part, but has gaps, weak settings, or inconsistent coverage across endpoints/services.
- **NOT MET (`Belum Terpenuhi`)**: Control is missing, misconfigured, or bypassed by a verified vulnerability.
- **N/A (`Tidak Berlaku`)**: Standard does not apply to this target's scope (e.g., PCI-DSS when no payment/card data is handled). Always state briefly *why* it is N/A.

---

## 1. ISO/IEC 27001 (+ 27017 Cloud / 27018 & 27701 Privacy)
*Global baseline for Information Security Management Systems (ISMS).*

| Control Area | What to Verify | Typical Requirements to Fulfill (If Not Met) |
| :--- | :--- | :--- |
| **Access Control & Least Privilege** | Strong auth (MFA/Argon2/bcrypt), RBAC/ABAC enforced server-side, least-privilege DB & cloud IAM roles. | Enforce server-side authorization on every route, add MFA for admin/privileged accounts, remove wildcard IAM/DB privileges. |
| **Cryptography & Secret Management** | TLS 1.2+/HSTS in transit, encryption at rest for sensitive data, zero hardcoded secrets in code/Git, secret rotation policy. | Move all secrets to a secret manager/env vault, rotate leaked keys, enforce HTTPS/HSTS and modern ciphers (`AES-256-GCM`, `Argon2id`). |
| **Logging, Monitoring & Audit Trail** | Tamper-evident logs for auth events, privilege changes, and critical mutations — without logging plaintext passwords/tokens/PII. | Add structured audit logging for login, role changes, and data exports; redact tokens/PII from logs; centralize log retention. |
| **Secure Development & Vulnerability Mgmt** | Dependency scanning (`npm audit`/`pip-audit`), SAST/linting in CI/CD, no exposed `.env`/`.git`/source maps in production. | Enable automated dependency & secret scanning in CI/CD, patch Critical/High CVEs, disable production source maps and debug endpoints. |

---

## 2. SOC 2 Type II (AICPA Trust Services Criteria)
*Continuous operational security assurance required across global SaaS & cloud platforms.*

| Trust Criterion | What to Verify | Typical Requirements to Fulfill (If Not Met) |
| :--- | :--- | :--- |
| **Security (CC6 / CC7)** | Boundary protection (WAF/rate limiting, security headers, CORS), auth & session lifecycle, alerting on anomalies. | Add strict HTTP security headers (CSP, HSTS, X-Frame-Options), enforce rate limiting on auth/API routes, configure alerting for repeated auth failures. |
| **Availability** | Request size/pagination limits, timeouts on external calls, health checks, resilience against basic DoS/resource exhaustion. | Cap pagination limits & JSON/upload payload sizes, set explicit HTTP/DB timeouts, add graceful error handling and backups. |
| **Processing Integrity** | Strict input/schema validation (Zod/Pydantic/etc.), idempotency & transaction safety on financial/stateful workflows. | Validate all request inputs with strict schemas, use DB transactions + idempotency keys for critical mutations/payments. |
| **Confidentiality & Privacy** | Tenant isolation (RLS / ownership checks), PII masking in UI & logs, secure cookie flags (`HttpOnly`, `Secure`, `SameSite`). | Enforce row-level/object-level ownership checks (fix IDOR/BOLA), mask sensitive fields in responses/UI, harden cookie attributes. |

---

## 3. PCI-DSS v4.0 (Payment & Cardholder Data — When Applicable)
*Mandatory if the system processes, stores, or transmits payment/card data or hosts checkout/billing flows.*

| Control Area | What to Verify | Typical Requirements to Fulfill (If Not Met) |
| :--- | :--- | :--- |
| **No Raw Card Storage / Tokenization** | Card details delegated to PCI-certified PSP (Stripe, Midtrans, Adyen, etc.); zero PAN/CVV stored in DB or logs. | Replace raw card handling with PSP-hosted fields/tokenization; scrub any card/payment PII from logs and error traces. |
| **Payment Flow & Webhook Integrity** | Webhook signatures verified cryptographically; server-side price/total calculation (never trust client amount). | Verify PSP HMAC/webhook signatures with constant-time comparison; compute all prices, discounts, and totals strictly on the server. |
| **Client-Side Script Integrity (Req 6.4.3 / 11.6.1)** | Strict CSP & Subresource Integrity (SRI) on checkout/payment pages to prevent Magecart/skimming attacks. | Lock down CSP `script-src` on payment pages, add SRI hashes for external scripts, and audit third-party JS dependencies. |

---

## 4. NIST CSF 2.0 & Zero Trust Architecture (BeyondCorp-Style)
*Modern defense-in-depth architecture used by Google, Meta, and cloud-native enterprises.*

| Control Area | What to Verify | Typical Requirements to Fulfill (If Not Met) |
| :--- | :--- | :--- |
| **Explicit Verification (Zero Trust)** | Every internal & external API request verifies identity, token validity (`alg`, `exp`, `iss`, `aud`), and permissions — never trusting network location alone. | Remove implicit trust on internal headers/IPs; require signed tokens/mTLS or verified session auth on all internal and admin endpoints. |
| **Attack Surface Reduction** | Minimal exposed ports/endpoints, no Swagger/GraphQL introspection in prod, no server version banners, DNS hardening (`SPF`/`DMARC`/`CAA`). | Disable dev docs & GraphQL introspection in production, suppress `Server`/`X-Powered-By`, publish valid `SPF`, `DMARC`, and `CAA` DNS records. |
| **Detect & Respond Readiness** | Correlation IDs on errors, `/.well-known/security.txt`, incident containment hooks (session/token revocation). | Add instant session/refresh-token revocation, publish `/.well-known/security.txt`, and attach request/correlation IDs to error responses. |

---

## 5. Data Privacy & Regulatory Compliance (GDPR / UU PDP / CCPA)
*Legal protection of user personal data.*

| Control Area | What to Verify | Typical Requirements to Fulfill (If Not Met) |
| :--- | :--- | :--- |
| **Data Minimization & Purpose Limitation** | APIs return only necessary fields (no leaking internal fields/emails/phone numbers in public payloads). | Use explicit response DTOs/serializers to strip sensitive or unnecessary user attributes before sending API responses. |
| **User Rights & Consent UX** | Clear consent (no dark patterns), account/data deletion workflow, neutral auth errors (anti-enumeration), private-by-default sharing. | Implement verifiable account/data deletion, replace user-enumerating login errors with neutral messages, default user profiles/resources to private. |
