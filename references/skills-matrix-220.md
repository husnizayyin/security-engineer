# Cyber Security Engineer — 220-Skill Master Audit Matrix

Use this catalog to select every security check relevant to the target system (Web, API, Mobile, Multi-Language Backend, Database, Cloud, DevSecOps, Network, AI/LLM, and Compliance). Mark each applicable skill as `PASS`, `FAIL`, `PARTIAL`, or `N/A` in the report.

---

## Domain 1: Authentication, Session & Identity (`#001`–`#015`)
- `#001` Password hashing strength (Argon2id, scrypt, bcrypt with proper cost; ban MD5/SHA-1/unsalted SHA-256)
- `#002` Password policy & breach-list screening (NIST SP 800-63B length-first, HIBP/common password blocking)
- `#003` Brute-force, credential stuffing & password spraying rate limiting + progressive backoff
- `#004` Multi-Factor Authentication (MFA/TOTP/WebAuthn/Passkeys) enforcement & bypass resistance
- `#005` MFA fatigue / push-bombing protection (number matching, rate limits, geo/device context)
- `#006` JWT signature & algorithm enforcement (reject `alg: none`, prevent RS256→HS256 confusion, validate `kid`/`jku`/`x5u`)
- `#007` JWT claims validation (`exp`, `nbf`, `iat`, `iss`, `aud`, `jti` replay protection)
- `#008` OAuth 2.0 / OIDC hardening (PKCE `S256`, `state` CSRF binding, strict exact `redirect_uri` allowlist, `nonce`)
- `#009` Session token entropy, rotation on login/privilege escalation (anti-session fixation)
- `#010` Session invalidation on logout, password reset, MFA change, and admin revocation
- `#011` Cookie security attributes (`HttpOnly`, `Secure`, `SameSite=Lax/Strict`, `__Host-`/`__Secure-` prefixes)
- `#012` Account recovery & password reset token security (single-use, short TTL, high entropy, Host header poisoning protection)
- `#013` Email/phone verification & account takeover (ATO) prevention on identifier change
- `#014` SSO / SAML 2.0 security (XML signature wrapping, assertion replay, recipient/audience checks)
- `#015` Service-to-service identity (OIDC workload identity, mTLS, short-lived tokens instead of static API keys)

## Domain 2: Authorization & Access Control (`#016`–`#025`)
- `#016` Broken Object Level Authorization (BOLA / IDOR) across all resource IDs (numeric, UUID, slug)
- `#017` Broken Function Level Authorization (BFLA) on admin, moderator, internal, and debug endpoints
- `#018` Role-Based Access Control (RBAC) & Attribute-Based Access Control (ABAC) deny-by-default enforcement
- `#019` Multi-tenant isolation (tenant ID derived from verified session/token, never trusted from client body/query)
- `#020` Horizontal & vertical privilege escalation testing across every role tier
- `#021` Indirect object reference & signed URL expiration/scope validation
- `#022` State-machine & workflow step-skipping authorization checks (e.g., skipping payment/KYC/approval steps)
- `#023` Policy-as-Code / centralized authorization middleware consistency (no unprotected routes)
- `#024` File/blob access control (prevent direct bucket/object enumeration or unauthorized downloads)
- `#025` Impersonation / "Login As" audit trails and strict super-admin boundaries

## Domain 3: API Security — REST, GraphQL, gRPC & WebSockets (`#026`–`#040`)
- `#026` Broken Object Property Level Authorization (BOPLA / Mass Assignment & Excessive Data Exposure)
- `#027` Strict request schema validation (type, length, range, enum, unknown-field stripping)
- `#028` Unrestricted Resource Consumption (rate limits, burst limits, payload size caps, pagination `limit` caps)
- `#029` API inventory & shadow/zombie/deprecated version discovery (`/v1/`, `/beta/`, `/internal/`, Swagger/OpenAPI leaks)
- `#030` GraphQL introspection control, query depth limiting, query complexity/cost analysis
- `#031` GraphQL batching/aliasing DoS prevention & field-level authorization
- `#032` gRPC authentication interceptors, TLS/mTLS enforcement, reflection disabled in production
- `#033` WebSocket security (`wss://`, `Origin` header validation, per-message auth & rate limiting, CSWSH prevention)
- `#034` Server-Side Request Forgery (SSRF) via webhooks, URL fetchers, PDF/image renderers, cloud IMDS (`169.254.169.254`)
- `#035` Webhook signature verification (HMAC-SHA256 constant-time comparison + timestamp replay window)
- `#036` API key scoping, rotation, prefix identification, and prohibition in query strings/URLs
- `#037` Idempotency keys & replay attack protection on financial/mutating API endpoints
- `#038` Content-Type enforcement (`application/json` strict parsing, reject unexpected XML/form-urlencoded)
- `#039` Unsafe consumption of third-party APIs (validate/sanitize external responses, timeouts, circuit breakers)
- `#040` API gateway & WAF rule alignment (schema enforcement, bot/scraper mitigation, error normalization)

## Domain 4: cURL, HTTP Protocol & Transport Probing (`#041`–`#052`)
- `#041` TLS version & cipher suite audit (TLS 1.2/1.3 only, disable SSLv3/TLS 1.0/1.1 & weak ciphers)
- `#042` HSTS (`Strict-Transport-Security` with `max-age>=31536000; includeSubDomains; preload`)
- `#043` Content-Security-Policy (CSP) strictness (nonces/hashes, no `unsafe-inline`/`unsafe-eval`, `frame-ancestors`)
- `#044` Security response headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP/COEP/CORP`)
- `#045` CORS misconfiguration testing (origin reflection, `null` origin, wildcard with `Access-Control-Allow-Credentials: true`)
- `#046` HTTP method tampering & verb override (`X-HTTP-Method-Override`, `PUT`/`DELETE`/`TRACE`/`TRACK` exposure)
- `#047` Host header injection & `X-Forwarded-Host` / `X-Forwarded-For` trust boundary testing
- `#048` HTTP Request Smuggling & desync risks (`CL.TE`, `TE.CL`, HTTP/2 downgrade `H2.CL`)
- `#049` Web cache poisoning & cache deception (`Cache-Control: no-store` on authenticated/PII responses)
- `#050` Server fingerprinting & banner minimization (`Server`, `X-Powered-By`, framework version headers)
- `#051` Open redirect probing (`next=`, `redirect=`, `returnUrl=`, protocol-relative `//evil.com`)
- `#052` Sensitive file & endpoint exposure probing (`/.env`, `/.git/HEAD`, `/actuator`, `/metrics`, `/phpinfo.php`, `/swagger.json`)

## Domain 5: Database & Data Store Security (`#053`–`#066`)
- `#053` Principle of least privilege for DB application accounts (no `SUPERUSER`/`root`/`db_owner` in app runtime)
- `#054` Database network isolation (private VPC/subnet, no public `0.0.0.0/0` DB ports)
- `#055` Encrypted database connections (`sslmode=verify-full` / TLS enforced)
- `#056` Encryption at rest (TDE, disk/volume encryption, KMS-managed keys)
- `#057` Field/column-level encryption & tokenization for high-sensitivity PII/PCI data
- `#058` Row-Level Security (RLS) policy verification (Postgres/Supabase RLS enabled on every public table)
- `#059` Firebase Firestore / Realtime DB / Storage security rules audit (deny default, auth & ownership checks)
- `#060` Redis / Memcached hardening (AUTH/ACL enabled, bind localhost/private, disable dangerous commands like `FLUSHALL`/`CONFIG`)
- `#061` Elasticsearch / OpenSearch / ClickHouse auth, index access controls, and query injection checks
- `#062` Database backup encryption, access restriction, and restore integrity testing
- `#063` Migration & seed file secret hygiene (no hardcoded prod passwords or real PII in migrations/fixtures)
- `#064` Connection pool exhaustion & slow-query DoS protection (statement timeouts, query limits)
- `#065` Stored procedure & trigger privilege escalation review (`SECURITY DEFINER` search_path hardening)
- `#066` Database audit logging for schema changes, privilege grants, and bulk data exports

## Domain 6: SQL Injection, NoSQLi & Injection Family (`#067`–`#080`)
- `#067` Classic Error-Based & UNION-Based SQL Injection detection
- `#068` Blind Boolean-Based & Time-Based SQL Injection detection
- `#069` Out-of-Band (OOB) SQL Injection risk analysis (DNS/HTTP exfil via DB extensions)
- `#070` Second-Order SQL Injection (stored untrusted data later interpolated into SQL)
- `#071` ORM raw-query & escape-hatch audit (Prisma `$queryRawUnsafe`, TypeORM `query()`, Django `extra()`/`raw()`, SQLAlchemy `text()`, ActiveRecord `where("...")`)
- `#072` Dynamic SQL identifier injection (`ORDER BY`, `GROUP BY`, table/column names validated against strict allowlists)
- `#073` NoSQL Injection (MongoDB `$ne`, `$gt`, `$regex`, `$where`, JavaScript execution, JSON operator injection)
- `#074` OS Command Injection (`exec`, `spawn`, `system`, `popen`, shell metacharacters, `shell: true`)
- `#075` Server-Side Template Injection (SSTI — Jinja2, Twig, EJS, Handlebars, Freemarker, Pug)
- `#076` XML External Entity (XXE) & XPath Injection (disable DTD & external entities)
- `#077` LDAP Injection & Active Directory filter escaping
- `#078` Path Traversal & Arbitrary File Read/Write (`../`, symlink traversal, zip-slip)
- `#079` Expression Language / Code Injection (SpEL, OGNL, `eval()`, `Function()`, `vm` escape)
- `#080` CRLF / Log / Header / Email Header Injection & CSV Formula Injection (`=CMD|`, `+`, `-`, `@`)

## Domain 7: Security UX, Human Factors & Privacy UX (`#081`–`#092`)
- `#081` Account enumeration-resistant UX (neutral login, forgot-password, and signup messages + uniform response timing)
- `#082` Phishing-resistant auth UX (Passkey/WebAuthn prioritization, clear domain context, password manager `autocomplete` compatibility)
- `#083` MFA onboarding, backup-code presentation, and safe account recovery UX
- `#084` Session timeout UX (accessible countdown warning, one-click extend, safe form-state handling, clean logout)
- `#085` Safe error handling UX (helpful user guidance without exposing stack traces, SQL errors, or internal IPs)
- `#086` Destructive action confirmation & step-up re-authentication (delete account, transfer funds, change email/2FA, API key reveal)
- `#087` PII & secret masking by default (passwords, card numbers, tokens, OTPs masked; click-to-reveal with audit)
- `#088` Just-in-time permission prompts with clear purpose explanations (camera, location, contacts, notifications)
- `#089` Elimination of security/privacy dark patterns (no confirmshaming, no pre-checked tracking, symmetric opt-out/delete)
- `#090` Secure-by-default settings (private sharing links, strict visibility, safe notification previews on lock screens)
- `#091` Clickjacking, UI redressing & tapjacking resistance (`frame-ancestors`, `filterTouchesWhenObscured`)
- `#092` Security transparency UX (active sessions list, "log out all devices", login alerts, security activity log)

## Domain 8: Web Frontend & Client-Side Security (`#093`–`#104`)
- `#093` Reflected, Stored & DOM-based Cross-Site Scripting (XSS — `innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrustHtml`)
- `#094` Cross-Site Request Forgery (CSRF) defense (Synchronizer token, `SameSite` cookies, `Origin`/`Referer` verification)
- `#095` Client-side storage hygiene (no refresh tokens, secrets, or sensitive PII in `localStorage`/`sessionStorage`/IndexedDB)
- `#096` `postMessage` origin validation & iframe sandboxing (`sandbox` attribute least privilege)
- `#097` Subresource Integrity (SRI) on third-party CDN scripts & styles
- `#098` Prototype Pollution in client-side JS/TS (`__proto__`, `constructor.prototype`, deep-merge utilities)
- `#099` Reverse tabnabbing (`rel="noopener noreferrer"` on `target="_blank"`)
- `#100` Source map exposure in production builds (`.js.map` leaking internal source/comments)
- `#101` Service Worker & PWA cache security (no caching of authenticated API responses)
- `#102` Client-side routing & hidden UI elements not relied on as authorization boundaries
- `#103` File upload frontend+backend validation (magic bytes, MIME, size, random filename, non-executable storage, Content-Disposition)
- `#104` Third-party script & tag manager governance (CSP, Page Integrity, Magecart/skimming prevention)

## Domain 9: Android Native Security — Kotlin / Java / NDK (`#105`–`#118`)
- `#105` `AndroidManifest.xml` hardening (`android:debuggable="false"`, `android:allowBackup="false"`, `usesCleartextTraffic="false"`)
- `#106` Exported components audit (`Activity`, `Service`, `BroadcastReceiver`, `ContentProvider` with `android:exported="true"`)
- `#107` PendingIntent mutability (`FLAG_IMMUTABLE`) & Intent redirection/hijacking prevention
- `#108` Deep links & App Links verification (`assetlinks.json`, strict URI host/path/parameter validation)
- `#109` Secure local storage (Android Keystore + `EncryptedSharedPreferences`/Tink; ban plaintext SharedPreferences/SQLite)
- `#110` Android WebView hardening (`setJavaScriptEnabled`, `addJavascriptInterface`, `setAllowFileAccess(false)`, `setAllowUniversalAccessFromFileURLs(false)`)
- `#111` Network Security Config & Certificate Pinning (OkHttp `CertificatePinner`, `network_security_config.xml`)
- `#112` Sensitive data leakage in Logcat, clipboard, keyboard cache, and app-switcher screenshots (`FLAG_SECURE`)
- `#113` BiometricPrompt cryptographic binding (`CryptoObject` rather than boolean-only callback)
- `#114` Tapjacking protection (`filterTouchesWhenObscured="true"` / `setHideOverlayWindows(true)`)
- `#115` Code shrinking & obfuscation (R8/ProGuard rules, symbol stripping, avoiding hardcoded secrets in `BuildConfig`/`strings.xml`)
- `#116` Native library (`.so` / JNI / NDK) memory safety, stack canaries, PIE, RELRO, and reverse-engineering checks
- `#117` Root detection, emulator detection, and runtime integrity (Play Integrity API + Frida/Xposed tampering checks)
- `#118` Minimum SDK & target SDK security baseline (Scoped Storage, runtime permissions, APK Signature Scheme v2/v3)

## Domain 10: iOS Native Security — Swift / Objective-C (`#119`–`#130`)
- `#119` `Info.plist` & App Transport Security (ATS) audit (no blanket `NSAllowsArbitraryLoads`)
- `#120` Keychain security (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, no secrets in `UserDefaults`/plist/CoreData plaintext)
- `#121` Biometric authentication (`LAContext` + Keychain Access Control `biometryCurrentSet`, preventing Frida boolean bypass)
- `#122` Custom URL schemes & Universal Links (`apple-app-site-association`, strict parameter sanitization)
- `#123` `WKWebView` security (no deprecated `UIWebView`, strict navigation delegates, JS bridge validation)
- `#124` TLS Certificate Pinning (`URLSessionDelegate`, TrustKit, App Attest / DeviceCheck)
- `#125` Background snapshot protection (blur/hide sensitive views in `applicationWillResignActive`)
- `#126` Pasteboard/clipboard & keyboard autocache hygiene (`UITextAutocorrectionType.no`, `isSecureTextEntry`, expiring pasteboard)
- `#127` iOS Data Protection class (`NSFileProtectionComplete`) & excluding sensitive files from iCloud/iTunes backup
- `#128` Mach-O binary hardening (PIE, ARC, stack smashing protection, strip debug symbols, no `NSLog` PII leaks)
- `#129` Jailbreak detection, debugger detection (`ptrace`/`sysctl`), and Frida/Cycript runtime tampering resilience
- `#130` App entitlements & extensions least privilege (Keychain Sharing, App Groups, Associated Domains)

## Domain 11: Cross-Platform Mobile — Flutter, React Native, Ionic, MAUI, KMP (`#131`–`#142`)
- `#131` Flutter/Dart AOT binary (`libapp.so`) secret & snapshot exposure analysis (`reFlutter` awareness, `--obfuscate --split-debug-info`)
- `#132` Flutter secure storage (`flutter_secure_storage` vs plaintext `shared_preferences`/Hive/SQLite)
- `#133` Flutter Platform Channels (`MethodChannel`, `EventChannel`, FFI) input validation & privilege boundaries
- `#134` Flutter TLS/SSL pinning (custom `SecurityContext` / `HttpClient` certificate verification, no `badCertificateCallback => true`)
- `#135` React Native JS bundle & Hermes bytecode protection (no hardcoded `.env` secrets bundled via `react-native-config`)
- `#136` React Native secure storage (`react-native-keychain`/`MMKV` encrypted vs plaintext `AsyncStorage`)
- `#137` React Native native module bridge security (`ReactMethod` / TurboModules input validation & exposure)
- `#138` React Native WebView & deep linking (`Linking`) injection/open-redirect checks
- `#139` Ionic / Capacitor / Cordova WebView hardening (strict CSP, disable file access, plugin permission minimization)
- `#140` Ionic / Capacitor secure storage (Capacitor Secure Storage / SQLCipher vs `localStorage`/IndexedDB)
- `#141` .NET MAUI / Xamarin assembly protection (IL decompilation resistance via obfuscation/AOT, `SecureStorage` usage)
- `#142` Kotlin Multiplatform (KMP) shared business-logic secret hygiene & platform-specific crypto/storage delegation

## Domain 12: Multi-Language Backend AppSec (`#143`–`#154`)
- `#143` Node.js / TypeScript: Prototype pollution, ReDoS, `child_process` injection, `eval`/`vm`, unsafe `JSON.parse` revivers
- `#144` Python (Django/FastAPI/Flask): `pickle`/`yaml.load` deserialization, `subprocess(shell=True)`, Jinja2 SSTI, `DEBUG=True`
- `#145` Go: `html/template` vs `text/template`, SQL formatting, `filepath.Clean` traversal, goroutine race conditions (`-race`), TLS `InsecureSkipVerify`
- `#146` Rust: `unsafe` block auditing, FFI boundary validation, integer overflow in release builds, `unwrap()` DoS panics
- `#147` Java / Kotlin (Spring Boot): Unsafe deserialization (`ObjectInputStream`), SpEL/OGNL injection, Actuator exposure, JNDI/Log4j
- `#148` PHP (Laravel/Symfony): `unserialize()`, loose comparison (`==` type juggling), LFI/RFI, Blade `{!! !!}` XSS, `.env` webroot exposure
- `#149` Ruby (Rails): `Marshal.load`/`YAML.load`, strong parameters bypass, `send()`/`constantize` abuse, ERB `raw`/`html_safe`
- `#150` C# / .NET (ASP.NET Core): `BinaryFormatter` deserialization, ViewState MAC, XXE in `XmlDocument`, mass assignment `[Bind]`
- `#151` C / C++: Buffer/heap overflow, use-after-free, format string bugs, integer overflow, ASLR/DEP/CFI compiler flags
- `#152` Regular Expression Denial of Service (ReDoS) across user-controlled inputs
- `#153` Race conditions & Time-of-Check to Time-of-Use (TOCTOU) on balances, coupons, quotas, and state transitions
- `#154` Memory/CPU/Disk exhaustion DoS (zip bombs, XML billion laughs, decompression bombs, unbounded uploads)

## Domain 13: Cryptography, PKI & Secrets Management (`#155`–`#164`)
- `#155` Approved symmetric/asymmetric algorithms (AES-256-GCM, ChaCha20-Poly1305, RSA-OAEP >=2048, Ed25519/ECDSA P-256)
- `#156` Ban broken/deprecated primitives (MD5, SHA-1 for integrity/sigs, DES/3DES, RC4, AES-ECB, static IVs/nonces)
- `#157` Cryptographically Secure PRNG usage (`crypto.randomBytes`, `secrets`, `SecRandomCopyBytes`, `SecureRandom`; ban `Math.random`)
- `#158` Constant-time comparison for secrets, HMACs, and tokens (prevent timing side-channels)
- `#159` Key Derivation Functions (Argon2id, scrypt, PBKDF2-HMAC-SHA256, HKDF) with unique salts
- `#160` Hardcoded secret scanning across source code, config files, mobile assets, and Git commit history
- `#161` Secrets management architecture (Vault, AWS Secrets Manager, GCP Secret Manager, Vercel Env — never plaintext in repo)
- `#162` Cryptographic key rotation, revocation, and separation of duties (signing vs encryption keys)
- `#163` Certificate lifecycle & PKI validation (no `NODE_TLS_REJECT_UNAUTHORIZED=0`, `verify=False`, or custom trust-all managers)
- `#164` Post-Quantum Cryptography (PQC) readiness & crypto-agility design review

## Domain 14: Cloud Security — AWS, GCP, Azure, Vercel, Cloudflare, Firebase (`#165`–`#174`)
- `#165` Cloud IAM least privilege (no wildcard `*:*` policies, unused credentials/keys pruned, MFA on root/admin)
- `#166` Object storage security (S3/GCS/Azure Blob/Vercel Blob public access block, bucket policies, signed URLs)
- `#167` Instance Metadata Service hardening (AWS IMDSv2 required, GCP metadata header enforcement)
- `#168` Serverless & Edge Function security (env var scoping, timeout/memory limits, event payload validation)
- `#169` WAF, DDoS protection, Bot Management, and Rate Limiting rules (Cloudflare / Vercel Firewall / AWS WAF)
- `#170` DNS security (DNSSEC, SPF/DKIM/DMARC email auth, subdomain takeover checks on dangling CNAMEs)
- `#171` Cloud network segmentation (VPC security groups, NACLs, private endpoints, egress filtering)
- `#172` Cloud audit logging (CloudTrail, GCP Audit Logs, Azure Activity Log, Vercel Runtime Logs) enabled & immutable
- `#173` Multi-environment isolation (strict separation of dev/staging/prod credentials, databases, and preview deployments)
- `#174` Cloud cost-exhaustion / Denial-of-Wallet protection (billing alerts, API quotas, egress/compute caps)

## Domain 15: Container, Kubernetes & IaC Security (`#175`–`#182`)
- `#175` Dockerfile hardening (non-root `USER`, minimal distroless/alpine base, pinned image digests, no secrets in `ARG`/`ENV`/layers)
- `#176` Container image vulnerability scanning (Trivy/Grype/Snyk) & base image freshness
- `#177` Container runtime security (read-only root FS, drop Linux capabilities `ALL`, no `--privileged`, seccomp/AppArmor)
- `#178` Kubernetes RBAC least privilege & default ServiceAccount token automount disabled
- `#179` Kubernetes Pod Security Standards (`restricted` profile) & NetworkPolicies (default-deny ingress/egress)
- `#180` Kubernetes Secrets encryption at rest (KMS) & external secrets operator usage
- `#181` IaC security scanning (Terraform/OpenTofu/CloudFormation/Helm via Checkov/tfsec/Trivy)
- `#182` Container registry security (private registries, image signing with Cosign/Sigstore, admission controllers)

## Domain 16: DevSecOps, CI/CD & Software Supply Chain (`#183`–`#190`)
- `#183` Software Composition Analysis (SCA) & dependency CVE auditing (`npm audit`, `pip-audit`, `govulncheck`, `cargo audit`, Dependabot)
- `#184` Lockfile integrity & dependency pinning (prevent typosquatting & dependency confusion attacks)
- `#185` CI/CD pipeline hardening (GitHub Actions pinned to full commit SHA, minimal `permissions:`, no `${{ github.event.* }}` script injection)
- `#186` Static Application Security Testing (SAST — Semgrep, CodeQL, Bandit, gosec, SpotBugs) in PR gates
- `#187` Secret scanning pre-commit & CI gates (Gitleaks, TruffleHog)
- `#188` Software Bill of Materials (SBOM — CycloneDX/SPDX) generation & artifact provenance (SLSA)
- `#189` Branch protection, signed commits, mandatory code review, and separation of build vs deploy credentials
- `#190` Third-party SaaS / OAuth app / GitHub App permission audit

## Domain 17: Network, Infrastructure & Perimeter Security (`#191`–`#198`)
- `#191` Attack surface & port/service enumeration (close unnecessary ports, admin panels behind VPN/ZTNA)
- `#192` Reverse proxy & load balancer hardening (Nginx/Caddy/Envoy header sanitization, body size limits, timeouts)
- `#193` SSH hardening (key-only auth, disable root login, Fail2Ban, modern ciphers)
- `#194` Internal service mesh & zero-trust lateral movement prevention (mTLS, micro-segmentation)
- `#195` Firewall & egress filtering (block unauthorized outbound C2/exfiltration channels)
- `#196` VPN / ZTNA / Bastion host security & session recording
- `#197` Packet & protocol inspection readiness (detect cleartext credentials, anomalous DNS tunneling)
- `#198` Patch management & OS/kernel hardening cadence

## Domain 18: AI / LLM & Agentic Security — OWASP LLM Top 10 (`#199`–`#206`)
- `#199` Direct & Indirect Prompt Injection defenses (instruction/data separation, input/output guardrails)
- `#200` Insecure Output Handling (sanitize LLM output before rendering HTML, SQL, shell commands, or markdown links)
- `#201` Sensitive Information & PII Disclosure in prompts, system instructions, RAG chunks, and model logs
- `#202` Excessive Agency in AI agents (least-privilege tool permissions, human-in-the-loop approval for destructive actions)
- `#203` RAG & Vector Database access control (document-level ACL enforcement before retrieval, prevent cross-tenant leakage)
- `#204` AI Supply Chain & Model Provenance (trusted model registries, safe safetensors vs pickle model weights)
- `#205` Unbounded Consumption / Token & Inference DoS (max tokens, rate limits, streaming timeouts, budget caps)
- `#206` AI Hallucination / Package Slopsquatting verification (verify generated dependencies & security claims)

## Domain 19: Threat Modeling, Business Logic & Abuse Cases (`#207`–`#213`)
- `#207` STRIDE Threat Modeling (Spoofing, Tampering, Repudiation, Information Disclosure, DoS, Elevation of Privilege)
- `#208` Trust boundary & data-flow diagram (DFD) review
- `#209` Payment, pricing, discount, coupon & currency rounding manipulation testing
- `#210` Referral, loyalty, quota, trial & free-tier abuse resistance
- `#211` Automation/bot/scraping abuse on high-value business flows (signup, checkout, inventory hold, OTP SMS pumping)
- `#212` Multi-step workflow & concurrency abuse (double-spend, parallel redemption)
- `#213` Account lifecycle edge cases (banned/suspended user token revocation, deleted user data retention)

## Domain 20: Logging, Detection, Incident Response & Compliance (`#214`–`#220`)
- `#214` Security event logging completeness (auth success/failure, MFA changes, privilege grants, admin actions, exports)
- `#215` Log hygiene & PII redaction (never log passwords, session tokens, Bearer headers, CVVs, or raw secrets)
- `#216` Structured centralized logging, tamper-resistance & SIEM alerting (brute-force, anomalous spikes, 5xx surges)
- `#217` Incident Response readiness (runbooks, key/token rotation playbook, kill switches, contact escalation)
- `#218` Data privacy & regulatory alignment (GDPR, Indonesia UU PDP No. 27/2022 — consent, retention, right to erasure)
- `#219` Industry compliance baseline mapping (OWASP ASVS / MASVS, SOC 2, ISO 27001, PCI-DSS, HIPAA where applicable)
- `#220` Security disclosure policy (`/.well-known/security.txt`, vulnerability triage SLA, responsible disclosure)
