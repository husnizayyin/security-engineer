# Core 6 Pillars Testing Playbook (Auth, API, cURL, Database, UX, SQLi)

Use this playbook during Step 1 of the `security-engineer` workflow. Every dynamic test below is non-destructive and must only be executed against authorized targets.

---

## Pillar 1: Authentication & Session (`Auth`)

### Code & Config Checks
- **Password Storage**: Grep for `md5`, `sha1`, `sha256` used on passwords; verify `argon2`, `scrypt`, or `bcrypt` (cost >= 10–12).
- **JWT Handling**: Check `jwt.verify` (never `jwt.decode` for auth decisions). Confirm explicit `algorithms: ['RS256']` or `['EdDSA']`, `issuer`, `audience`, and short `exp`.
- **OAuth2 / OIDC**: Verify `PKCE` (`code_challenge_method=S256`), cryptographically random `state`, exact `redirect_uri` match (no wildcard/prefix match).
- **Session Lifecycle**: Verify session ID regeneration on login, server-side revocation on logout/password change, and idle + absolute timeout.
- **MFA & Lockout**: Check rate-limiting on `/login`, `/forgot-password`, `/verify-otp`, and MFA endpoints.

### Dynamic Checks (Safe)
- Submit an expired or modified JWT (e.g., tampered payload or `"alg":"none"`) and confirm `401 Unauthorized`.
- Replay a logged-out session cookie/refresh token and confirm rejection.
- Compare login error responses for an existing vs non-existing account (message, HTTP status, and response time).

---

## Pillar 2: API Security (`API`)

### OWASP API Top 10 Verification
1. **BOLA / IDOR (`API1`)**: Authenticate as User A and request `/api/v1/resource/<USER_B_ID>` (GET/PUT/PATCH/DELETE). Confirm `403`/`404`.
2. **Broken Auth (`API2`)**: Test missing/malformed `Authorization` header, expired tokens, and unauthenticated access to every non-public route.
3. **BOPLA / Mass Assignment (`API3`)**: Inspect DTO/serializer schemas. Send extra fields like `{"role":"admin","isVerified":true,"balance":99999}` to profile/update endpoints and confirm they are stripped or rejected. Also check responses for leaked internal fields (`passwordHash`, `resetToken`, `internalNotes`).
4. **Unrestricted Resource Consumption (`API4`)**: Check pagination (`?limit=999999`), missing rate limits, and large JSON/file body limits.
5. **BFLA (`API5`)**: Call admin/internal endpoints (`/api/admin/*`, `/api/internal/*`) with a standard user token.
6. **Sensitive Business Flows (`API6`)**: Check anti-automation/rate-limits on checkout, coupon redemption, SMS/email OTP sending.
7. **SSRF (`API7`)**: Review any endpoint accepting URLs (webhooks, avatars, PDF generators, link previews) for private IP/loopback/IMDS (`169.254.169.254`, `127.0.0.1`, `[::1]`, DNS rebinding) blocking.
8. **Misconfiguration (`API8`)**: Check CORS, verbose stack traces, GraphQL introspection, and unnecessary HTTP methods.
9. **Inventory (`API9`)**: Check for exposed Swagger/OpenAPI docs in prod, legacy `/v1/` endpoints lacking newer auth controls.
10. **Unsafe API Consumption (`API10`)**: Verify timeouts, TLS verification, and response validation when calling third-party APIs.

---

## Pillar 3: cURL & HTTP Transport Probing (`cURL`)

Run these safe, non-destructive `curl` probes against authorized HTTP/HTTPS targets:

```bash
# 1. Inspect response status, TLS, redirects, and all security headers
curl -sS -I -L --max-redirs 5 "https://TARGET_HOST/"

# 2. Check TLS protocol enforcement (verify TLS 1.0/1.1 are rejected if openssl/curl supports it)
curl -sS -I --tlsv1.2 "https://TARGET_HOST/" | head -n 20

# 3. Probe CORS reflection & credential leakage
curl -sS -I -H "Origin: https://evil.example" "https://TARGET_HOST/api/health" | grep -iE "access-control|vary"
curl -sS -I -H "Origin: null" "https://TARGET_HOST/api/health" | grep -iE "access-control|vary"

# 4. Probe allowed HTTP methods & TRACE exposure
curl -sS -i -X OPTIONS "https://TARGET_HOST/api/" | head -n 25
curl -sS -i -X TRACE "https://TARGET_HOST/" | head -n 15

# 5. Probe cookie flags (HttpOnly, Secure, SameSite)
curl -sS -I "https://TARGET_HOST/login" | grep -i "set-cookie"

# 6. Probe Host header injection handling
curl -sS -I -H "Host: evil.example" "https://TARGET_HOST/" | head -n 15

# 7. Probe common sensitive file exposures (expect 403/404, never 200 with secrets)
for path in "/.env" "/.git/HEAD" "/robots.txt" "/.well-known/security.txt" "/swagger.json" "/openapi.json" "/graphql"; do
  code=$(curl -sS -o /dev/null -w "%{http_code}" "https://TARGET_HOST${path}")
  echo "${code} ${path}"
done

# 8. Probe unauthenticated access to protected API endpoint (expect 401/403)
curl -sS -i -H "Accept: application/json" "https://TARGET_HOST/api/v1/me" | head -n 25

# 9. Probe GraphQL introspection (if GraphQL exists)
curl -sS -X POST "https://TARGET_HOST/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { name } } }"}' | head -c 500

# 10. Check server version header disclosure & exposed JS source maps
curl -sS -I "https://TARGET_HOST/" | grep -iE "^(server|x-powered-by|x-aspnet-version|x-runtime):"
# Inspect main HTML for JS bundles and test whether corresponding .js.map files return HTTP 200
curl -sS "https://TARGET_HOST/" | grep -oE 'src="[^"]+\.js"' | head -n 5

# 11. Passive DNS & Email Security Posture (SPF, DMARC, CAA)
dig +short TXT "TARGET_HOST" | grep -i "v=spf1"
dig +short TXT "_dmarc.TARGET_HOST"
dig +short CAA "TARGET_HOST"
```

**Expected Security Headers & Passive Posture Baseline**:
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- `Content-Security-Policy`: strict policy (no `unsafe-eval`, avoid `unsafe-inline` for scripts)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY` (or CSP `frame-ancestors 'none'`)
- `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`)
- `Permissions-Policy`: restrict unused camera/mic/geolocation/payment APIs
- `Cache-Control: no-store` on authenticated/sensitive API responses
- **No Server Banner / Source Map Leakage**: Suppress `X-Powered-By` and detailed `Server` versions; ensure `.js.map` files are not publicly served in production
- **DNS / Email Hardening**: Valid `SPF` (`-all` or `~all`), `DMARC` (`p=quarantine` or `p=reject`), and `CAA` records restricting certificate issuance

---

## Pillar 4: Database Security (`Database`)

### Static & Config Audit
- **Credentials & Connection Strings**: Search for hardcoded DB URLs (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`). Confirm TLS (`sslmode=require`/`verify-full`, `tls=true`).
- **Least Privilege**: Inspect DB init/migration scripts and IAM roles to confirm the app user cannot `DROP DATABASE`, create superusers, or read system tables.
- **Row-Level Security (Postgres / Supabase)**: Check migrations for `ENABLE ROW LEVEL SECURITY` and `CREATE POLICY` on every user-facing table; flag tables exposed to PostgREST without RLS.
- **Firebase / NoSQL Rules**: Inspect `firestore.rules`, `database.rules.json`, `storage.rules` for `allow read, write: if true;` or missing `request.auth.uid == resource.data.userId`.
- **Redis / Cache**: Verify password/ACL, TLS, private binding, and no unauthenticated session/token tampering.
- **Backups & Seeds**: Confirm no production dumps or real PII exist in repo or public storage.

---

## Pillar 5: Security UX (`UX`)

Evaluate UI components, auth screens, error handlers, and privacy flows against these criteria:

| Check | Secure UX Standard | Common Anti-Pattern (Flag as Finding) |
| :--- | :--- | :--- |
| **Login / Forgot Password Errors** | Neutral message: *"Invalid email or password"* / *"If an account exists, we sent a reset link."* | *"Email not found"* vs *"Wrong password"* (User Enumeration) |
| **Password Inputs & Managers** | `autocomplete="username"`, `current-password`, `new-password`; allow paste; show/hide toggle | Blocking paste on password fields or breaking password managers |
| **MFA & Passkeys** | Guided MFA setup, number matching on push, downloadable recovery codes | Forcing SMS-only OTP with no recovery path or silent bypass |
| **Session Timeout** | Countdown warning modal + 1-click extend + clean redirect with safe state handling | Silent session expiry causing data loss or infinite 401 loops |
| **Destructive Actions** | Explicit confirmation + step-up re-auth for email/2FA/password/delete/payout changes | One-click irreversible account/security changes without re-auth |
| **PII & Secret Masking** | Masked by default (`•••• 4242`, `sk_live_••••`), explicit click-to-reveal | Plaintext API keys/tokens permanently visible on screen |
| **Permissions & Privacy** | Just-in-time prompts explaining why; symmetric opt-out/delete; private defaults | Pre-checked tracking boxes, confirmshaming, hidden delete button |
| **Error Pages & Toasts** | Plain-language guidance + correlation/support ID | Raw SQL errors, stack traces, internal hostnames shown to users |

---

## Pillar 6: SQL Injection & Injection Family (`SQLi`)

### Static Code Audit Patterns (High-Signal Grep Targets)
Search the codebase for unsafe query construction:
- **JS/TS (Prisma, TypeORM, Knex, pg, mysql2)**:
  - `$queryRawUnsafe`, `$executeRawUnsafe`, `.query(\`...${`, `.raw(\`...${`, `whereRaw(\`...${`
- **Python (Django, SQLAlchemy, psycopg2)**:
  - `cursor.execute(f"`, `cursor.execute("..." %`, `.extra(`, `RawSQL(`, `text(f"`
- **Go**:
  - `db.Query(fmt.Sprintf(`, `db.Exec("..." +`, `gorm.Raw(fmt.Sprintf(`
- **Java / Kotlin**:
  - `createStatement()`, `executeQuery("..." +`, `@Query` with string concatenation, `${...}` in MyBatis instead of `#{...}`
- **PHP (Laravel/PDO)**:
  - `DB::raw(`, `whereRaw("...$`, `mysqli_query($conn, "...$`, unparameterized `->query("...$`
- **Ruby (Rails)**:
  - `.where("...#{`, `.order(params[`, `.find_by_sql("...#{`
- **C# / .NET**:
  - `FromSqlRaw($"`, `SqlCommand("..." +`, `ExecuteSqlRaw($" `
- **Dynamic Identifiers**: Any user input interpolated into `ORDER BY`, `GROUP BY`, `LIMIT`, table names, or column names without an explicit strict allowlist.
- **NoSQL Injection**: Unsanitized `req.body` / `req.query` passed directly into MongoDB `find()`, `findOne()`, `updateOne()` allowing `{"$ne": null}` or `{"$gt": ""}` objects.

### Safe Non-Destructive Dynamic Probing (Authorized Targets Only)
- Test quote/syntax sensitivity with benign characters (`'`, `"`, `\`, `')`, `1-0`, `1/1`) on query/path/JSON parameters and observe whether HTTP 500 or database syntax errors leak.
- Test JSON type confusion for NoSQLi (`{"email": {"$ne": null}}`) on login/search endpoints — confirm strict schema validation rejects object operators with `400 Bad Request`.
- Never run automated destructive SQLmap dumps against production databases; verify via code review or isolated local/staging environments.
