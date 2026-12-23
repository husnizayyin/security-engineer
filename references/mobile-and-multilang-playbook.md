# Mobile & Multi-Language Security Audit Playbook

Use this playbook when the target includes **Mobile Applications** (Android, iOS, Flutter, React Native, Ionic/Capacitor, .NET MAUI, KMP) or **Multi-Language Backends**.

---

## Part A: Mobile Application Security (OWASP MASVS / MASTG)

### 1. Android Native (Kotlin / Java / NDK)
**Static Inspection Targets**:
- `AndroidManifest.xml`:
  - `android:debuggable="true"` (must be `false` in release)
  - `android:allowBackup="true"` (set `false` or restrict via `fullBackupContent`/`dataExtractionRules`)
  - `android:usesCleartextTraffic="true"` (must be `false`)
  - Exported components (`android:exported="true"`) without explicit `android:permission`
  - Deep-link `<intent-filter>` schemes without host/path validation
- `res/xml/network_security_config.xml`: check `<trust-anchors>` (ban `user` CAs in release), cleartext domain overrides, and `<pin-set>`.
- **Storage**: Check `getSharedPreferences`, SQLite, Room, external storage (`getExternalFilesDir`) for plaintext tokens/PII. Require `EncryptedSharedPreferences` / Android Keystore / SQLCipher.
- **WebView**: Grep for `setJavaScriptEnabled(true)`, `addJavascriptInterface`, `setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs(true)`, `onReceivedSslError` calling `handler.proceed()`.
- **Cryptography & Biometrics**: Check `BiometricPrompt` uses `CryptoObject`; ban `ECB` mode, static IVs, `TrustAllCerts`.
- **Build & Binary**: Check `build.gradle(.kts)` for `minifyEnabled true`, `shrinkResources true`, and hardcoded secrets in `BuildConfig` or `strings.xml`.
- **APK/AAB Inspection Commands** (when an APK is provided):
  ```bash
  # Unpack manifest & resources
  apktool d app.apk -o /tmp/apk_unpacked
  # Decompile DEX to Java/Kotlin
  jadx -d /tmp/apk_src app.apk
  # Scan for hardcoded secrets, URLs, keys
  grep -rnE "(AIza[0-9A-Za-z\-_]{35}|AKIA[0-9A-Z]{16}|BEGIN PRIVATE KEY|password|secret|api_key|bearer)" /tmp/apk_src /tmp/apk_unpacked/res/
  ```

### 2. iOS Native (Swift / Objective-C)
**Static Inspection Targets**:
- `Info.plist`: Check `NSAppTransportSecurity` (`NSAllowsArbitraryLoads`, `NSExceptionAllowsInsecureHTTPLoads`), custom `CFBundleURLTypes`, usage descriptions.
- **Storage**: Grep for `UserDefaults.standard`, `.plist`, CoreData/Realm/SQLite storing tokens or PII. Require Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` or `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
- **Networking**: Check `URLSessionDelegate` `didReceiveChallenge` for certificate bypasses (`URLCredential(trust:)` without validation).
- **WebView**: Ensure `WKWebView` is used (never `UIWebView`); inspect `WKScriptMessageHandler` input validation.
- **Biometrics**: Verify `LAContext` is bound to Keychain `SecAccessControlCreateWithFlags` (not just a boolean check).
- **Privacy & Binary**: Check `applicationWillResignActive` snapshot masking, `isSecureTextEntry`, `NSLog`/`print` PII leaks, and `.entitlements` least privilege.

### 3. Flutter / Dart (Android + iOS)
**Static Inspection Targets**:
- `pubspec.yaml`: Check outdated packages, presence of `flutter_secure_storage` vs `shared_preferences`.
- **Hardcoded Secrets**: Grep `lib/` and `.env`/assets for API keys, Firebase admin keys, JWT secrets. Note that `libapp.so` strings can be extracted via `strings` or `reFlutter`.
- **TLS / SSL**: Grep for `badCertificateCallback` returning `true` (Critical vulnerability!). Verify custom `SecurityContext` or pinning package.
- **Storage**: Flag any JWT, refresh token, or PII stored in `shared_preferences`, unencrypted `Hive`, or unencrypted `sqflite`.
- **Platform Channels & FFI**: Audit `MethodChannel`, `EventChannel`, `BasicMessageChannel`, and `dart:ffi` calls for unvalidated parameters or privileged native exposure.
- **Build Hardening**: Confirm release builds use `--obfuscate --split-debug-info=<dir>`.

### 4. React Native (JS/TS + Native Bridges)
**Static Inspection Targets**:
- **Bundle & Secrets**: Check `.env`, `app.json`, `app.config.js`, `react-native-config` — any secret bundled in JS is readable by reverse-engineering the bundle or Hermes bytecode (`hbctool`).
- **Storage**: Flag tokens/PII in `@react-native-async-storage/async-storage`. Require `react-native-keychain`, `expo-secure-store`, or encrypted `react-native-mmkv`.
- **Native Modules**: Audit Android `@ReactMethod` and iOS `RCT_EXPORT_METHOD` for improper access control or path/command injection.
- **WebView & Deep Links**: Inspect `react-native-webview` (`originWhitelist`, `javaScriptEnabled`, `onMessage`) and `Linking` URL handlers.
- **Network**: Check `react-native-ssl-pinning` / TrustKit / OkHttp pinning and ATS/NetworkSecurityConfig.

### 5. Ionic / Capacitor / Cordova (Hybrid WebView)
- Audit `capacitor.config.ts` / `config.xml`: ban `allowNavigation: ["*"]`, `cleartext: true`, and remote debuggers in prod.
- Verify strict CSP in `index.html`, no sensitive tokens in `localStorage`/`IndexedDB`, and minimal native plugin permissions.

### 6. .NET MAUI / Xamarin & Kotlin Multiplatform (KMP)
- **.NET MAUI**: Verify `Microsoft.Maui.Storage.SecureStorage` (not `Preferences`), check IL obfuscation/AOT compilation, audit `HttpClientHandler.ServerCertificateCustomValidationCallback` for bypasses (`=> true`).
- **KMP**: Confirm shared `commonMain` code contains no hardcoded secrets and delegates secure storage/crypto to platform Keystore/Keychain via `expect`/`actual`.

---

## Part B: Multi-Language Backend Security Checklist

| Language / Ecosystem | High-Priority Vulnerability Classes to Audit | Recommended Static / SCA Commands |
| :--- | :--- | :--- |
| **Node.js / TypeScript** | Prototype pollution, SQLi/NoSQLi, SSRF, ReDoS, `child_process`/`eval`, Express/Next.js middleware bypass, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `.env` leakage | `npm audit`, `pnpm audit`, `semgrep --config p/javascript` |
| **Python** | `pickle`/`marshal`/`yaml.load` RCE, `subprocess(..., shell=True)`, Jinja2 SSTI, Django `DEBUG=True`/`ALLOWED_HOSTS=['*']`, `verify=False` in `requests`, SQL string formatting | `pip-audit`, `bandit -r .`, `semgrep --config p/python` |
| **Go** | `fmt.Sprintf` SQLi, `text/template` XSS, `InsecureSkipVerify: true`, `filepath.Join` traversal, goroutine data races, unvalidated `http.Redirect` | `govulncheck ./...`, `gosec ./...`, `go test -race ./...` |
| **Rust** | `unsafe {}` memory soundness, FFI boundary bugs, `unwrap()`/`expect()` panic DoS on untrusted input, SQL raw formatting, `danger_accept_invalid_certs(true)` | `cargo audit`, `cargo clippy --all-targets` |
| **Java / Kotlin (Spring)** | Unsafe deserialization, SpEL injection, Actuator endpoints exposed, Spring Security `permitAll()` overly broad, XXE in `DocumentBuilderFactory`, MyBatis `${}` SQLi | `./mvnw dependency-check:check`, SpotBugs + FindSecBugs |
| **PHP (Laravel / Symfony)** | `unserialize()`, loose `==` comparison, LFI/RFI (`include`/`require`), Blade `{!! !!}` XSS, `APP_DEBUG=true`, `.env` accessible in webroot, mass assignment `$guarded = []` | `composer audit`, `phpstan`, `semgrep --config p/php` |
| **Ruby (Rails)** | `Marshal.load`/`YAML.load`, strong params `.permit!`, `eval`/`send`/`constantize`, ERB `html_safe`/`raw`, ActiveRecord string interpolation in `.where`/`.order` | `bundle audit check --update`, `brakeman` |
| **C# / .NET** | `BinaryFormatter`/`TypeNameHandling.All` deserialization, `FromSqlRaw` interpolation, XXE in `XmlDocument`, missing `[Authorize]`/`[ValidateAntiForgeryToken]` | `dotnet list package --vulnerable`, Security Code Scan |
| **C / C++** | Buffer/heap overflow (`strcpy`, `sprintf`, `gets`), use-after-free, format string (`printf(user_input)`), integer overflow, missing `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE` | `cppcheck`, `clang-tidy`, AddressSanitizer/UBSan |
