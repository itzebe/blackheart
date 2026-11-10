---
name: mobile-security-research
description: Mobile application security research for authorized targets (Android primary, iOS where applicable). Use when testing an app for insecure local storage, auth/session flaws, API authorization weaknesses, weak cryptography, deep-link/WebView issues, certificate-validation problems, or sensitive-data leakage.
paths:
  - "**/*.apk"
  - "**/*.aab"
  - "**/*.ipa"
  - "**/AndroidManifest.xml"
---

# Mobile Application Security Research

Read `skills/blackheart` (rules) and `policy/AUTHORIZATION_POLICY.md` (gate) first. Use only
authorized test builds and test accounts. Never extract or retain other users' data.

## Scope

Only the app package(s) and backends named in the brief. The app's backend API is in scope only
if the brief lists it. Google Play / App Store listings are not scope evidence.

## 1. Static analysis (no device needed)

```bash
# Decompile Android
apktool d app.apk -o out/                 # resources + manifest (smali)
jadx -d jadx_out app.apk                  # Java/Kotlin source (readable)
# Inspect
cat out/AndroidManifest.xml               # exported components, permissions, backup flag
grep -RniE 'api[_-]?key|secret|password|token' jadx_out/ | head
```

Check for: `android:exported="true"` on non-launcher components, `allowBackup="true"`, world-
readable files, hardcoded secrets/keys, weak crypto (`MD5`, `DES`, `ECB`), trust-all TLS
(`TrustAllCerts`, `checkServerTrusted` no-op), and insecure WebView settings
(`setJavaScriptEnabled` + `addJavascriptInterface`, `setAllowFileAccess`).

## 2. Dynamic analysis (authorized test device / emulator)

- Run the app against the **staging/test** backend where the program provides one.
- Inspect local storage: `adb shell run-as <pkg> ls -R files shared_prefs databases`.
- Intercept traffic with a proxy **you control** to see what the app sends; only if the brief
  permits interception. Do not MITM third-party services.
- Watch logs for sensitive leakage: `adb logcat | grep -i <pkg>`.

## 3. Bug classes

Insecure local storage (tokens/PII in plaintext) · auth/session flaws (long-lived tokens, no
revocation, token in URL) · API authorization weaknesses (see `api-security-research`) · weak
cryptography (hardcoded key, ECB, predictable IV) · deep-link security (unvalidated deep links
that perform privileged actions) · WebView security (JS bridge, file access) ·
certificate-validation problems (pinning absent, pinning bypassable) · sensitive-data leakage
(screenshots, clipboard, backups, logs).

## 4. Non-destructive proof rules

- Use the app's own test environment and your own account.
- Prove storage/leakage issues with a marker you placed, not a real record.
- Do not exfiltrate anything beyond the minimum needed to demonstrate the issue.

## 5. Evidence to keep

App package + version + build hash; the exact manifest/code line; the reproduction on a
device/emulator; the sanitized artifact (screenshot, log line, decrypted string you created).
Hand to `blackheart-verifier` before writing a report.
