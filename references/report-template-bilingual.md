# Bilingual Security Audit Report Templates (English & Bahasa Indonesia)

Always generate **two standalone, complete Markdown files** per audit:
- `Report_<YYYY-MM-DD>_<target-slug>_EN.md` (English)
- `Report_<YYYY-MM-DD>_<target-slug>_ID.md` (Bahasa Indonesia)

Never mix prose languages within the same report. Technical identifiers (CWE, OWASP, CVSS vectors, HTTP headers, `curl` commands, code snippets) remain exact in both reports.

---

## Template 1: English (`Report_<YYYY-MM-DD>_<target-slug>_EN.md`)

```markdown
# Cyber Security Assessment Report — <Target Name>

**Assessment Date:** <YYYY-MM-DD>  
**Target / Scope:** <Repo / URL / Mobile App / Infrastructure>  
**Tech Stack:** <Languages, Frameworks, Mobile Platform, DB, Cloud>  
**Assessment Type:** <White-Box / Grey-Box / Black-Box / Full-Stack>  
**Overall Security Posture:** <CRITICAL / HIGH RISK / MODERATE / STRONG> (Score: <XX>/100)

---

## 1. Executive Summary
- Concise 3–5 sentence summary of overall posture, highest-impact risks, and key strengths.
- **Severity Summary Table:**

| Severity | CVSS v3.1 Range | Count | Immediate Action Required |
| :--- | :--- | :---: | :--- |
| **Critical** | 9.0 – 10.0 | 0 | Remediate within 24–72 hours |
| **High** | 7.0 – 8.9 | 0 | Remediate within 7 days |
| **Medium** | 4.0 – 6.9 | 0 | Remediate within 30 days |
| **Low** | 0.1 – 3.9 | 0 | Remediate within 60–90 days |
| **Informational** | 0.0 | 0 | Hardening / Best Practice |

---

## 2. Scope, Methodology & Audit Log
- **In-Scope Assets:** list of repos, endpoints, mobile binaries, DBs, configs audited.
- **Out-of-Scope / Limitations:** any unauthenticated areas, production constraints, or skipped tests.
- **Frameworks Applied:** OWASP WSTG, OWASP API Top 10, OWASP MASVS/MASTG, OWASP LLM Top 10, ISO/IEC 27001, SOC 2 Type II, PCI-DSS v4.0, NIST CSF / Zero Trust, GDPR/UU PDP, CWE, CVSS v3.1.
- **Execution Log:** summary of static scans, `curl` probes, dependency audits, and manual code reviews performed.

---

## 3. Core 6 Pillars Scorecard

| Pillar | Status | Findings (C/H/M/L/I) | Key Observation |
| :--- | :---: | :---: | :--- |
| **1. Authentication & Session (Auth)** | PASS / WARN / FAIL | 0/0/0/0/0 | ... |
| **2. API Security (API)** | PASS / WARN / FAIL | 0/0/0/0/0 | ... |
| **3. HTTP & Transport Probing (cURL)** | PASS / WARN / FAIL | 0/0/0/0/0 | ... |
| **4. Database Security (Database)** | PASS / WARN / FAIL | 0/0/0/0/0 | ... |
| **5. Security UX (UX)** | PASS / WARN / FAIL | 0/0/0/0/0 | ... |
| **6. SQL Injection & Injection Family (SQLi)** | PASS / WARN / FAIL | 0/0/0/0/0 | ... |

---

## 4. Extended Domain Coverage (220-Skill Matrix)
Summary table of all applicable extended domains audited (Mobile Android/iOS/Flutter/RN/Ionic/MAUI, Multi-Language Backend, Cryptography, Cloud, Containers/K8s, DevSecOps/Supply Chain, Network, AI/LLM, Business Logic, Logging & Compliance) with skill IDs checked (`#001`–`#220`) and pass/fail counts.

---

## 5. Detailed Findings (Ordered by Severity)

### [SEC-001] <Finding Title>
- **Severity:** Critical / High / Medium / Low / Info
- **Verification Status:** `Confirmed` / `Potential (Needs Manual Verification)`
- **CVSS v3.1:** `<Score>` (`CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...`)
- **Pillar / Domain:** e.g., SQL Injection (`#067`, `#071`)
- **Classification:** `CWE-89` | `OWASP A03:2021`
- **Affected Location:** `path/to/file.ts#L42-L55` or `POST /api/v1/search`
- **Description & Root Cause:** Clear explanation of what is vulnerable and why.
- **Evidence / Proof of Concept (Redacted):**
  ```bash
  # Safe redacted cURL or code snippet
  ```
- **Security Impact:** Concrete business and technical impact if exploited.
- **Remediation (Before → After):**
  ```diff
  - vulnerable code
  + fixed code
  ```
- **Verification Steps:** Exact test or `curl` command to confirm the fix works.

---

## 6. cURL, DNS & Security Headers Verification Log
Table of every probed endpoint, HTTP status, TLS/HSTS, CSP, CORS, cookie flags, server banner/source-map exposure, sensitive-path checks, and passive DNS/email security records (`SPF`, `DMARC`, `CAA`).

---

## 7. Enterprise & Big-Tech Standards Readiness (ISO 27001, SOC 2, PCI-DSS, NIST/Zero Trust, Privacy)
> *Note: Every control marked **PARTIAL** or **NOT MET** includes a plain-language explanation of what is currently missing and the exact steps required to fulfill the standard.*

| Standard & Control Area | Status | Gap Explanation (Why Not Met) | What Must Be Fulfilled (Actionable Steps) |
| :--- | :---: | :--- | :--- |
| **ISO/IEC 27001** (Access Control, Secrets, Logging, DevSecOps) | MET / PARTIAL / NOT MET | Plain-language explanation of the gap found (or "All baseline controls verified"). | Concrete actions required to fulfill this standard. |
| **SOC 2 Type II** (Security, Availability, Integrity, Confidentiality) | MET / PARTIAL / NOT MET | ... | ... |
| **PCI-DSS v4.0** (Payment Tokenization, Webhook Integrity, Checkout CSP) | MET / PARTIAL / NOT MET / N/A | ... | ... |
| **NIST CSF 2.0 & Zero Trust** (Explicit Verification, Attack Surface, Response) | MET / PARTIAL / NOT MET | ... | ... |
| **Privacy (GDPR / UU PDP)** (Data Minimization, Consent UX, Deletion Rights) | MET / PARTIAL / NOT MET | ... | ... |

---

## 8. Prioritized Remediation Roadmap
- **P0 — Immediate (0–7 Days):** Critical & High findings.
- **P1 — Short-Term (8–30 Days):** Medium findings, CI/CD SAST/SCA gates, Security UX fixes.
- **P2 — Strategic (31–90 Days):** Architecture hardening, monitoring/SIEM, closing remaining ISO 27001 / SOC 2 / PCI-DSS / Privacy gaps.
```

---

## Template 2: Bahasa Indonesia (`Report_<YYYY-MM-DD>_<target-slug>_ID.md`)

```markdown
# Laporan Audit Keamanan Siber (Cyber Security Assessment) — <Nama Target>

**Tanggal Audit:** <YYYY-MM-DD>  
**Target / Ruang Lingkup:** <Repo / URL / Aplikasi Mobile / Infrastruktur>  
**Tech Stack:** <Bahasa Pemrograman, Framework, Platform Mobile, Database, Cloud>  
**Jenis Pengujian:** <White-Box / Grey-Box / Black-Box / Full-Stack>  
**Postur Keamanan Keseluruhan:** <KRITIS / RISIKO TINGGI / SEDANG / KUAT> (Skor: <XX>/100)

---

## 1. Ringkasan Eksekutif
- Ringkasan 3–5 kalimat mengenai kondisi keamanan keseluruhan, risiko paling kritikal, serta kekuatan sistem yang sudah baik.
- **Tabel Distribusi Tingkat Keparahan (Severity):**

| Tingkat Keparahan | Rentang CVSS v3.1 | Jumlah | Target Waktu Perbaikan |
| :--- | :--- | :---: | :--- |
| **Kritis (Critical)** | 9.0 – 10.0 | 0 | Perbaiki dalam 24–72 jam |
| **Tinggi (High)** | 7.0 – 8.9 | 0 | Perbaiki dalam 7 hari |
| **Sedang (Medium)** | 4.0 – 6.9 | 0 | Perbaiki dalam 30 hari |
| **Rendah (Low)** | 0.1 – 3.9 | 0 | Perbaiki dalam 60–90 hari |
| **Informasional** | 0.0 | 0 | Penguatan / Best Practice |

---

## 2. Ruang Lingkup, Metodologi & Log Eksekusi
- **Aset dalam Ruang Lingkup:** daftar repositori, endpoint, aplikasi mobile, database, dan konfigurasi yang diaudit.
- **Batasan / Di Luar Ruang Lingkup:** area yang tidak diuji atau batasan lingkungan produksi.
- **Standar Referensi:** OWASP WSTG, OWASP API Top 10, OWASP MASVS/MASTG, OWASP LLM Top 10, ISO/IEC 27001, SOC 2 Type II, PCI-DSS v4.0, NIST CSF / Zero Trust, GDPR, UU PDP, CWE, CVSS v3.1.
- **Log Eksekusi:** ringkasan pemindaian statis, pengujian `curl`, audit dependensi, dan review kode manual.

---

## 3. Kartu Skor 6 Pilar Utama

| Pilar Utama | Status | Temuan (K/T/S/R/I) | Observasi Utama |
| :--- | :---: | :---: | :--- |
| **1. Autentikasi & Sesi (Auth)** | LULUS / PERINGATAN / GAGAL | 0/0/0/0/0 | ... |
| **2. Keamanan API (API)** | LULUS / PERINGATAN / GAGAL | 0/0/0/0/0 | ... |
| **3. Pengujian HTTP & Transport (cURL)** | LULUS / PERINGATAN / GAGAL | 0/0/0/0/0 | ... |
| **4. Keamanan Database (Database)** | LULUS / PERINGATAN / GAGAL | 0/0/0/0/0 | ... |
| **5. Keamanan UX (Security UX)** | LULUS / PERINGATAN / GAGAL | 0/0/0/0/0 | ... |
| **6. SQL Injection & Injeksi Lainnya (SQLi)** | LULUS / PERINGATAN / GAGAL | 0/0/0/0/0 | ... |

---

## 4. Cakupan Domain Lanjutan (Matriks 220 Skill Cyber Security Engineer)
Tabel ringkasan seluruh domain lanjutan yang relevan (Mobile Android/iOS/Flutter/RN/Ionic/MAUI, Backend Multi-Bahasa, Kriptografi, Cloud, Container/K8s, DevSecOps/Supply Chain, Jaringan, AI/LLM, Logika Bisnis, Logging & Kepatuhan) beserta ID skill (`#001`–`#220`) yang diperiksa.

---

## 5. Detail Temuan Kerentanan (Diurutkan dari Tingkat Keparahan Tertinggi)

### [SEC-001] <Judul Temuan>
- **Tingkat Keparahan:** Kritis / Tinggi / Sedang / Rendah / Informasional
- **Status Verifikasi:** `Terkonfirmasi (Confirmed)` / `Potensial (Perlu Verifikasi Manual)`
- **Skor CVSS v3.1:** `<Skor>` (`CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...`)
- **Pilar / Domain:** mis. SQL Injection (`#067`, `#071`)
- **Klasifikasi:** `CWE-89` | `OWASP A03:2021`
- **Lokasi Terdampak:** `path/to/file.ts#L42-L55` atau `POST /api/v1/search`
- **Deskripsi & Akar Masalah:** Penjelasan teknis yang jelas mengenai celah dan penyebabnya.
- **Bukti / Proof of Concept (Disensor/Aman):**
  ```bash
  # Perintah cURL atau cuplikan kode aman
  ```
- **Dampak Keamanan:** Dampak bisnis dan teknis apabila celah dieksploitasi.
- **Rekomendasi Perbaikan (Sebelum → Sesudah):**
  ```diff
  - kode rentan
  + kode perbaikan
  ```
- **Langkah Verifikasi:** Perintah uji atau `curl` untuk memastikan perbaikan berhasil.

---

## 6. Log Verifikasi cURL, DNS & Header Keamanan
Tabel hasil probing setiap endpoint: kode HTTP, TLS/HSTS, CSP, CORS, flag cookie, eksposur header server/source map, pengecekan file sensitif, serta rekaman DNS/email (`SPF`, `DMARC`, `CAA`).

---

## 7. Kesiapan Standar Keamanan Enterprise & Big Tech (ISO 27001, SOC 2, PCI-DSS, NIST/Zero Trust, Privasi)
> *Catatan: Untuk setiap standar yang berstatus **SEBAGIAN** atau **BELUM TERPENUHI**, tabel ini menjelaskan dengan bahasa sederhana apa yang masih kurang saat ini serta syarat konkret apa saja yang harus dipenuhi agar standar tersebut tercapai.*

| Standar & Area Kontrol | Status | Keterangan (Mengapa Belum Terpenuhi) | Yang Harus Dipenuhi (Langkah Konkret) |
| :--- | :---: | :--- | :--- |
| **ISO/IEC 27001** (Kontrol Akses, Rahasia/Secrets, Logging, DevSecOps) | TERPENUHI / SEBAGIAN / BELUM TERPENUHI | Penjelasan lugas mengenai celah/kekurangan yang ditemukan (atau "Seluruh kontrol dasar telah terpenuhi"). | Langkah konkret yang wajib dilakukan agar kontrol ini terpenuhi. |
| **SOC 2 Type II** (Keamanan, Ketersediaan, Integritas Proses, Kerahasiaan) | TERPENUHI / SEBAGIAN / BELUM TERPENUHI | ... | ... |
| **PCI-DSS v4.0** (Tokenisasi Pembayaran, Integritas Webhook, CSP Checkout) | TERPENUHI / SEBAGIAN / BELUM TERPENUHI / N/A | ... | ... |
| **NIST CSF 2.0 & Zero Trust** (Verifikasi Eksplisit, Permukaan Serangan, Respons) | TERPENUHI / SEBAGIAN / BELUM TERPENUHI | ... | ... |
| **Privasi Data (GDPR / UU PDP)** (Minimisasi Data, UX Persetujuan, Hak Hapus) | TERPENUHI / SEBAGIAN / BELUM TERPENUHI | ... | ... |

---

## 8. Peta Jalan Perbaikan Prioritas (Remediation Roadmap)
- **P0 — Segera (0–7 Hari):** Seluruh temuan Kritis & Tinggi.
- **P1 — Jangka Pendek (8–30 Hari):** Temuan Sedang, integrasi SAST/SCA di CI/CD, perbaikan Security UX.
- **P2 — Strategis (31–90 Hari):** Penguatan arsitektur, pemantauan/SIEM, serta penutupan celah kepatuhan ISO 27001 / SOC 2 / PCI-DSS / UU PDP.
```
