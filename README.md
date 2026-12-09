# Quantum Readiness Inspector (Chrome Extension & CLI)

[![Install from Chrome Web Store](https://img.shields.io/chrome-web-store/v/cmbdhhdilepfcndlalhjoialbfllcblg?label=Install%20from%20Chrome%20Web%20Store&logo=chromewebstore&logoColor=white&color=0b57d0)](https://chromewebstore.google.com/detail/quantum-readiness-inspect/cmbdhhdilepfcndlalhjoialbfllcblg)

A Manifest V3 Chrome Extension and companion `curl` CLI script ([`quantum-grade.sh`](quantum-grade.sh)) that evaluate live TLS / QUIC handshakes and X.509 certificate chains for **Post-Quantum Cryptography (PQC) readiness**. Both tools implement the shared formal scoring contract in [`GRADING_SPEC.md`](GRADING_SPEC.md) (`v1.0`) so extension and CLI grades never drift.

---

## Features

- **Instant Toolbar Popup Scan (No Reload Needed)**:
  Attaches `chrome.debugger` to enable the `Network` domain, fetches the raw DER X.509 certificate chain via `Network.getCertificate`, triggers a zero-reload `HEAD` probe (bypassing cache/ServiceWorker) to capture `securityDetails`, and immediately detaches so Chrome's debugger infobar does not linger.
- **Pure-JS ASN.1 DER X.509 Certificate Chain Parser**:
  Extracts exact server certificate public key algorithm, bit size / elliptic curve (`RSA 2048/4096`, `ECDSA P-256/P-384/P-521`, `Ed25519`), signature algorithm, and Post-Quantum / Hybrid X.509 OIDs (NIST FIPS 204 `ML-DSA-44/65/87`, FIPS 205 `SLH-DSA`, `Falcon`/`FN-DSA`, and IETF Composite ML-DSA).
- **All-Origins Website Audit**:
  Click **All Origins ↻** in the popup (or inspect live in the DevTools **Quantum** panel) to audit every CDN, API, and third-party origin loaded by the page.
- **Dedicated Chrome DevTools `"Quantum"` Panel**:
  Works right alongside Chrome's built-in **Security** and **Network** tabs using `chrome.devtools.network` HAR `_securityDetails` streaming—and automatically syncs with the toolbar popup even while DevTools holds the tab's debugger lock.
- **Optional Auto-Badge Mode**:
  Toggle **"Auto-grade badge on load"** in the popup footer to automatically display live grade badges (`A+`, `A`, `C`, `F`) on the toolbar icon as you browse.

---

## Quantum Readiness Grading & Extra Credit Rubric

Full mathematical point rules, deduction precedents, Extra Credit eligibility gates, and ClientHello parity profiles are formalized in [`GRADING_SPEC.md`](GRADING_SPEC.md).

### Base Score (`0 – 100` points)

| Component | Max Points | Scoring Rules |
| :--- | :---: | :--- |
| **1. Key Exchange (KEM)** | **55** | **55**: Standardized FIPS 203 / RFC 10024 PQC (`X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM1024`)<br>**52**: Alternative PQC KEM (`FrodoKEM`, `BIKE`, `HQC`, `NTRU`)<br>**48**: Pre-standard draft PQC (`X25519Kyber768Draft00`, `CECPQ2`) or Category-1 `ML-KEM-512`<br>**18**: Stronger classical ephemeral (`P-384`, `P-521`, `X448`, `FFDHE-3072+`) — *Classical base score capped at `63` (`D`)*<br>**14**: 256-bit / 2048-bit classical ephemeral (`P-256`, `X25519`, `FFDHE-2048`) — *Shrinking quantum margins & exposed to Harvest-Now-Decrypt-Later*<br>**10**: Broken `SIKE`<br>**0**: Static RSA / non-ephemeral / unencrypted |
| **2. Transport Protocol** | **20** | **20**: `TLS 1.3` or `QUIC` (`HTTP/3` over TLS 1.3)<br>**10**: `TLS 1.2`<br>**0**: `TLS 1.1` / `1.0` / `SSL` / Plain `HTTP` *(Hard `F` override)* |
| **3. Symmetric Cipher** | **15** | **15**: Modern AEAD (`AES_256_GCM`, `CHACHA20_POLY1305`, `AES_128_GCM`, `AES_CCM`)<br>**5**: Legacy CBC mode<br>**0**: Broken (`3DES`, `DES`, `RC4`, `NULL`, `EXPORT`, `MD5` MAC) |
| **4. Certificate & CA Chain** | **10** | **10**: Valid PQC / Merkle Tree Certificate (`ML-DSA`, `SLH-DSA`, `FN-DSA`, Composite, IETF `MTC`) OR classical `P-384+` / `RSA-3072+` leaf & CA chain<br>**Deductions from `10` (min floor `2`)**: `-2` transitional leaf (`RSA-2048`, `P-256`, `Ed25519`); `-4` `ECDSA P-256` CA in chain *(Chrome 164 distrusts public `P-256` CAs on March 15, 2027)* **or** `-1` `RSA-2048` CA in chain; `-1` unverified raw leaf modulus<br>**5**: Passive mixed-content warning<br>**0**: Untrusted, expired, `SHA-1`/`MD5` signature in chain, `RSA < 2048`, `ECC < 224`, or active mixed content *(Hard `F` override)* |

### Extra Credit (`+0` to `+25` Bonus Points above Base Score, Unlocking `A+`)

A website with **`TLS 1.3` + `X25519MLKEM768` + `AES_128_GCM` + strong `P-384` / `RSA-3072+` certificate** earns **`100/100` (Grade `A`)** (`98/100` Grade `A` with a transitional `RSA-2048` or `EC-256` certificate). Extra Credit rewards higher security margins and Phase-2 post-quantum authentication on quantum-ready connections:

- **`+10 pts` — NIST Category 5 KEM (`ML-KEM-1024`)**: Negotiating `SecP384r1MLKEM1024`, `X448MLKEM1024`, or `MLKEM1024`.
- **`+5 pts` — AES-256 Grover-Resistant Symmetric Cipher**: Negotiating `AES_256_GCM` / `TLS_AES_256_GCM_SHA384` (~128-bit post-quantum strength against Grover's search algorithm paired with `SHA-384` HKDF; `ChaCha20-Poly1305` earns full `15/15` base AEAD points without Extra Credit).
- **`+10 pts` — Post-Quantum Server Certificate**: Server authenticates with a post-quantum or composite hybrid X.509 certificate (`ML-DSA`, `SLH-DSA`, `FN-DSA`, Composite ML-DSA).

### Letter Grades (Classic Plus/Minus Scale)

- **`A+`** (`97–125`, **requires Extra Credit > 0**): Quantum Ready + Extra Credit
- **`A`** (`93–96`, plus `97–100` when Extra Credit = `0`): Quantum Ready — Top Standard Grade
- **`A-`** (`90–92`): Quantum Ready (e.g., Draft Kyber / Category-1 PQC or CA chain deductions)
- **`B+`** (`87–89`) / **`B`** (`83–86`) / **`B-`** (`80–82`): Partial Quantum Readiness (PQC with cipher or mixed-content warnings)
- **`C+`** (`77–79`) / **`C`** (`73–76`) / **`C-`** (`70–72`): Transitional Posture
- **`D+`** (`67–69`) / **`D`** (`63–66`) / **`D-`** (`60–62`): Classical Modern (`TLS 1.3` + `P-384+` ECDHE — Not Quantum Ready)
- **`F`** (`< 60`, or broken cert / obsolete SSL–TLS 1.1 / plain `HTTP`): Not Quantum Ready (includes 256-bit classical `TLS 1.3`, `TLS 1.2`, and unencrypted `HTTP`)

---

## Installation (Load Unpacked in Chrome)

1. Open Google Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (toggle in the top-right corner).
3. Click **Load unpacked** and select the **`extension/`** subdirectory (`quantum-readiness-inspector-extension/extension`).
4. Pin **Quantum Readiness Inspector** in the Chrome toolbar.
5. Visit sites to test:
   - Quantum-ready sites (`A` / `A+`): `https://pq.cloudflareresearch.com`, `https://pqc.ninja`, `https://csrc.nist.gov`, `https://www.google.com`
   - Classical-only sites (`D` / `F`): sites running TLS 1.3/1.2 with classical `X25519` or `P-256` only (e.g. `https://github.com`).
6. Optional: Open Chrome DevTools (`Cmd+Option+I` / `F12`) and switch to the **Quantum** tab to audit all page origins live.

---

## Command-Line Grader (`quantum-grade.sh`)

[`quantum-grade.sh`](quantum-grade.sh) grades any URL from the terminal using `curl` + `openssl` according to [`GRADING_SPEC.md`](GRADING_SPEC.md), outputting a clean, plain-ASCII line-by-line grading report (no ANSI color codes or emojis).

### Prerequisite: Post-Quantum-Ready `curl`

Stock macOS `/usr/bin/curl` links against `LibreSSL`, which lacks NIST FIPS 203 `ML-KEM`. `quantum-grade.sh` checks the TLS backend on startup and fails immediately with installation instructions if `curl` is not PQC-capable.

On macOS, install Homebrew's OpenSSL-backed `curl` (`quantum-grade.sh` automatically detects Homebrew's keg-only binary at `/opt/homebrew/opt/curl/bin/curl` or `/usr/local/opt/curl/bin/curl`):

```bash
brew install curl
```

### Usage

Both the extension and [`quantum-grade.sh`](quantum-grade.sh) grade **the connection as jointly negotiated by client and server**. By default, `quantum-grade.sh` sends stock Chrome's `ClientHello` preferences, and provides client-behavior flags to strengthen, weaken/downgrade, or customize what the client requests:

```bash
# Default: grade the connection using stock Chrome ClientHello preferences
./quantum-grade.sh https://www.google.com/

# Strengthen client preferences (prefer ML-KEM-1024 and AES-256-GCM)
./quantum-grade.sh --prefer-mlkem1024 --prefer-aes256 https://www.google.com/

# Simulate a mobile / non-AES-NI client preferring ChaCha20-Poly1305
./quantum-grade.sh --prefer-chacha20 https://www.cloudflare.com/

# Simulate a legacy non-PQC or TLS 1.2-only client to audit downgrade posture
./quantum-grade.sh --no-pqc https://www.google.com/
./quantum-grade.sh --tls12-only --prefer-cbc https://www.google.com/

# Strict PQC-only / TLS 1.3-only handshake (fails if server falls back to classical or TLS 1.2)
./quantum-grade.sh --pqc-only --tls13-only https://pq.cloudflareresearch.com/

# Arbitrary custom OpenSSL group / cipher lists or JSON output
./quantum-grade.sh --curves P-384:P-256 --tls13-ciphers TLS_AES_256_GCM_SHA384 https://csrc.nist.gov/
./quantum-grade.sh --json https://csrc.nist.gov/
```

---

## Automated Builds, Self-Hosting & Chrome Web Store Publishing

On every push to `main`, [`.github/workflows/publish.yaml`](.github/workflows/publish.yaml):
1. Runs `python3 tests/run-tests.py`.
2. Updates `extension/manifest.json` to a Chrome-valid timestamp version (`YYYY.MMDD.HHMM.SS` without leading zeros).
3. Builds an **unsigned** `hosted/extension.zip` (and uploads it as a GitHub Actions workflow artifact) ready for the Chrome Web Store.
4. When `EXTENSION_KEY` is configured, packs a signed `hosted/extension.crx` and updates `hosted/update.xml` for GitHub Pages / enterprise force-install auto-updates.

### 1. Self-Hosted / Enterprise CRX Setup (`EXTENSION_KEY`)

Generate a 2048-bit PKCS#8 private key (keep it safe and out of Git):

```bash
openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt -out key.pem
```

Add it as the `EXTENSION_KEY` repository secret (e.g. via GitHub CLI):

```bash
gh secret set EXTENSION_KEY -R jay0lee/quantum-readiness-inspector-extension < key.pem
```

Preview your derived 32-character Chrome Extension ID locally with:

```bash
./get-extension-id.sh key.pem
```

### 2. Chrome Web Store Publishing (Verified CRX or Unsigned `.zip` via CWS API v2)

1. **Initial Listing (One-Time Manual Upload):** Upload `hosted/extension.zip` once in the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole) to create the item and obtain `CWS_PUBLISHER_ID` and `CWS_EXTENSION_ID`.
2. **Verified CRX Uploads (Recommended):** Under **Package → Verified CRX uploads** in the CWS Developer Dashboard, click **Opt in** and paste the PEM public key corresponding to `EXTENSION_KEY` (`openssl rsa -in key.pem -pubout`). [`.github/workflows/publish-cws.yaml`](.github/workflows/publish-cws.yaml) signs CWS uploads with `EXTENSION_KEY` (`package_format=signed_crx`) by default.
3. **Automated Updates ([`.github/workflows/publish-cws.yaml`](.github/workflows/publish-cws.yaml)):**
   - Set `CWS_PUBLISHER_ID` and `CWS_EXTENSION_ID` in GitHub Secrets or Variables.
   - Configure authentication using **either**:
     - **Workload Identity Federation / Service Account:** `CWS_WIF_PROVIDER` + `CWS_SERVICE_ACCOUNT` (or `CWS_SERVICE_ACCOUNT_JSON`), **or**
     - **OAuth 2.0 Refresh Token:** `CWS_CLIENT_ID`, `CWS_CLIENT_SECRET`, and `CWS_REFRESH_TOKEN`.
   - Trigger **Actions → Publish to Chrome Web Store** (`upload_only` draft, `default_publish`, or `staged_publish`), or publish a GitHub Release.
   - **Automatic Version Tags (`v<version>`):** When publishing (`default_publish`, `staged_publish`, `release`, or `upload_only` with `create_tag=always`), the workflow automatically creates and pushes an annotated Git tag `v<version>` (e.g. `v2026.1208.1329.7`) and links the diff against the previous CWS release tag in the Actions summary.

---

## Running Automated Tests

```bash
python3 tests/run-tests.py
```
