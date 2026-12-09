# Quantum Readiness Grading Specification (`v1.0`)

This document is the **single source of truth** for scoring TLS / QUIC connections and X.509 certificate chains across both implementations in this repository:

1. **Chrome Extension:** `extension/src/shared/grader.js` and `extension/src/shared/x509.js`
2. **CLI Bash Script:** `quantum-grade.sh`

Any future change to point allocations, deductions, Extra Credit rules, or letter-grade cutoffs **must** update this specification first and be verified against both implementations in `tests/run-tests.py`.

---

## 1. Score Model Overview

### 1.1 Core Principle: Grading the Negotiated Client-Server Connection

Both implementations grade **the actual TLS / QUIC connection as jointly negotiated by the client and the server**, rather than an abstract server-only capability ceiling:

- A TLS session's protocol version, key-exchange group, and symmetric cipher are determined together by what the **client advertises and prefers** in its `ClientHello` and whether the **server honors client preference or enforces server preference**.
- Outside enterprise administrators configuring browser policies (or CLI users overriding client flags), real-world users rely on default client negotiation. Grading the negotiated connection therefore reflects the actual cryptographic posture protecting live traffic.
- In the **Chrome Extension**, the client is the running Chrome instance (using stock Chrome defaults or active Chrome Enterprise policies).
- In **`quantum-grade.sh`**, the client defaults to stock Chrome's `ClientHello` preferences for 1:1 baseline parity, and provides CLI flags (Section 5) to strengthen, weaken, or customize client negotiation behavior (e.g., preferring `ML-KEM-1024` or `AES-256-GCM`, preferring `ChaCha20` or legacy `CBC`, disabling PQC via `--no-pqc`, or restricting transport to `--tls12-only` or `--tls13-only`).

Every inspectable network connection is evaluated on a **100-point Base Rubric** across four pillars, plus up to **+25 Extra Credit points** for defense-in-depth post-quantum margins:

| Component | Maximum Points | Purpose |
| :--- | :---: | :--- |
| **1. Key Exchange (KEM)** | `55` | Resistance of session key establishment to Shor's algorithm and Harvest-Now-Decrypt-Later (HNDL) |
| **2. Transport Protocol** | `20` | Encrypted TLS 1.3 / QUIC handshake capable of carrying post-quantum key shares |
| **3. Symmetric Cipher** | `15` | Authenticated encryption (AEAD) and effective bit security under Grover's search algorithm |
| **4. Server Certificate & CA Chain** | `10` | Certificate trust, leaf key margin, CA chain key sizes (including Chrome's March 2027 `P-256` CA distrust), and PQC/MTC authentication |
| **Base Score Subtotal** | **`100`** | Sum of Pillars 1–4 (capped at `63` if `quantumReady == false`) |
| **Extra Credit Bonus** | **`+25`** | `+10` Category 5 `ML-KEM-1024`, `+5` `AES-256` AEAD cipher (`AES-256-GCM` / `TLS_AES_256_GCM_SHA384`), `+10` PQC / Merkle Tree Certificate |
| **Maximum Total Score** | **`125`** | Reported as `<totalScore>/100` (e.g., `105/100`) |

### 1.2 Classical Key-Exchange Base Score Cap

A connection without post-quantum key exchange remains exposed to Harvest-Now-Decrypt-Later (HNDL) traffic recording regardless of its symmetric cipher or certificate key size. Therefore:

- If `keyExchange.quantumReady == false`, `baseScore = min(63, kexPoints + protocolPoints + cipherPoints + certPoints)`.
- Note: Under the pillar maximums for classical key exchange (`18 + 20 + 15 + 10 = 63`), classical connections naturally peak at `63/100` (`D`).

### 1.3 Extra Credit Eligibility Gate

Extra Credit points are **only awarded** when all four baseline security invariants hold:

1. `keyExchange.quantumReady == true` (standardized or recognized post-quantum KEM negotiated)
2. `protocol.isObsolete == false` (not SSLv2/SSLv3/TLS 1.0/TLS 1.1, and not cleartext HTTP)
3. `cipher.points > 0` (not a broken/null/export cipher)
4. `certificate.isBrokenSecurity == false` (valid, trusted certificate chain with no weak signature or active mixed content)

If any invariant is `false`, `extraCreditPoints = 0` even if an individual Extra Credit property (such as a 256-bit cipher) is present.

---

## 2. Pillar Scoring & Deduction Rules

### 2.1 Pillar 1 — Key Exchange (`0` to `55` points)

Normalize the concatenated key-exchange group and algorithm string by uppercasing and removing `-`, `_`, and whitespace (`norm`). Evaluate in exact top-to-bottom precedence:

| Precedence | Match Condition (`norm`) | `quantumReady` | `isCategory5Kem` | Points | Classification |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | Contains `MLKEM1024` (e.g., `SecP384r1MLKEM1024`, `X448MLKEM1024`, `MLKEM1024`) | `true` | `true` | **`55`** | NIST FIPS 203 Category 5 ML-KEM (hybrid or pure) |
| 2 | Contains `MLKEM768` (e.g., `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM768`) | `true` | `false` | **`55`** | NIST FIPS 203 Category 3 ML-KEM (hybrid or pure) |
| 3 | Contains `MLKEM512` | `true` | `false` | **`48`** | NIST FIPS 203 Category 1 ML-KEM (`-7` margin deduction) |
| 4 | Contains `SIKE` | `false` | `false` | **`10`** | Classically broken SIKE candidate |
| 5 | Contains `KYBER` or `CECPQ2` (or `FRODO`/`BIKE`/`HQC`/`NTRU` with `DRAFT`) | `true` | `false` | **`48`** | Pre-FIPS 203 draft post-quantum KEM (`-7` draft deduction) |
| 6 | Contains `FRODO`, `BIKE`, `HQC`, or `NTRU` (non-draft) | `true` | `false` | **`52`** | Alternative post-quantum KEM (`-3` non-FIPS deduction) |
| 7 | Classical ephemeral DH with `P384`, `SECP384`, `P521`, `SECP521`, `X448`, `FFDHE3072`, or `FFDHE4096` | `false` | `false` | **`18`** | Stronger classical ephemeral DH (wider classical margin, still Shor-vulnerable) |
| 8 | Classical ephemeral DH with `X25519`, `P256`, `SECP256R1`, `PRIME256V1`, `FFDHE2048`, `ECDHE`, `FFDHE`, or `DHE` | `false` | `false` | **`14`** | 256-bit ECC / 2048-bit DH classical ephemeral KEX (narrowing quantum margin, Shor-vulnerable) |
| 9 | Static `RSA`, non-ephemeral key transport, or empty/unreported KEX | `false` | `false` | **`0`** | Lacks forward secrecy and post-quantum protection |

---

### 2.2 Pillar 2 — Transport Protocol (`0` to `20` points)

| Precedence | Negotiated Protocol | `isModernTls13` | `isObsolete` | Points | Notes |
| :---: | :--- | :---: | :---: | :---: | :--- |
| 1 | `TLS 1.3`, `TLSv1.3`, `QUIC`, or `HTTP/3` | `true` | `false` | **`20`** | Encrypted handshake supporting post-quantum key shares |
| 2 | `TLS 1.2` or `TLSv1.2` | `false` | `false` | **`10`** | Legacy handshake (`-10` deduction; browsers require TLS 1.3 for `ML-KEM`) |
| 3 | `TLS 1.1`, `TLS 1.0`, `SSLv3`, `SSLv2` | `false` | `true` | **`0`** | Deprecated transport; triggers Hard `F` override |
| 4 | Unencrypted `HTTP` or none | `false` | `true` | **`0`** | No transport encryption; triggers Hard `F` override |

---

### 2.3 Pillar 3 — Symmetric Cipher (`0` to `15` points)

Note: Hash suffixes in TLS 1.3 / 1.2 cipher suite names (such as `_SHA256` in `TLS_AES_128_GCM_SHA256` or `-SHA256` in `ECDHE-RSA-AES128-GCM-SHA256`) identify the HKDF/PRF hash function and have **no relation** to either elliptic-curve `P-256` or symmetric cipher key length. Implementations **must strip trailing `[-_]SHA(1|224|256|384|512)$` before inspecting the bulk cipher name for `128` vs. `256`** so `TLS_AES_128_GCM_SHA256` is classified as a **128-bit** cipher (`+0` Extra Credit), never a 256-bit cipher.

| Precedence | Negotiated Cipher & MAC | `isAead` | `is256BitStrong` (Earns `+5` EC) | Effective Grover Strength | Points |
| :---: | :--- | :---: | :---: | :---: | :---: |
| 1 | Empty / none | `false` | `false` | `0` bits | **`0`** |
| 2 | Contains `RC4`, `3DES`, `DES`, `NULL`, `EXPORT`, or MAC is `MD5` | `false` | `false` | `<= 56` bits | **`0`** |
| 3 | `AES-256` AEAD (`AES_256_GCM`, `TLS_AES_256_GCM_SHA384`, `AES_256_CCM`) | `true` | `true` | `~128` bits (`SHA-384` HKDF in TLS 1.3) | **`15`** |
| 4 | `ChaCha20-Poly1305` AEAD (`TLS_CHACHA20_POLY1305_SHA256`, `CHACHA20_POLY1305`) | `true` | `false` | `~128` bits (`SHA-256` HKDF; `+0` EC) | **`15`** |
| 5 | 128-bit AEAD (`AES_128_GCM`, `TLS_AES_128_GCM_SHA256`, `AES_128_CCM`) | `true` | `false` | `~64` bits | **`15`** |
| 6 | Non-AEAD block cipher (e.g., `AES_128_CBC`, `AES_256_CBC`, `AES128-SHA`, `ECDHE-RSA-AES256-SHA384`) | `false` | `false` | `64–128` bits (non-AEAD) | **`5`** |

---

### 2.4 Pillar 4 — Server Certificate & CA Chain (`0` to `10` points)

Certificate chain nodes are ordered `[0]` = Leaf (end-entity server certificate) and `[1..N-1]` = Intermediate and server-sent Root/Cross-Signed CA certificates.

#### Step A: Hard Trust & Integrity Failures (`0` points, `isBrokenSecurity = true`)
A certificate immediately scores **`0 / 10`** and triggers the Hard `F` override if **any** of the following hold:
1. TLS certificate verification failed (untrusted root, hostname mismatch, revoked, or network cert error).
2. Leaf certificate is expired (`validTo < now`) or not yet valid (`validFrom > now + 300s`).
3. **Any** certificate in the chain uses a broken hash signature (`MD2`, `MD4`, `MD5`, or `SHA-1`, e.g., `sha1WithRSAEncryption`, `ecdsa-with-SHA1`).
4. Leaf public key is critically undersized (`RSA < 2048` bits or `ECC < 224` bits).
5. Page loaded active mixed content (`ran-mixed-content` / `insecure-input-events` in browser environments).

#### Step B: Passive Mixed Content (`5` points)
If `isBrokenSecurity == false` and the browser reports passive mixed content (`securityState == "neutral"` / `displayed-mixed-content`), Pillar 4 scores **`5 / 10`**.

#### Step C: Post-Quantum / Hybrid / Merkle Tree Certificate (`10` points, `isPostQuantumCert = true`)
If `isBrokenSecurity == false` and the leaf certificate uses a recognized post-quantum signature, public key, or proof OID — including NIST FIPS 204 `ML-DSA` (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `HashML-DSA`), NIST FIPS 205 `SLH-DSA`, `FN-DSA` (`Falcon`), IETF Composite `ML-DSA`, draft `Dilithium`, or IETF PLANTS Merkle Tree Certificates (`1.3.6.1.5.5.7.6.67`, `1.3.6.1.5.5.7.6.36`, `1.3.6.1.4.1.44363.47.0`) — Pillar 4 scores **`10 / 10`** and sets `isPostQuantumCert = true`.

#### Step D: Classical Trusted Certificate Base & Deductions (`2` to `10` points)
Otherwise, start from an initial classical certificate score and apply **separate Leaf and CA-Chain deductions**:

1. **Initial Classical Score:**
   - **`10` points** when the leaf public key algorithm and bit size are verified (via X.509 DER/PEM parsing or curve-specific TLS `SignatureScheme` such as `ecdsa_secp256r1_sha256` / `ecdsa_secp384r1_sha384`).
   - **`9` points** (`-1` unverified-size penalty) when raw leaf key size is unavailable (e.g., `rsa_pss_rsae_*` handshake scheme without DER chain, or browser metadata without key details).
2. **Leaf Transitional Key-Size Deduction (`-2` points):**
   - Deduct **`2` points** if the leaf public key is classical with a transitional 112–128-bit security margin:
     - `RSA` with `2048 <= bits < 3072` (e.g., `RSA-2048`), **or**
     - `ECC` / `EdDSA` with `224 <= bits < 384` (e.g., `ECDSA P-224`, `ECDSA P-256` / `prime256v1` / `secp256r1`, `Ed25519`).
   - **No leaf deduction (`0`)** for `RSA >= 3072` bits (e.g., `RSA-3072`, `RSA-4096`), `ECC >= 384` bits (`P-384`, `P-521`), or `Ed448`.
3. **CA Chain Key-Size Deduction (`-4` or `-1` points, mutually exclusive — worst CA link governs):**
   - Inspect all non-PQC CA certificates in `chain[1..N-1]` (or, if raw chain bytes were unavailable in browser metadata, look up `issuer` CN in the Known WebPKI Issuing CA Registry):
   - **`-4` points (`hasP256CaInChain = true`):** Applied if **any** CA in the chain uses an `ECC` / `EdDSA` public key with `bits <= 256` (e.g., `ECDSA P-256` intermediate CAs such as Google Trust Services `WE1`–`WE5`, Sectigo `E36`, Cloudflare `ECC CA-3`, Amazon `ECDSA 256 M01`–`M04`). Also raises the **`P-256` CA Distrust Warning** (Chrome Root Program policy scheduled to distrust public `ECDSA P-256` CAs in Chrome 164 on March 15, 2027).
   - **`-1` point (`hasRsa2048CaInChain = true`, `else if` no `P-256` CA is present):** Applied if **any** CA in the chain uses an `RSA` public key with `2048 <= bits < 3072` (e.g., Google Trust Services `WR1`–`WR5`, Let's Encrypt `R3`/`R10`–`R14`/`YR1`–`YR3`, Sectigo `R36`, Amazon `RSA 2048 M01`–`M04`).
   - **No CA deduction (`0`)** when all CAs in the chain use `ECDSA P-384`/`P-521` (e.g., Let's Encrypt `E1`–`E9` / `YE1`–`YE3`, DigiCert `G3`) or `RSA >= 3072` bits (e.g., `RSA-4096`).
4. **Floor:**
   - `certPoints = max(2, score)` — a valid, browser-trusted certificate never drops below `2 / 10`.

##### Common Classical Certificate Point Examples
- `P-384` or `RSA-4096` leaf + `P-384` or `RSA-4096` CA chain: `10 - 0 - 0 = 10/10`
- `P-384` or `RSA-4096` leaf + `RSA-2048` intermediate CA: `10 - 0 - 1 = 9/10`
- `P-256` or `RSA-2048` leaf + `P-384` or `RSA-4096` CA chain: `10 - 2 - 0 = 8/10`
- `P-256` or `RSA-2048` leaf + `RSA-2048` intermediate CA: `10 - 2 - 1 = 7/10`
- `P-384` or `RSA-4096` leaf + `ECDSA P-256` intermediate CA: `10 - 0 - 4 = 6/10` *(+ `P-256` CA Distrust Warning)*
- `P-256` or `RSA-2048` leaf + `ECDSA P-256` intermediate CA: `10 - 2 - 4 = 4/10` *(+ `P-256` CA Distrust Warning)*

---

## 3. Extra Credit Rules (`0` to `+25` bonus points)

Standard `X25519MLKEM768` + `TLS 1.3` + `AES-128-GCM` + strong `P-384`/`RSA-3072+` chain earns **`100/100` (Grade `A`)**. Unlocking **Grade `A+`** requires earning at least one Extra Credit bonus while eligible (Section 1.2):

| Extra Credit ID | Title | Points | Condition (`met`) | Awarded (`awarded`) |
| :--- | :--- | :---: | :--- | :---: |
| `mlkem1024` | **Category 5 KEM (`ML-KEM-1024`)** | **`+10`** | `keyExchange.isCategory5Kem == true` | `eligible && met` |
| `cipher256` | **AES-256 Grover-Resistant Cipher** | **`+5`** | `cipher.is256BitStrong == true` (`AES-256-GCM` / `TLS_AES_256_GCM_SHA384` / `AES-256-CCM`; excludes `ChaCha20-Poly1305`) | `eligible && met` |
| `pqcert` | **Post-Quantum Server Certificate** | **`+10`** | `certificate.isPostQuantumCert == true` (`ML-DSA`, `SLH-DSA`, `FN-DSA`, Composite, or IETF `MTC`) | `eligible && met` |

---

## 4. Letter Grade & Verdict Mapping (Classic Plus/Minus Scale)

### 4.1 Hard Overrides (Evaluated First)

1. **Browser-Protected Store Page (`browserProtected == true`):** Grade **`N/A`**, Verdict `"Browser-Protected Store Page"`
2. **Non-HTTP(S) URI (`notApplicable == true`):** Grade **`N/A`**, Verdict `"Not a Network Web Page"`
3. **Unencrypted HTTP (`unencryptedHttp == true`):** Grade **`F`** (`0/100`), Verdict `"Unencrypted HTTP — Not Secure"`
4. **Obsolete Protocol (`obsoleteProtocol == true`):** Grade **`F`**, Verdict `"Obsolete SSL/TLS Protocol"`
5. **Broken Certificate / Trust Failure (`brokenCert == true`):** Grade **`F`**, Verdict `"Broken Certificate / Trust Failure"`

### 4.2 Numeric Total Score (`baseScore + extraCreditPoints`) to Letter Grade

| Letter Grade | Numeric `totalScore` Range | Additional Requirement |
| :---: | :---: | :--- |
| **`A+`** | `97` – `125` | **Requires `extraCreditPoints > 0`** |
| **`A`** | `93` – `96` *(or `97` – `100` when `extraCreditPoints == 0`)* | None |
| **`A-`** | `90` – `92` | None |
| **`B+`** | `87` – `89` | None |
| **`B`** | `83` – `86` | None |
| **`B-`** | `80` – `82` | None |
| **`C+`** | `77` – `79` | None |
| **`C`** | `73` – `76` | None |
| **`C-`** | `70` – `72` | None |
| **`D+`** | `67` – `69` | None |
| **`D`** | `63` – `66` | Highest grade achievable without PQC key exchange (`63/100`) |
| **`D-`** | `60` – `62` | None |
| **`F`** | `< 60` | None |

### 4.3 Verdict String Selection (When No Hard Override Applies)

Evaluated in order:
1. If `p256CaDistrust == true` AND `quantumReady == true`: `"Quantum Ready — P-256 CA Distrust Warning"` *(rendered with ASCII `--` in plain-text CLI mode)*
2. Else if `quantumReady == false`:
   - `totalScore >= 60`: `"Classical Modern — Not Quantum Ready"`
   - `totalScore < 60`: `"Classical TLS — Not Quantum Ready"`
3. Else if `grade == "A+"`: `"Quantum Ready + Extra Credit"`
4. Else if `grade == "A"` or `grade == "A-"`: `"Quantum Ready"`
5. Else (`B+` and below with PQC KEX): `"Partially Quantum Ready"`

---

## 5. Client Handshake Profiles & CLI Modifiers

Because scores reflect the **jointly negotiated client-server connection**, `quantum-grade.sh` defaults to stock desktop Chrome's `ClientHello` preference order and exposes explicit CLI flags to modify client negotiation behavior in any direction (strengthening, weakening/downgrading, or testing alternative client profiles):

### 5.1 Default Profile (Stock Chrome Parity)

- **Protocol Range:** `TLS 1.2` – `TLS 1.3` (`--tlsv1.2`)
- **Key-Exchange Groups (`--curves`):**
  `X25519MLKEM768:X25519:P-256:P-384`
- **TLS 1.3 Cipher Suites (`--tls13-ciphers`):**
  `TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`
- **TLS 1.2 Cipher Suites (`--ciphers`):**
  `ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA`

### 5.2 CLI Client-Behavior Modifiers (`quantum-grade.sh`)

| Dimension | CLI Flag | Effect on Client Negotiation |
| :--- | :--- | :--- |
| **Key Exchange** | `--prefer-mlkem1024` | Advertises `MLKEM1024:SecP384r1MLKEM1024` ahead of `X25519MLKEM768:X25519:P-256:P-384` (enterprise policy / Category 5 preference) |
| **Key Exchange** | `--pqc-only` | Offers only post-quantum `ML-KEM` groups (`X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:SecP256r1MLKEM768:MLKEM768`), refusing classical fallback |
| **Key Exchange** | `--no-pqc` / `--classical-only` | Disables all `ML-KEM` groups (`X25519:P-256:P-384`), simulating a legacy non-PQC client or disabled PQC policy |
| **Key Exchange** | `--curves <list>` | Sends an explicit colon-separated `ClientHello` group list (e.g., `P-384:P-256` or `P-256`) |
| **Symmetric Cipher** | `--prefer-aes256` | Places `TLS_AES_256_GCM_SHA384` first in TLS 1.3 and `AES256-GCM` ahead of `AES128-GCM` in TLS 1.2 |
| **Symmetric Cipher** | `--prefer-aes128` | Places `TLS_AES_128_GCM_SHA256` and `AES128-GCM` first (stock desktop Chrome default) |
| **Symmetric Cipher** | `--prefer-chacha20` | Places `TLS_CHACHA20_POLY1305_SHA256` and `ECDHE-*-CHACHA20-POLY1305` first (mobile / non-AES-NI client behavior) |
| **Symmetric Cipher** | `--prefer-cbc` | Places legacy TLS 1.2 CBC / Static-RSA suites ahead of AEAD suites to test whether a server accepts weak ciphers when preferred by legacy clients |
| **Symmetric Cipher** | `--tls13-ciphers <list>` | Sends an explicit colon-separated TLS 1.3 cipher suite list |
| **Symmetric Cipher** | `--tls12-ciphers <list>` | Sends an explicit colon-separated TLS 1.2 cipher suite list |
| **Protocol / ALPN** | `--tls13-only` | Requires TLS 1.3 minimum (`--tlsv1.3`), refusing TLS 1.2 fallback |
| **Protocol / ALPN** | `--tls12-only` | Caps client at TLS 1.2 maximum (`--tlsv1.2 --tls-max 1.2`) to audit legacy TLS 1.2 handshake fallback |
| **Protocol / ALPN** | `--http3` / `--http1.1` | Requests HTTP/3 (`QUIC`) or forces HTTP/1.1 transport |

---

## 6. Reference Calculation Vectors

| Scenario | KEX | Proto | Cipher | Cert | Base | Extra Credit | Total | Grade |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Full CNSA 2.0 + PQC/MTC cert (`MLKEM1024` + `TLS 1.3` + `AES-256-GCM` + `ML-DSA-65`) | `55` | `20` | `15` | `10` | `100` | `+25` (`+10+5+10`) | `125/100` | **`A+`** |
| Hybrid Cat-3 + 256-bit AEAD + Strong chain (`X25519MLKEM768` + `TLS 1.3` + `AES-256-GCM` + `P-384` leaf & `YE1` CA) | `55` | `20` | `15` | `10` | `100` | `+5` (`cipher256`) | `105/100` | **`A+`** |
| Hybrid Cat-3 + 128-bit AEAD + Strong chain (`X25519MLKEM768` + `TLS 1.3` + `AES-128-GCM` + `P-384` leaf & `YE1` CA) | `55` | `20` | `15` | `10` | `100` | `+0` | `100/100` | **`A`** |
| Hybrid Cat-3 + 256-bit AEAD + `P-256` leaf & `WE1` `P-256` CA | `55` | `20` | `15` | `4` (`10-2-4`) | `94` | `+5` (`cipher256`) | `99/100` | **`A+`** *(with `P-256` CA warning)* |
| Hybrid Cat-3 + 128-bit AEAD + `P-256` leaf & `WE2` `P-256` CA | `55` | `20` | `15` | `4` (`10-2-4`) | `94` | `+0` | `94/100` | **`A`** *(with `P-256` CA warning)* |
| Strongest Classical TLS 1.3 (`P-384` KEX + `TLS 1.3` + `AES-256-GCM` + `P-384` chain) | `18` | `20` | `15` | `10` | `63` | `+0` *(not eligible)* | `63/100` | **`D`** |
| Typical Classical TLS 1.3 (`X25519` KEX + `TLS 1.3` + `AES-256-GCM` + `P-256` leaf & `R10` `RSA-2048` CA) | `14` | `20` | `15` | `7` (`10-2-1`) | `56` | `+0` *(not eligible)* | `56/100` | **`F`** |
| Legacy TLS 1.2 Static RSA + CBC (`RSA` KEX + `TLS 1.2` + `AES-128-CBC` + `RSA-2048` leaf & CA) | `0` | `10` | `5` | `7` (`10-2-1`) | `22` | `+0` *(not eligible)* | `22/100` | **`F`** |
