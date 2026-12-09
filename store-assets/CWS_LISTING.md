# Chrome Web Store Submission Guide & Copy

Everything needed to submit **Quantum Readiness Inspector** in the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).

---

## 1. Package to Upload (`Package` Tab)

- **ZIP File:** `hosted/extension.zip` *(unsigned Manifest V3 package — Chrome Web Store signs it automatically upon publication)*

---

## 2. Store Listing Copy (`Store Listing` Tab)

- **Title:** `Quantum Readiness Inspector` *(auto-filled from `manifest.json`)*
- **Summary (126 / 132 chars):** *(auto-filled from `manifest.json`)*
  ```text
  Rates website TLS connections for post-quantum readiness (X25519MLKEM768, TLS 1.3, cipher & X.509 analysis) with Extra Credit.
  ```
- **Category:** `Developer Tools`
- **Language:** `English`
- **Homepage / Support URL:** `https://github.com/jay0lee/quantum-readiness-inspector-extension`

### Detailed Description *(copy & paste directly — formatted as plain text for CWS)*

```text
Is the website you are visiting protected against Harvest-Now-Decrypt-Later (HNDL) quantum attacks—and will its TLS certificate chain survive upcoming browser root-store changes?

Quantum Readiness Inspector evaluates the live TLS / QUIC cryptographic handshake negotiated between your browser and any website, alongside its full X.509 certificate hierarchy, in one click. It grades every negotiated connection on a classic A+ through F rubric (100 base points + up to +25 Extra Credit) and links every finding directly to official NIST, IETF, and browser root-policy standards.

KEY CAPABILITIES

• Post-Quantum Key Exchange Detection (55 pts)
Detects NIST FIPS 203 ML-KEM hybrid and pure key-encapsulation groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM768, MLKEM1024), distinguishing modern HNDL-protected connections from legacy X25519, ECDHE P-256/P-384, and RSA handshakes vulnerable to Shor's algorithm.

• Transport Protocol & Symmetric Cipher Analysis (35 pts)
Verifies TLS 1.3 and QUIC (HTTP/3) encrypted handshakes alongside AEAD symmetric cipher strength (AES-256-GCM, ChaCha20-Poly1305, AES-128-GCM) against Grover's quantum search algorithm.

• X.509 Leaf & CA Chain Inspection + March 2027 P-256 CA Distrust Alerts (10 pts)
Parses ASN.1 DER certificates and TLS SignatureScheme telemetry locally to check RSA modulus lengths, ECC curves (P-256 vs. P-384/P-521), FIPS 204 ML-DSA / FIPS 205 SLH-DSA / Composite PQC OIDs, and IETF PLANTS Merkle Tree Certificates (MTCs). Proactively flags issuing CAs using ECDSA P-256 keys scheduled for Chrome 164 distrust on March 15, 2027, as well as transitional RSA-2048 intermediate CAs.

• Classic A+ to F Grading with Extra Credit (+25 Bonus)
Standard X25519MLKEM768 + TLS 1.3 + strong P-384/RSA-3072+ certificate chains earn Grade A (100/100). Unlock A+ when the negotiated session includes defense-in-depth Extra Credit margins:
  - +10 pts: NIST Category 5 key exchange (SecP384r1MLKEM1024 / ML-KEM-1024)
  - +5 pts: AES-256 Grover-resistant symmetric cipher (AES-256-GCM / TLS_AES_256_GCM_SHA384)
  - +10 pts: Post-Quantum X.509 signature (ML-DSA, SLH-DSA) or Merkle Tree Certificate (MTC)

• All-Origins Subresource Scanner & Dedicated DevTools "Quantum" Panel
Main pages often negotiate X25519MLKEM768 while third-party CDNs, APIs, or analytics scripts fall back to classical TLS. Run a one-click All-Origins scan from the popup or open Chrome DevTools -> "Quantum" tab for passive, zero-banner inspection of every origin loaded by the page.

• Concise & Educational—Linked to Official Standards
Every card provides a clear one-line explanation paired with direct links to primary specifications (NIST FIPS 203/204/205, NIST IR 8547, NIST SP 800-57, IETF RFC 8446 / RFC 9001 / RFC 10024, IETF PLANTS Merkle Tree Certs, and NSA CNSA 2.0).

100% LOCAL & PRIVATE

All TLS handshake inspection and ASN.1 X.509 parsing run locally inside your browser. Zero browsing history, URLs, certificates, or telemetry are ever collected or transmitted to any external server.

Open source: https://github.com/jay0lee/quantum-readiness-inspector-extension
```

---

## 3. Graphic Assets Upload Mapping (`Store Listing` Tab)

All image files in `store-assets/` are pre-formatted to Chrome Web Store's exact pixel and color-channel specifications (screenshots and promo tiles are strict **24-bit opaque RGB PNGs with no alpha channel**; the store icon is **32-bit RGBA PNG** with `96x96` centered artwork + `16px` transparent padding):

| CWS Dashboard Slot | File to Upload | Dimensions & Format |
| :--- | :--- | :--- |
| **Store Icon** | `store-assets/store-icon-128x128.png` | `128x128` 32-bit RGBA PNG (`96x96` icon + `16px` padding) |
| **Screenshot 1** | `store-assets/screenshot-1-quantum-ready-1280x800.png` | `1280x800` 24-bit RGB PNG (no alpha) |
| **Screenshot 2** | `store-assets/screenshot-2-ca-chain-warnings-1280x800.png` | `1280x800` 24-bit RGB PNG (no alpha) |
| **Screenshot 3** | `store-assets/screenshot-3-devtools-all-origins-1280x800.png` | `1280x800` 24-bit RGB PNG (no alpha) |
| **Small Promo Tile** | `store-assets/promo-small-440x280.png` | `440x280` 24-bit RGB PNG (no alpha) |
| **Marquee Promo Tile** | `store-assets/promo-marquee-1400x560.png` | `1400x560` 24-bit RGB PNG (no alpha) |

---

## 4. Privacy Practices Answers (`Privacy` Tab)

Chrome Web Store requires justification for every permission declared in `manifest.json` (`debugger`, `tabs`, `storage`). Copy and paste the answers below:

### Single Purpose Description
```text
Inspects and grades the active website's TLS / QUIC cryptographic handshake (post-quantum ML-KEM key exchange, protocol version, symmetric cipher) and X.509 certificate chain for post-quantum readiness.
```

### Permission Justifications

- **`debugger` Justification:**
  ```text
  Manifest V3 does not expose TLS key-exchange groups (such as X25519MLKEM768), negotiated cipher suites, or raw X.509 DER certificate chains to standard extension APIs. When the user opens the Quantum Readiness Inspector popup or clicks Rescan / All Origins, the extension temporarily attaches chrome.debugger to the active tab's Network domain solely to read response.securityDetails (protocol, keyExchangeGroup, cipher, serverSignatureAlgorithm, issuer) and Network.getCertificate DER bytes, and immediately detaches as soon as the handshake metadata is read. No page content is modified and no data leaves the browser.
  ```

- **`tabs` Justification:**
  ```text
  Used to identify the active tab's URL and origin when the user opens the popup or switches tabs so the extension can display the matching TLS readiness report and update the per-tab letter-grade badge on the extension toolbar icon.
  ```

- **`storage` Justification:**
  ```text
  Used solely with local browser session storage (chrome.storage.session) to cache recent per-tab TLS readiness evaluations in memory so reopening the popup renders the current tab's grade immediately without re-probing.
  ```

### Remote Code
- Select: **`No, I am not using Remote code`**
  *(All JavaScript and CSS are 100% packaged inside the extension bundle; zero remote scripts or `eval` calls exist.)*

### Data Usage & Certifications
- Leave **all** data-collection category checkboxes **unchecked** (the extension collects **no** personally identifiable information, web history, user activity, or website content).
- Check all three **Developer Program Policy certification** boxes confirming you do not sell or transfer user data.

---

## 5. Automated Future Updates via GitHub Actions

Once you upload `hosted/extension.zip` once in the CWS Developer Dashboard to create the item and obtain its **32-character Extension ID**:
1. Add your CWS IDs (`CWS_PUBLISHER_ID` and `CWS_EXTENSION_ID` as GitHub Secrets or Variables), plus **one** of:
   - **Service Account JSON secret:** `CWS_SERVICE_ACCOUNT_JSON` (after adding the Service Account email under **Account -> Chrome Web Store API** in the CWS Developer Dashboard),
   - **Keyless Workload Identity Federation variables:** `CWS_WIF_PROVIDER` + `CWS_SERVICE_ACCOUNT`, **or**
   - **OAuth 2.0 Refresh Token secrets:** `CWS_CLIENT_ID` + `CWS_CLIENT_SECRET` + `CWS_REFRESH_TOKEN`.
2. Trigger **Actions -> Publish to Chrome Web Store** (`.github/workflows/publish-cws.yaml`) or publish a GitHub Release to upload and publish the latest unsigned package directly via Chrome Web Store API v2.
