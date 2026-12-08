/**
 * Pure-JS ASN.1 DER & X.509 Certificate Parser for Quantum Readiness Inspection.
 *
 * Extracts public key algorithm, exact key size in bits (e.g. RSA 2048/4096,
 * ECDSA P-256/P-384/P-521), signature algorithm, and Post-Quantum / Hybrid OIDs
 * (FIPS 204 ML-DSA, FIPS 205 SLH-DSA, Falcon/FN-DSA, and IETF Composite ML-DSA)
 * directly from Base64-encoded DER certificates provided by Chrome's Security domain.
 */

const OID_MAP = {
  // Classical Public Key Algorithms
  "1.2.840.113549.1.1.1": { name: "RSA", family: "RSA", pq: false },
  "1.2.840.113549.1.1.10": { name: "RSASSA-PSS", family: "RSA", pq: false },
  "1.2.840.10045.2.1": { name: "ECDSA", family: "ECC", pq: false },
  "1.3.101.110": { name: "X25519", family: "ECC", pq: false, bits: 256 },
  "1.3.101.111": { name: "X448", family: "ECC", pq: false, bits: 448 },
  "1.3.101.112": { name: "Ed25519", family: "EdDSA", pq: false, bits: 256 },
  "1.3.101.113": { name: "Ed448", family: "EdDSA", pq: false, bits: 456 },

  // Classical Signature Algorithms
  "1.2.840.113549.1.1.4": { name: "MD5 with RSA", family: "RSA", pq: false, weak: true },
  "1.2.840.113549.1.1.5": { name: "SHA-1 with RSA", family: "RSA", pq: false, weak: true },
  "1.2.840.113549.1.1.11": { name: "SHA-256 with RSA", family: "RSA", pq: false },
  "1.2.840.113549.1.1.12": { name: "SHA-384 with RSA", family: "RSA", pq: false },
  "1.2.840.113549.1.1.13": { name: "SHA-512 with RSA", family: "RSA", pq: false },
  "1.2.840.113549.1.1.14": { name: "SHA-224 with RSA", family: "RSA", pq: false },
  "1.2.840.10045.4.1": { name: "ECDSA with SHA-1", family: "ECC", pq: false, weak: true },
  "1.2.840.10045.4.3.1": { name: "ECDSA with SHA-224", family: "ECC", pq: false },
  "1.2.840.10045.4.3.2": { name: "ECDSA with SHA-256", family: "ECC", pq: false },
  "1.2.840.10045.4.3.3": { name: "ECDSA with SHA-384", family: "ECC", pq: false },
  "1.2.840.10045.4.3.4": { name: "ECDSA with SHA-512", family: "ECC", pq: false },

  // Elliptic Curves (namedCurve OIDs)
  "1.2.840.10045.3.1.7": { name: "P-256 (secp256r1)", curve: "P-256", bits: 256 },
  "1.3.132.0.34": { name: "P-384 (secp384r1)", curve: "P-384", bits: 384 },
  "1.3.132.0.35": { name: "P-521 (secp521r1)", curve: "P-521", bits: 521 },
  "1.3.132.0.10": { name: "secp256k1", curve: "secp256k1", bits: 256 },
  "1.3.36.3.3.2.8.1.1.7": { name: "brainpoolP256r1", curve: "brainpoolP256r1", bits: 256 },
  "1.3.36.3.3.2.8.1.1.11": { name: "brainpoolP384r1", curve: "brainpoolP384r1", bits: 384 },
  "1.3.36.3.3.2.8.1.1.13": { name: "brainpoolP512r1", curve: "brainpoolP512r1", bits: 512 },

  // NIST FIPS 204: ML-DSA (CRYSTALS-Dilithium)
  "2.16.840.1.101.3.4.3.17": { name: "ML-DSA-44", family: "ML-DSA", pq: true, category: 2 },
  "2.16.840.1.101.3.4.3.18": { name: "ML-DSA-65", family: "ML-DSA", pq: true, category: 3 },
  "2.16.840.1.101.3.4.3.19": { name: "ML-DSA-87", family: "ML-DSA", pq: true, category: 5 },
  // HashML-DSA pre-hash variants
  "2.16.840.1.101.3.4.3.32": { name: "HashML-DSA-44-SHA512", family: "ML-DSA", pq: true, category: 2 },
  "2.16.840.1.101.3.4.3.33": { name: "HashML-DSA-65-SHA512", family: "ML-DSA", pq: true, category: 3 },
  "2.16.840.1.101.3.4.3.34": { name: "HashML-DSA-87-SHA512", family: "ML-DSA", pq: true, category: 5 },

  // NIST FIPS 205: SLH-DSA (SPHINCS+)
  "2.16.840.1.101.3.4.3.20": { name: "SLH-DSA-SHA2-128s", family: "SLH-DSA", pq: true, category: 1 },
  "2.16.840.1.101.3.4.3.21": { name: "SLH-DSA-SHA2-128f", family: "SLH-DSA", pq: true, category: 1 },
  "2.16.840.1.101.3.4.3.22": { name: "SLH-DSA-SHA2-192s", family: "SLH-DSA", pq: true, category: 3 },
  "2.16.840.1.101.3.4.3.23": { name: "SLH-DSA-SHA2-192f", family: "SLH-DSA", pq: true, category: 3 },
  "2.16.840.1.101.3.4.3.24": { name: "SLH-DSA-SHA2-256s", family: "SLH-DSA", pq: true, category: 5 },
  "2.16.840.1.101.3.4.3.25": { name: "SLH-DSA-SHA2-256f", family: "SLH-DSA", pq: true, category: 5 },
  "2.16.840.1.101.3.4.3.26": { name: "SLH-DSA-SHAKE-128s", family: "SLH-DSA", pq: true, category: 1 },
  "2.16.840.1.101.3.4.3.27": { name: "SLH-DSA-SHAKE-128f", family: "SLH-DSA", pq: true, category: 1 },
  "2.16.840.1.101.3.4.3.28": { name: "SLH-DSA-SHAKE-192s", family: "SLH-DSA", pq: true, category: 3 },
  "2.16.840.1.101.3.4.3.29": { name: "SLH-DSA-SHAKE-192f", family: "SLH-DSA", pq: true, category: 3 },
  "2.16.840.1.101.3.4.3.30": { name: "SLH-DSA-SHAKE-256s", family: "SLH-DSA", pq: true, category: 5 },
  "2.16.840.1.101.3.4.3.31": { name: "SLH-DSA-SHAKE-256f", family: "SLH-DSA", pq: true, category: 5 },

  // Falcon / FN-DSA & Experimental OQS / IETF Composite PQ Signatures
  "1.3.9999.3.6": { name: "Falcon-512 (FN-DSA)", family: "FN-DSA", pq: true, category: 1 },
  "1.3.9999.3.9": { name: "Falcon-1024 (FN-DSA)", family: "FN-DSA", pq: true, category: 5 },
  "1.3.9999.3.11": { name: "Falcon-padded-512", family: "FN-DSA", pq: true, category: 1 },
  "1.3.9999.3.14": { name: "Falcon-padded-1024", family: "FN-DSA", pq: true, category: 5 },
  // Legacy OQS Dilithium OIDs
  "1.3.6.1.4.1.2.267.7.4.4": { name: "Dilithium2 (Draft)", family: "Dilithium", pq: true, draft: true, category: 2 },
  "1.3.6.1.4.1.2.267.7.6.5": { name: "Dilithium3 (Draft)", family: "Dilithium", pq: true, draft: true, category: 3 },
  "1.3.6.1.4.1.2.267.7.8.7": { name: "Dilithium5 (Draft)", family: "Dilithium", pq: true, draft: true, category: 5 },
  // IETF draft-ietf-lamps-pq-composite-sigs (id-alg-ml-dsa-*-composite arcs)
  "1.3.6.1.5.5.7.6.37": { name: "ML-DSA-44 + RSA2048 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 2 },
  "1.3.6.1.5.5.7.6.38": { name: "ML-DSA-44 + Ed25519 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 2 },
  "1.3.6.1.5.5.7.6.39": { name: "ML-DSA-44 + ECDSA-P256 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 2 },
  "1.3.6.1.5.5.7.6.45": { name: "ML-DSA-65 + ECDSA-P256 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 3 },
  "1.3.6.1.5.5.7.6.46": { name: "ML-DSA-65 + ECDSA-P384 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 3 },
  "1.3.6.1.5.5.7.6.47": { name: "ML-DSA-65 + Ed25519 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 3 },
  "1.3.6.1.5.5.7.6.49": { name: "ML-DSA-87 + ECDSA-P384 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 5 },
  "1.3.6.1.5.5.7.6.50": { name: "ML-DSA-87 + Ed448 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 5 },
  "1.3.6.1.5.5.7.6.51": { name: "ML-DSA-87 + ECDSA-P521 Composite", family: "Composite-ML-DSA", pq: true, hybrid: true, category: 5 },

  // IETF PLANTS Merkle Tree Certificates (MTCs) & RFC 9925 Landmark MTCs
  "1.3.6.1.5.5.7.6.67": { name: "Merkle Tree Certificate Proof (MTC)", family: "MTC", pq: true, category: 3 },
  "1.3.6.1.4.1.44363.47.0": { name: "Merkle Tree Certificate Proof (MTC Draft)", family: "MTC", pq: true, category: 3 },
  "1.3.6.1.5.5.7.6.36": { name: "Landmark Merkle Tree Certificate (MTC)", family: "MTC", pq: true, category: 3 }
};

/**
 * Known Public WebPKI Issuing Intermediate CA Key Registry.
 *
 * Used when Chrome's `chrome.debugger` / HAR exposes `securityDetails.issuer` (the issuing
 * CA Common Name) without raw DER chain bytes, allowing accurate detection of ECDSA P-256
 * CAs (scheduled for Chrome Root Program distrust on March 15, 2027 / Chrome 164) and
 * RSA-2048 Intermediate CAs.
 */
const KNOWN_WEBPKI_ISSUER_CAS = {
  // Google Trust Services (WE* = ECDSA P-256, WR* = RSA-2048)
  WE1: { label: "Google Trust Services WE1", family: "ECC", curveName: "P-256", bits: 256 },
  WE2: { label: "Google Trust Services WE2", family: "ECC", curveName: "P-256", bits: 256 },
  WE3: { label: "Google Trust Services WE3", family: "ECC", curveName: "P-256", bits: 256 },
  WE4: { label: "Google Trust Services WE4", family: "ECC", curveName: "P-256", bits: 256 },
  WE5: { label: "Google Trust Services WE5", family: "ECC", curveName: "P-256", bits: 256 },
  "GTS CA 1P5": { label: "Google Trust Services 1P5", family: "ECC", curveName: "P-256", bits: 256 },
  WR1: { label: "Google Trust Services WR1", family: "RSA", curveName: null, bits: 2048 },
  WR2: { label: "Google Trust Services WR2", family: "RSA", curveName: null, bits: 2048 },
  WR3: { label: "Google Trust Services WR3", family: "RSA", curveName: null, bits: 2048 },
  WR4: { label: "Google Trust Services WR4", family: "RSA", curveName: null, bits: 2048 },
  WR5: { label: "Google Trust Services WR5", family: "RSA", curveName: null, bits: 2048 },
  "GTS CA 1C3": { label: "Google Trust Services 1C3", family: "RSA", curveName: null, bits: 2048 },
  "GTS CA 1D4": { label: "Google Trust Services 1D4", family: "RSA", curveName: null, bits: 2048 },
  "GTS CA 1O3": { label: "Google Trust Services 1O3", family: "RSA", curveName: null, bits: 2048 },

  // Let's Encrypt (E* / YE* = ECDSA P-384; R* / YR* = RSA-2048)
  E1: { label: "Let's Encrypt E1", family: "ECC", curveName: "P-384", bits: 384 },
  E2: { label: "Let's Encrypt E2", family: "ECC", curveName: "P-384", bits: 384 },
  E5: { label: "Let's Encrypt E5", family: "ECC", curveName: "P-384", bits: 384 },
  E6: { label: "Let's Encrypt E6", family: "ECC", curveName: "P-384", bits: 384 },
  E7: { label: "Let's Encrypt E7", family: "ECC", curveName: "P-384", bits: 384 },
  E8: { label: "Let's Encrypt E8", family: "ECC", curveName: "P-384", bits: 384 },
  E9: { label: "Let's Encrypt E9", family: "ECC", curveName: "P-384", bits: 384 },
  YE1: { label: "Let's Encrypt YE1", family: "ECC", curveName: "P-384", bits: 384 },
  YE2: { label: "Let's Encrypt YE2", family: "ECC", curveName: "P-384", bits: 384 },
  YE3: { label: "Let's Encrypt YE3", family: "ECC", curveName: "P-384", bits: 384 },
  R3: { label: "Let's Encrypt R3", family: "RSA", curveName: null, bits: 2048 },
  R10: { label: "Let's Encrypt R10", family: "RSA", curveName: null, bits: 2048 },
  R11: { label: "Let's Encrypt R11", family: "RSA", curveName: null, bits: 2048 },
  R12: { label: "Let's Encrypt R12", family: "RSA", curveName: null, bits: 2048 },
  R13: { label: "Let's Encrypt R13", family: "RSA", curveName: null, bits: 2048 },
  R14: { label: "Let's Encrypt R14", family: "RSA", curveName: null, bits: 2048 },
  YR1: { label: "Let's Encrypt YR1", family: "RSA", curveName: null, bits: 2048 },
  YR2: { label: "Let's Encrypt YR2", family: "RSA", curveName: null, bits: 2048 },
  YR3: { label: "Let's Encrypt YR3", family: "RSA", curveName: null, bits: 2048 },

  // Sectigo & ZeroSSL
  "Sectigo Public Server Authentication CA DV E36": { label: "Sectigo DV E36", family: "ECC", curveName: "P-256", bits: 256 },
  "Sectigo Public Server Authentication CA OV E36": { label: "Sectigo OV E36", family: "ECC", curveName: "P-256", bits: 256 },
  "Sectigo Public Server Authentication CA EV E36": { label: "Sectigo EV E36", family: "ECC", curveName: "P-256", bits: 256 },
  "Sectigo ECC Domain Validation Secure Server CA": { label: "Sectigo ECC DV CA", family: "ECC", curveName: "P-256", bits: 256 },
  "Sectigo ECC Organization Validation Secure Server CA": { label: "Sectigo ECC OV CA", family: "ECC", curveName: "P-256", bits: 256 },
  "Sectigo ECC Extended Validation Secure Server CA": { label: "Sectigo ECC EV CA", family: "ECC", curveName: "P-256", bits: 256 },
  "ZeroSSL ECC Domain Secure Site CA": { label: "ZeroSSL ECC CA", family: "ECC", curveName: "P-256", bits: 256 },
  "Sectigo Public Server Authentication CA DV R36": { label: "Sectigo DV R36", family: "RSA", curveName: null, bits: 2048 },
  "Sectigo Public Server Authentication CA OV R36": { label: "Sectigo OV R36", family: "RSA", curveName: null, bits: 2048 },
  "Sectigo Public Server Authentication CA EV R36": { label: "Sectigo EV R36", family: "RSA", curveName: null, bits: 2048 },
  "Sectigo RSA Domain Validation Secure Server CA": { label: "Sectigo RSA DV CA", family: "RSA", curveName: null, bits: 2048 },
  "Sectigo RSA Organization Validation Secure Server CA": { label: "Sectigo RSA OV CA", family: "RSA", curveName: null, bits: 2048 },
  "Sectigo RSA Extended Validation Secure Server CA": { label: "Sectigo RSA EV CA", family: "RSA", curveName: null, bits: 2048 },
  "ZeroSSL RSA Domain Secure Site CA": { label: "ZeroSSL RSA CA", family: "RSA", curveName: null, bits: 2048 },

  // Cloudflare, Amazon, DigiCert
  "Cloudflare Inc ECC CA-3": { label: "Cloudflare ECC CA-3", family: "ECC", curveName: "P-256", bits: 256 },
  "Amazon ECDSA 256 M01": { label: "Amazon ECDSA 256 M01", family: "ECC", curveName: "P-256", bits: 256 },
  "Amazon ECDSA 256 M02": { label: "Amazon ECDSA 256 M02", family: "ECC", curveName: "P-256", bits: 256 },
  "Amazon ECDSA 256 M03": { label: "Amazon ECDSA 256 M03", family: "ECC", curveName: "P-256", bits: 256 },
  "Amazon ECDSA 256 M04": { label: "Amazon ECDSA 256 M04", family: "ECC", curveName: "P-256", bits: 256 },
  "Amazon ECDSA 384 M01": { label: "Amazon ECDSA 384 M01", family: "ECC", curveName: "P-384", bits: 384 },
  "Amazon ECDSA 384 M02": { label: "Amazon ECDSA 384 M02", family: "ECC", curveName: "P-384", bits: 384 },
  "Amazon ECDSA 384 M03": { label: "Amazon ECDSA 384 M03", family: "ECC", curveName: "P-384", bits: 384 },
  "Amazon ECDSA 384 M04": { label: "Amazon ECDSA 384 M04", family: "ECC", curveName: "P-384", bits: 384 },
  "Amazon RSA 2048 M01": { label: "Amazon RSA 2048 M01", family: "RSA", curveName: null, bits: 2048 },
  "Amazon RSA 2048 M02": { label: "Amazon RSA 2048 M02", family: "RSA", curveName: null, bits: 2048 },
  "Amazon RSA 2048 M03": { label: "Amazon RSA 2048 M03", family: "RSA", curveName: null, bits: 2048 },
  "Amazon RSA 2048 M04": { label: "Amazon RSA 2048 M04", family: "RSA", curveName: null, bits: 2048 },
  "DigiCert TLS RSA SHA256 2020 CA1": { label: "DigiCert TLS RSA 2020 CA1", family: "RSA", curveName: null, bits: 2048 },
  "DigiCert Global G2 TLS RSA SHA256 2020 CA1": { label: "DigiCert G2 RSA 2020 CA1", family: "RSA", curveName: null, bits: 2048 },
  "DigiCert Global G3 TLS ECC SHA384 2020 CA1": { label: "DigiCert G3 ECC P-384 CA1", family: "ECC", curveName: "P-384", bits: 384 },
  "DigiCert TLS Hybrid ECC SHA384 2020 CA1": { label: "DigiCert ECC P-384 CA1", family: "ECC", curveName: "P-384", bits: 384 }
};

/**
 * Look up known WebPKI issuing CA key metadata from Chrome's `securityDetails.issuer` string.
 */
export function lookupKnownIssuerCa(issuerStr) {
  const clean = String(issuerStr || "").trim();
  if (!clean) return null;

  if (KNOWN_WEBPKI_ISSUER_CAS[clean]) {
    const item = KNOWN_WEBPKI_ISSUER_CAS[clean];
    return {
      issuerName: item.label,
      publicKeyFamily: item.family,
      curveName: item.curveName,
      publicKeyBits: item.bits,
      keySummary: item.curveName ? `ECDSA ${item.curveName} (${item.bits}-bit)` : `${item.family} ${item.bits}-bit`
    };
  }

  // Pattern match explicit key-size / curve labels inside self-describing CA Common Names
  if (/\b(?:ECDSA[\s_-]*256|P-?256)\b/i.test(clean)) {
    return {
      issuerName: clean,
      publicKeyFamily: "ECC",
      curveName: "P-256",
      publicKeyBits: 256,
      keySummary: "ECDSA P-256 (256-bit)"
    };
  }
  if (/\b(?:ECDSA[\s_-]*384|P-?384|SHA384)\b/i.test(clean) && /\b(?:ECC|ECDSA)\b/i.test(clean)) {
    return {
      issuerName: clean,
      publicKeyFamily: "ECC",
      curveName: "P-384",
      publicKeyBits: 384,
      keySummary: "ECDSA P-384 (384-bit)"
    };
  }
  if (/\bRSA[\s_-]*2048\b/i.test(clean)) {
    return {
      issuerName: clean,
      publicKeyFamily: "RSA",
      curveName: null,
      publicKeyBits: 2048,
      keySummary: "RSA 2048-bit"
    };
  }
  if (/\bMicrosoft TLS G2 RSA CA\b/i.test(clean)) {
    return {
      issuerName: clean,
      publicKeyFamily: "RSA",
      curveName: null,
      publicKeyBits: 4096,
      keySummary: "RSA 4096-bit"
    };
  }

  return null;
}

/**
 * IANA TLS SignatureScheme (uint16) table exposed by Chrome in
 * `securityDetails.serverSignatureAlgorithm` during TLS 1.2 / 1.3 handshakes.
 *
 * When Chrome omits raw DER certificate bytes (e.g. Service-Worker app-shell tabs,
 * session-restored tabs, subresource origins, or DevTools HAR entries), the TLS 1.3
 * SignatureScheme still uniquely identifies the leaf certificate's exact curve/bit-size
 * for ECDSA (P-256/P-384/P-521), EdDSA (Ed25519/Ed448), and ML-DSA (44/65/87),
 * and identifies RSA for RSA-PSS / RSA-PKCS1.
 */
const TLS_SIGNATURE_SCHEMES = {
  // ECDSA (RFC 8446 binds each scheme strictly to its NIST curve)
  0x0203: { publicKeyAlgorithm: "ECDSA", publicKeyFamily: "ECC", curveName: null, publicKeyBits: null, signatureAlgorithm: "ECDSA with SHA-1", weak: true, pq: false },
  0x0403: { publicKeyAlgorithm: "ECDSA", publicKeyFamily: "ECC", curveName: "P-256", publicKeyBits: 256, signatureAlgorithm: "ECDSA P-256 with SHA-256", pq: false },
  0x0503: { publicKeyAlgorithm: "ECDSA", publicKeyFamily: "ECC", curveName: "P-384", publicKeyBits: 384, signatureAlgorithm: "ECDSA P-384 with SHA-384", pq: false },
  0x0603: { publicKeyAlgorithm: "ECDSA", publicKeyFamily: "ECC", curveName: "P-521", publicKeyBits: 521, signatureAlgorithm: "ECDSA P-521 with SHA-512", pq: false },

  // EdDSA
  0x0807: { publicKeyAlgorithm: "Ed25519", publicKeyFamily: "EdDSA", curveName: "Ed25519", publicKeyBits: 256, signatureAlgorithm: "Ed25519", pq: false },
  0x0808: { publicKeyAlgorithm: "Ed448", publicKeyFamily: "EdDSA", curveName: "Ed448", publicKeyBits: 456, signatureAlgorithm: "Ed448", pq: false },

  // RSA-PKCS1 & RSA-PSS (identifies RSA key family; exact modulus size requires DER)
  0x0201: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PKCS1 with SHA-1", weak: true, pq: false },
  0x0401: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PKCS1 with SHA-256", pq: false },
  0x0501: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PKCS1 with SHA-384", pq: false },
  0x0601: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PKCS1 with SHA-512", pq: false },
  0x0804: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PSS with SHA-256", pq: false },
  0x0805: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PSS with SHA-384", pq: false },
  0x0806: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PSS with SHA-512", pq: false },
  0x0809: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PSS (PSS) with SHA-256", pq: false },
  0x080a: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PSS (PSS) with SHA-384", pq: false },
  0x080b: { publicKeyAlgorithm: "RSA", publicKeyFamily: "RSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "RSA-PSS (PSS) with SHA-512", pq: false },

  // Post-Quantum FIPS 204 ML-DSA TLS SignatureSchemes (draft-ietf-tls-mldsa)
  0x0904: { publicKeyAlgorithm: "ML-DSA-44", publicKeyFamily: "ML-DSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "ML-DSA-44", pq: true, category: 2 },
  0x0905: { publicKeyAlgorithm: "ML-DSA-65", publicKeyFamily: "ML-DSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "ML-DSA-65", pq: true, category: 3 },
  0x0906: { publicKeyAlgorithm: "ML-DSA-87", publicKeyFamily: "ML-DSA", curveName: null, publicKeyBits: null, signatureAlgorithm: "ML-DSA-87", pq: true, category: 5 }
};

/**
 * Derive leaf certificate key metadata from Chrome's `securityDetails.serverSignatureAlgorithm`
 * (TLS 1.2/1.3 SignatureScheme codepoint) when raw DER bytes are unavailable.
 */
export function decodeTlsSignatureScheme(schemeCode) {
  if (typeof schemeCode !== "number" || !Number.isFinite(schemeCode) || schemeCode <= 0) {
    return null;
  }
  const info = TLS_SIGNATURE_SCHEMES[schemeCode];
  const hexCode = `0x${schemeCode.toString(16).padStart(4, "0")}`;
  if (!info) {
    return {
      parsed: true,
      fromTlsHandshake: true,
      schemeCode,
      schemeHex: hexCode,
      publicKeyAlgorithm: `TLS SigScheme ${hexCode}`,
      publicKeyFamily: "Unknown",
      publicKeyBits: null,
      curveName: null,
      keySummary: `TLS SignatureScheme ${hexCode}`,
      signatureAlgorithm: `TLS SignatureScheme ${hexCode}`,
      hasWeakSignatureOid: false,
      isPostQuantumPublicKey: false,
      isPostQuantumSignature: false,
      isPostQuantumCert: false,
      isHybridCert: false,
      pqCategory: null
    };
  }

  let keySummary = info.publicKeyAlgorithm;
  if (info.curveName && info.curveName !== info.publicKeyAlgorithm && info.publicKeyBits) {
    keySummary = `${info.publicKeyAlgorithm} ${info.curveName} (${info.publicKeyBits}-bit)`;
  } else if (info.publicKeyBits) {
    keySummary = `${info.publicKeyAlgorithm} (${info.publicKeyBits}-bit)`;
  } else if (info.pq) {
    keySummary = `${info.publicKeyAlgorithm} (NIST Cat ${info.category})`;
  } else if (info.publicKeyFamily === "RSA") {
    keySummary = `RSA (${info.signatureAlgorithm})`;
  }

  return {
    parsed: true,
    fromTlsHandshake: true,
    schemeCode,
    schemeHex: hexCode,
    publicKeyAlgorithm: info.publicKeyAlgorithm,
    publicKeyFamily: info.publicKeyFamily,
    publicKeyBits: info.publicKeyBits,
    curveName: info.curveName,
    keySummary,
    signatureAlgorithm: info.signatureAlgorithm,
    hasWeakSignatureOid: Boolean(info.weak),
    isPostQuantumPublicKey: Boolean(info.pq),
    isPostQuantumSignature: Boolean(info.pq),
    isPostQuantumCert: Boolean(info.pq),
    isHybridCert: false,
    pqCategory: info.category || null
  };
}

/**
 * Decode Base64 string (with or without PEM headers/whitespace) into Uint8Array.
 */
export function base64ToBytes(b64) {
  const cleaned = String(b64)
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");

  if (typeof atob === "function") {
    const bin = atob(cleaned);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  // Fallback pure-JS Base64 decoder (works in environments without global atob, e.g. JXA tests)
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lookup = new Int16Array(256).fill(-1);
  for (let i = 0; i < alphabet.length; i++) {
    lookup[alphabet.charCodeAt(i)] = i;
  }
  const bytes = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned.charCodeAt(i);
    if (ch === 61) break; // '='
    const val = lookup[ch];
    if (val === -1) continue;
    buffer = (buffer << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

/**
 * Parse a single ASN.1 DER TLV node at `offset` and recursively parse children if constructed.
 */
export function readAsn1Node(bytes, offset = 0) {
  if (offset >= bytes.length) {
    throw new Error("ASN.1 offset out of bounds");
  }
  const start = offset;
  const tag = bytes[offset++];
  const tagClass = (tag >> 6) & 0x03;
  const constructed = (tag & 0x20) !== 0;
  let tagNumber = tag & 0x1f;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    while (offset < bytes.length) {
      const b = bytes[offset++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }

  if (offset >= bytes.length) {
    throw new Error("ASN.1 truncated length");
  }

  let length = bytes[offset++];
  if ((length & 0x80) !== 0) {
    const numLenBytes = length & 0x7f;
    if (numLenBytes === 0 || numLenBytes > 4 || offset + numLenBytes > bytes.length) {
      throw new Error("Unsupported or invalid ASN.1 length");
    }
    length = 0;
    for (let i = 0; i < numLenBytes; i++) {
      length = (length << 8) | bytes[offset++];
    }
  }

  const contentStart = offset;
  const contentEnd = contentStart + length;
  if (contentEnd > bytes.length) {
    throw new Error("ASN.1 content exceeds buffer");
  }

  const children = [];
  if (constructed) {
    let childOffset = contentStart;
    while (childOffset < contentEnd) {
      const child = readAsn1Node(bytes, childOffset);
      children.push(child);
      childOffset = child.end;
    }
  }

  return {
    tag,
    tagClass,
    constructed,
    tagNumber,
    start,
    contentStart,
    length,
    end: contentEnd,
    bytes: bytes.subarray(contentStart, contentEnd),
    children
  };
}

/**
 * Decode an ASN.1 OBJECT IDENTIFIER node's content bytes into dotted string notation.
 */
export function decodeOid(oidBytes) {
  if (!oidBytes || oidBytes.length === 0) return "";
  const first = oidBytes[0];
  const firstArc = first < 40 ? 0 : first < 80 ? 1 : 2;
  const secondArc = first - firstArc * 40;
  const parts = [String(firstArc), String(secondArc)];

  let value = 0n;
  for (let i = 1; i < oidBytes.length; i++) {
    const b = oidBytes[i];
    value = (value << 7n) | BigInt(b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(value.toString());
      value = 0n;
    }
  }
  return parts.join(".");
}

/**
 * Compute exact bit length of a positive ASN.1 DER INTEGER (stripping leading 0x00 sign byte).
 */
function integerBitLength(intBytes) {
  let idx = 0;
  while (idx < intBytes.length && intBytes[idx] === 0x00) {
    idx++;
  }
  if (idx >= intBytes.length) return 0;
  const firstNonZero = intBytes[idx];
  const leadingBits = 32 - Math.clz32(firstNonZero);
  return (intBytes.length - idx - 1) * 8 + leadingBits;
}

/**
 * Classify an OID (including heuristic fallback for emerging NIST/IETF PQC arcs).
 */
function lookupOidInfo(oid) {
  if (OID_MAP[oid]) {
    return { oid, ...OID_MAP[oid] };
  }
  // Future-proof check for NIST CSOR sigAlgs arc (2.16.840.1.101.3.4.3.x where x >= 17)
  if (oid.startsWith("2.16.840.1.101.3.4.3.")) {
    const sub = Number(oid.split(".").pop());
    if (sub >= 17) {
      return {
        oid,
        name: `NIST PQC Signature (${oid})`,
        family: "NIST-PQC",
        pq: true,
        category: 3
      };
    }
  }
  // IETF LAMPS Composite PQ signatures (1.3.6.1.5.5.7.6.37..60)
  if (oid.startsWith("1.3.6.1.5.5.7.6.")) {
    const sub = Number(oid.split(".").pop());
    if (sub >= 37 && sub <= 70) {
      return {
        oid,
        name: `Hybrid Composite PQC (${oid})`,
        family: "Composite-PQC",
        pq: true,
        hybrid: true,
        category: 3
      };
    }
  }
  return {
    oid,
    name: oid || "Unknown Algorithm",
    family: "Unknown",
    pq: false
  };
}

/**
 * Extract Common Name (CN, 2.5.4.3) or Organization (O, 2.5.4.10) from an X.509 Name SEQUENCE.
 */
function extractX509NameLabel(nameNode) {
  if (!nameNode || !nameNode.constructed) return "";
  let cn = "";
  let org = "";
  for (const rdnSet of nameNode.children) {
    if (!rdnSet.constructed) continue;
    for (const atvSeq of rdnSet.children) {
      if (!atvSeq.constructed || atvSeq.children.length < 2) continue;
      const oidNode = atvSeq.children[0];
      const valNode = atvSeq.children[1];
      if (!oidNode || oidNode.tagNumber !== 6 || !valNode) continue;
      const oid = decodeOid(oidNode.bytes);
      if (oid === "2.5.4.3" || oid === "2.5.4.10") {
        let str = "";
        for (let i = 0; i < valNode.bytes.length; i++) {
          const code = valNode.bytes[i];
          if (code >= 32 && code < 127) str += String.fromCharCode(code);
        }
        if (oid === "2.5.4.3" && str) cn = str;
        if (oid === "2.5.4.10" && str) org = str;
      }
    }
  }
  return cn || org || "";
}

/**
 * Parse a single DER-encoded X.509 certificate (Base64 string or Uint8Array).
 */
export function parseX509Certificate(certInput) {
  try {
    const der = certInput instanceof Uint8Array ? certInput : base64ToBytes(certInput);
    const root = readAsn1Node(der, 0);
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    if (!root.constructed || root.children.length < 3) {
      throw new Error("Invalid X.509 Certificate outer SEQUENCE");
    }

    const tbs = root.children[0];
    const outerSigAlgSeq = root.children[1];

    // outer signatureAlgorithm ::= SEQUENCE { algorithm OID, parameters OPTIONAL }
    const sigOidNode = outerSigAlgSeq.children[0];
    const signatureOid = sigOidNode && sigOidNode.tagNumber === 6 ? decodeOid(sigOidNode.bytes) : "";
    const sigInfo = lookupOidInfo(signatureOid);

    // TBSCertificate children:
    // [0] EXPLICIT Version (optional: tagClass === 2 && tagNumber === 0)
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let idx = 0;
    if (tbs.children[0] && tbs.children[0].tagClass === 2 && tbs.children[0].tagNumber === 0) {
      idx = 1;
    }
    const issuerLabel = extractX509NameLabel(tbs.children[idx + 2]);
    const subjectLabel = extractX509NameLabel(tbs.children[idx + 4]);
    // subjectPublicKeyInfo is at idx + 5
    const spki = tbs.children[idx + 5];
    if (!spki || !spki.constructed || spki.children.length < 2) {
      throw new Error("Missing SubjectPublicKeyInfo in TBSCertificate");
    }

    const algIdSeq = spki.children[0];
    const pubKeyBitStringNode = spki.children[1];

    const pubAlgOidNode = algIdSeq.children[0];
    const pubAlgOid = pubAlgOidNode && pubAlgOidNode.tagNumber === 6 ? decodeOid(pubAlgOidNode.bytes) : "";
    const pubAlgInfo = lookupOidInfo(pubAlgOid);

    let publicKeyBits = pubAlgInfo.bits || null;
    let curveName = null;
    let publicKeyByteLength = null;

    // BIT STRING first byte is unused-bits count (typically 0x00)
    const rawBitString = pubKeyBitStringNode.bytes;
    const keyPayload = rawBitString.length > 1 ? rawBitString.subarray(1) : new Uint8Array(0);
    publicKeyByteLength = keyPayload.length;

    if (pubAlgInfo.family === "RSA" && keyPayload.length > 0) {
      // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
      const rsaSeq = readAsn1Node(keyPayload, 0);
      if (rsaSeq.constructed && rsaSeq.children.length >= 1) {
        const modulusNode = rsaSeq.children[0];
        publicKeyBits = integerBitLength(modulusNode.bytes);
      }
    } else if (pubAlgInfo.family === "ECC") {
      // ECParameters ::= CHOICE { namedCurve OBJECT IDENTIFIER, ... }
      const paramNode = algIdSeq.children[1];
      if (paramNode && paramNode.tagNumber === 6) {
        const curveOid = decodeOid(paramNode.bytes);
        const curveInfo = OID_MAP[curveOid];
        if (curveInfo) {
          curveName = curveInfo.curve || curveInfo.name;
          publicKeyBits = curveInfo.bits;
        } else {
          curveName = curveOid;
        }
      }
      // Fallback derive bit size from uncompressed EC point (0x04 || X || Y)
      if (!publicKeyBits && keyPayload.length > 1 && keyPayload[0] === 0x04) {
        publicKeyBits = ((keyPayload.length - 1) / 2) * 8;
      }
    }

    const isPostQuantumPublicKey = Boolean(pubAlgInfo.pq);
    const isPostQuantumSignature = Boolean(sigInfo.pq);
    const isHybridCert = Boolean(pubAlgInfo.hybrid || sigInfo.hybrid);

    let keySummary = pubAlgInfo.name;
    if (curveName) {
      keySummary = `${pubAlgInfo.name} ${curveName} (${publicKeyBits}-bit)`;
    } else if (publicKeyBits) {
      keySummary = `${pubAlgInfo.name} ${publicKeyBits}-bit`;
    } else if (isPostQuantumPublicKey && publicKeyByteLength) {
      keySummary = `${pubAlgInfo.name} (${publicKeyByteLength} B public key, NIST Cat ${pubAlgInfo.category || "?"})`;
    }

    return {
      parsed: true,
      subjectLabel,
      issuerLabel,
      publicKeyAlgorithm: pubAlgInfo.name,
      publicKeyFamily: pubAlgInfo.family,
      publicKeyOid: pubAlgOid,
      publicKeyBits,
      publicKeyByteLength,
      curveName,
      keySummary,
      signatureAlgorithm: sigInfo.name,
      signatureOid,
      hasWeakSignatureOid: Boolean(sigInfo.weak),
      isPostQuantumPublicKey,
      isPostQuantumSignature,
      isPostQuantumCert: isPostQuantumPublicKey || isPostQuantumSignature,
      isHybridCert,
      pqCategory: pubAlgInfo.category || sigInfo.category || null
    };
  } catch (err) {
    return {
      parsed: false,
      error: err instanceof Error ? err.message : String(err)
    };
  }
}

/**
 * Parse an entire DER certificate chain (`string[]` from CDP `certificateSecurityState.certificate`).
 */
export function parseCertificateChain(certBase64List) {
  if (!Array.isArray(certBase64List) || certBase64List.length === 0) {
    return null;
  }
  const parsedChain = certBase64List.map((b64, index) => ({
    position: index === 0 ? "Leaf (Server)" : index === certBase64List.length - 1 && certBase64List.length > 1 ? "Root / Top Intermediate" : `Intermediate #${index}`,
    ...parseX509Certificate(b64)
  }));

  const leaf = parsedChain[0];
  const validCerts = parsedChain.filter((c) => c.parsed);
  const allChainPostQuantum = validCerts.length > 0 && validCerts.every((c) => c.isPostQuantumCert);
  const anyWeakSignature = validCerts.some((c) => c.hasWeakSignatureOid);

  return {
    chainLength: parsedChain.length,
    leaf: leaf && leaf.parsed ? leaf : null,
    chain: parsedChain,
    leafIsPostQuantum: Boolean(leaf && leaf.parsed && leaf.isPostQuantumCert),
    allChainPostQuantum,
    anyWeakSignature
  };
}
