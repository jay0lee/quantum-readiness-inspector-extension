import { parseCertificateChain, decodeTlsSignatureScheme, lookupKnownIssuerCa } from "./x509.js";

/**
 * Formal Scoring Contract:
 * Implements Quantum Readiness Grading Specification v1.0 (`GRADING_SPEC.md`).
 * Keep all point allocations, deductions, Extra Credit gates, and grade cutoffs
 * synchronized with `GRADING_SPEC.md` and `quantum-grade.sh`.
 */
export const GRADING_SPEC_VERSION = "1.0";

/**
 * Authoritative Source-of-Truth Cryptography Standards & Deployment Guides.
 */
export const STANDARDS_LINKS = {
  CHROME_P256_CA: {
    label: "Chrome P-256 CA Distrust",
    url: "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
  },
  CHROME_ROOT_POLICY: {
    label: "Chrome Root Policy",
    url: "https://www.chromium.org/Home/chromium-security/root-ca-policy/"
  },
  FIPS_203: {
    label: "NIST FIPS 203 (ML-KEM)",
    url: "https://csrc.nist.gov/pubs/fips/203/final"
  },
  FIPS_204: {
    label: "NIST FIPS 204 (ML-DSA)",
    url: "https://csrc.nist.gov/pubs/fips/204/final"
  },
  FIPS_205: {
    label: "NIST FIPS 205 (SLH-DSA)",
    url: "https://csrc.nist.gov/pubs/fips/205/final"
  },
  NIST_IR_8547: {
    label: "NIST IR 8547 (PQC Transition)",
    url: "https://csrc.nist.gov/pubs/ir/8547/final"
  },
  NIST_SP_800_57: {
    label: "NIST SP 800-57 (Key Sizes)",
    url: "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
  },
  NIST_SP_800_38D: {
    label: "NIST SP 800-38D (AES-GCM)",
    url: "https://csrc.nist.gov/pubs/sp/800/38/d/final"
  },
  RFC_10024: {
    label: "IETF RFC 10024 (Hybrid ML-KEM)",
    url: "https://www.rfc-editor.org/rfc/rfc10024"
  },
  RFC_8446: {
    label: "IETF RFC 8446 (TLS 1.3)",
    url: "https://www.rfc-editor.org/rfc/rfc8446"
  },
  RFC_9001: {
    label: "IETF RFC 9001 (QUIC-TLS)",
    url: "https://www.rfc-editor.org/rfc/rfc9001"
  },
  RFC_8439: {
    label: "IETF RFC 8439 (ChaCha20)",
    url: "https://www.rfc-editor.org/rfc/rfc8439"
  },
  IETF_MTC: {
    label: "IETF Merkle Tree Certs",
    url: "https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/"
  },
  NSA_CNSA2: {
    label: "NSA CNSA 2.0 Suite",
    url: "https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF"
  },
  PQC_SERVER_GUIDE: {
    label: "Server PQC Deployment Guide",
    url: "https://developers.cloudflare.com/ssl/post-quantum-cryptography/"
  }
};

/**
 * Analyze the negotiated TLS key exchange / group.
 */
export function analyzeKeyExchange(keyExchangeGroup = "", keyExchange = "", protocol = "") {
  const rawGroup = (keyExchangeGroup || "").trim();
  const rawKex = (keyExchange || "").trim();
  const combined = `${rawGroup} ${rawKex}`.trim();
  const norm = combined.toUpperCase().replace(/[-_\s]/g, "");

  if (!combined) {
    return {
      displayName: protocol ? "Unknown / Cached Session" : "None",
      rawGroup,
      rawKeyExchange: rawKex,
      quantumReady: false,
      isHybrid: false,
      isStandardPqc: false,
      isDraftPqc: false,
      isCategory5Kem: false,
      hasNarrowClassicalMargin: false,
      keySizeSummary: "Unknown",
      nistCategory: null,
      points: 0,
      maxPoints: 55,
      tier: "unknown",
      explanation: "Key exchange not reported (likely served from local cache).",
      links: [STANDARDS_LINKS.RFC_10024]
    };
  }

  // 1. NIST Category 5 Standardized ML-KEM-1024 (Hybrid or Pure)
  if (norm.includes("MLKEM1024")) {
    const isHybrid =
      norm.includes("SECP384") ||
      norm.includes("P384") ||
      norm.includes("SECP521") ||
      norm.includes("P521") ||
      norm.includes("X448") ||
      norm.includes("X25519");
    const classicalPart =
      norm.includes("SECP384") || norm.includes("P384")
        ? "P-384 (384-bit ECC)"
        : norm.includes("SECP521") || norm.includes("P521")
          ? "P-521 (521-bit ECC)"
          : norm.includes("X448")
            ? "X448 (448-bit ECC)"
            : norm.includes("X25519")
              ? "X25519 (256-bit ECC)"
              : null;

    return {
      displayName: rawGroup || rawKex,
      rawGroup,
      rawKeyExchange: rawKex,
      quantumReady: true,
      isHybrid,
      isStandardPqc: true,
      isDraftPqc: false,
      isCategory5Kem: true,
      hasNarrowClassicalMargin: false,
      keySizeSummary: isHybrid
        ? `${classicalPart} + ML-KEM-1024 (NIST Cat 5)`
        : "Pure ML-KEM-1024 (NIST Cat 5)",
      nistCategory: 5,
      points: 55,
      maxPoints: 55,
      tier: "pqc-cat5",
      explanation: "Category 5 post-quantum key exchange blocks Harvest-Now-Decrypt-Later (+10 bonus).",
      links: [STANDARDS_LINKS.FIPS_203, STANDARDS_LINKS.NSA_CNSA2, STANDARDS_LINKS.RFC_10024]
    };
  }

  // 2. NIST Category 3 Standardized ML-KEM-768 (Hybrid or Pure — Top Standard Grade!)
  if (norm.includes("MLKEM768")) {
    const usesP256 = norm.includes("SECP256") || norm.includes("P256");
    const isHybrid =
      norm.includes("X25519") ||
      usesP256 ||
      norm.includes("SECP384") ||
      norm.includes("P384");
    const classicalPart = norm.includes("X25519")
      ? "X25519 (256-bit ECC)"
      : usesP256
        ? "P-256 (256-bit ECC)"
        : norm.includes("SECP384") || norm.includes("P384")
          ? "P-384 (384-bit ECC)"
          : "Classical ECC";

    return {
      displayName: rawGroup || rawKex,
      rawGroup,
      rawKeyExchange: rawKex,
      quantumReady: true,
      isHybrid,
      isStandardPqc: true,
      isDraftPqc: false,
      isCategory5Kem: false,
      hasNarrowClassicalMargin: false,
      keySizeSummary: isHybrid
        ? `${classicalPart} + ML-KEM-768 (NIST Cat 3)`
        : "Pure ML-KEM-768 (NIST Cat 3)",
      nistCategory: 3,
      points: 55,
      maxPoints: 55,
      tier: "pqc-standard",
      explanation: isHybrid
        ? "Standard hybrid ML-KEM-768 protects traffic against Harvest-Now-Decrypt-Later."
        : "Standardized ML-KEM-768 protects traffic against Harvest-Now-Decrypt-Later.",
      links: [STANDARDS_LINKS.FIPS_203, STANDARDS_LINKS.RFC_10024]
    };
  }

  // 3. NIST Category 1 Standardized ML-KEM-512
  if (norm.includes("MLKEM512")) {
    const isHybrid = norm.includes("X25519") || norm.includes("SECP256") || norm.includes("P256");
    return {
      displayName: rawGroup || rawKex,
      rawGroup,
      rawKeyExchange: rawKex,
      quantumReady: true,
      isHybrid,
      isStandardPqc: true,
      isDraftPqc: false,
      isCategory5Kem: false,
      hasNarrowClassicalMargin: false,
      keySizeSummary: `${isHybrid ? "Hybrid " : ""}ML-KEM-512 (NIST Cat 1)`,
      nistCategory: 1,
      points: 48,
      maxPoints: 55,
      tier: "pqc-cat1",
      explanation: "Quantum-resistant Category 1 KEM; ML-KEM-768+ is recommended for full margin.",
      links: [STANDARDS_LINKS.FIPS_203, STANDARDS_LINKS.RFC_10024]
    };
  }

  // 4. Pre-Standard / Draft Post-Quantum KEMs (Kyber Draft00, CECPQ2, FrodoKEM, BIKE, HQC)
  if (
    norm.includes("KYBER") ||
    norm.includes("CECPQ2") ||
    norm.includes("FRODO") ||
    norm.includes("BIKE") ||
    norm.includes("HQC") ||
    norm.includes("NTRU") ||
    norm.includes("SIKE")
  ) {
    if (norm.includes("SIKE")) {
      return {
        displayName: rawGroup || rawKex,
        rawGroup,
        rawKeyExchange: rawKex,
        quantumReady: false,
        isHybrid: norm.includes("X25519") || norm.includes("P256"),
        isStandardPqc: false,
        isDraftPqc: false,
        isCategory5Kem: false,
        hasNarrowClassicalMargin: true,
        keySizeSummary: "Broken SIKE candidate",
        nistCategory: null,
        points: 10,
        maxPoints: 55,
        tier: "broken-pqc",
        explanation: "SIKE was broken classically; migrate immediately to FIPS 203 ML-KEM.",
        links: [STANDARDS_LINKS.FIPS_203]
      };
    }

    const isDraft = norm.includes("KYBER") || norm.includes("CECPQ2") || norm.includes("DRAFT");
    const isCat5 = norm.includes("1024") || norm.includes("1344") || norm.includes("256");
    return {
      displayName: rawGroup || rawKex,
      rawGroup,
      rawKeyExchange: rawKex,
      quantumReady: true,
      isHybrid: norm.includes("X25519") || norm.includes("SECP") || norm.includes("P256") || norm.includes("CECPQ2"),
      isStandardPqc: !isDraft,
      isDraftPqc: isDraft,
      isCategory5Kem: false,
      hasNarrowClassicalMargin: false,
      keySizeSummary: isDraft ? "Pre-FIPS 203 Draft Hybrid PQC" : `Alternative PQC KEM${isCat5 ? " (High Cat)" : ""}`,
      nistCategory: isCat5 ? 5 : 3,
      points: isDraft ? 48 : 52,
      maxPoints: 55,
      tier: isDraft ? "pqc-draft" : "pqc-alt",
      explanation: isDraft
        ? "Quantum-resistant draft group; upgrade server TLS to final RFC 10024 ML-KEM."
        : "Quantum-resistant key encapsulation mechanism.",
      links: [STANDARDS_LINKS.RFC_10024, STANDARDS_LINKS.FIPS_203]
    };
  }

  // 5. Modern Classical Ephemeral Diffie-Hellman (ECDHE / X25519 / P-256 / P-384 / P-521 / FFDHE)
  if (
    norm.includes("X25519") ||
    norm.includes("X448") ||
    norm.includes("P256") ||
    norm.includes("SECP256R1") ||
    norm.includes("PRIME256V1") ||
    norm.includes("P384") ||
    norm.includes("SECP384R1") ||
    norm.includes("P521") ||
    norm.includes("SECP521R1") ||
    norm.includes("ECDHE") ||
    norm.includes("FFDHE") ||
    norm.includes("DHE")
  ) {
    const isStrongerClassical =
      norm.includes("P384") ||
      norm.includes("SECP384") ||
      norm.includes("P521") ||
      norm.includes("SECP521") ||
      norm.includes("X448") ||
      norm.includes("FFDHE3072") ||
      norm.includes("FFDHE4096");

    const isP256 =
      norm.includes("P256") || norm.includes("SECP256") || norm.includes("PRIME256");

    let keySizeSummary = "Classical Ephemeral DH";
    if (norm.includes("X25519")) keySizeSummary = "256-bit ECC (X25519 — Narrowing Quantum Margin)";
    else if (norm.includes("X448")) keySizeSummary = "448-bit ECC (X448)";
    else if (isP256) keySizeSummary = "256-bit ECC (NIST P-256 — Narrowing Quantum Margin)";
    else if (norm.includes("P384") || norm.includes("SECP384")) keySizeSummary = "384-bit ECC (NIST P-384)";
    else if (norm.includes("P521") || norm.includes("SECP521")) keySizeSummary = "521-bit ECC (NIST P-521)";
    else if (norm.includes("FFDHE4096")) keySizeSummary = "4096-bit Finite-Field DH";
    else if (norm.includes("FFDHE3072")) keySizeSummary = "3072-bit Finite-Field DH";
    else if (norm.includes("FFDHE2048")) keySizeSummary = "2048-bit Finite-Field DH (Narrowing Margin)";

    const points = isStrongerClassical ? 18 : 14;
    const explanation = isStrongerClassical
      ? "Wider classical margin than P-256, but vulnerable to Shor's algorithm and HNDL recording."
      : "Vulnerable to Shor's algorithm with shrinking 256-bit qubit estimates; exposed to HNDL.";

    return {
      displayName: rawGroup ? (rawKex ? `${rawKex} (${rawGroup})` : rawGroup) : rawKex,
      rawGroup,
      rawKeyExchange: rawKex,
      quantumReady: false,
      isHybrid: false,
      isStandardPqc: false,
      isDraftPqc: false,
      isCategory5Kem: false,
      hasNarrowClassicalMargin: !isStrongerClassical,
      keySizeSummary,
      nistCategory: null,
      points,
      maxPoints: 55,
      tier: isStrongerClassical ? "classical-strong" : "classical-256",
      explanation,
      links: [STANDARDS_LINKS.NIST_IR_8547, STANDARDS_LINKS.RFC_10024]
    };
  }

  // 6. Static RSA or Legacy/Obsolete Key Exchange
  return {
    displayName: rawGroup || rawKex || "Legacy RSA / Static Key Exchange",
    rawGroup,
    rawKeyExchange: rawKex,
    quantumReady: false,
    isHybrid: false,
    isStandardPqc: false,
    isDraftPqc: false,
    isCategory5Kem: false,
    hasNarrowClassicalMargin: true,
    keySizeSummary: "Static / Non-Ephemeral Classical",
    nistCategory: null,
    points: 0,
    maxPoints: 55,
    tier: "classical-obsolete",
    explanation: "Lacks both forward secrecy and post-quantum protection.",
    links: [STANDARDS_LINKS.RFC_8446, STANDARDS_LINKS.NIST_IR_8547]
  };
}

/**
 * Analyze the negotiated TLS / QUIC protocol version.
 */
export function analyzeProtocol(protocol = "") {
  const raw = (protocol || "").trim();
  const upper = raw.toUpperCase();

  if (
    upper.includes("TLS 1.3") ||
    upper.includes("TLSV1.3") ||
    upper === "TLS1.3" ||
    upper.includes("QUIC") ||
    upper.includes("HTTP/3")
  ) {
    const isQuic = upper.includes("QUIC") || upper.includes("HTTP/3");
    return {
      displayName: isQuic ? "QUIC (TLS 1.3 / HTTP/3)" : "TLS 1.3",
      rawProtocol: raw,
      isModernTls13: true,
      isObsolete: false,
      points: 20,
      maxPoints: 20,
      explanation: isQuic
        ? "HTTP/3 QUIC transport with encrypted TLS 1.3 handshake and PQC key-share support."
        : "Encrypted handshake required for hybrid post-quantum key exchange.",
      links: isQuic
        ? [STANDARDS_LINKS.RFC_9001, STANDARDS_LINKS.RFC_8446]
        : [STANDARDS_LINKS.RFC_8446]
    };
  }

  if (upper.includes("TLS 1.2") || upper.includes("TLSV1.2") || upper === "TLS1.2") {
    return {
      displayName: "TLS 1.2",
      rawProtocol: raw,
      isModernTls13: false,
      isObsolete: false,
      points: 10,
      maxPoints: 20,
      explanation: "Legacy handshake; browsers require TLS 1.3 to negotiate ML-KEM.",
      links: [STANDARDS_LINKS.RFC_8446, STANDARDS_LINKS.RFC_10024]
    };
  }

  if (
    upper.includes("TLS 1.1") ||
    upper.includes("TLSV1.1") ||
    upper.includes("TLS 1.0") ||
    upper.includes("TLSV1.0") ||
    upper.includes("SSL")
  ) {
    return {
      displayName: raw || "Obsolete SSL/TLS",
      rawProtocol: raw,
      isModernTls13: false,
      isObsolete: true,
      points: 0,
      maxPoints: 20,
      explanation: "Deprecated and insecure transport version.",
      links: [STANDARDS_LINKS.RFC_8446]
    };
  }

  return {
    displayName: raw || "Unencrypted / None",
    rawProtocol: raw,
    isModernTls13: false,
    isObsolete: true,
    points: 0,
    maxPoints: 20,
    explanation: "No TLS transport encryption.",
    links: [STANDARDS_LINKS.RFC_8446]
  };
}

/**
 * Analyze the symmetric bulk cipher and effective post-quantum Grover bit strength.
 */
export function analyzeCipher(cipher = "", mac = "") {
  const rawCipher = (cipher || "").trim();
  const rawMac = (mac || "").trim();
  const upper = rawCipher.toUpperCase();

  if (!rawCipher) {
    return {
      displayName: "None",
      rawCipher,
      rawMac,
      keyBits: 0,
      quantumGroverBits: 0,
      isAead: false,
      is256BitStrong: false,
      points: 0,
      maxPoints: 15,
      explanation: "No symmetric cipher negotiated.",
      links: []
    };
  }

  const isBroken =
    upper.includes("RC4") ||
    upper.includes("3DES") ||
    upper.includes("DES") ||
    upper.includes("NULL") ||
    upper.includes("EXPORT") ||
    rawMac.toUpperCase() === "MD5";

  if (isBroken) {
    return {
      displayName: rawMac ? `${rawCipher} (${rawMac})` : rawCipher,
      rawCipher,
      rawMac,
      keyBits: upper.includes("3DES") ? 112 : 64,
      quantumGroverBits: upper.includes("3DES") ? 56 : 32,
      isAead: false,
      is256BitStrong: false,
      points: 0,
      maxPoints: 15,
      explanation: "Broken legacy cipher; upgrade to 256-bit AEAD.",
      links: [STANDARDS_LINKS.NIST_SP_800_38D]
    };
  }

  // Strip trailing PRF/HKDF/MAC hash suffix (e.g. `_SHA256` in `TLS_AES_128_GCM_SHA256`
  // or `-SHA256` in `ECDHE-RSA-AES128-GCM-SHA256`) BEFORE checking bulk key bit size so
  // `SHA256` is never misclassified as a 256-bit symmetric cipher!
  const cipherWithoutHash = upper.replace(/[-_]SHA(1|224|256|384|512)$/, "");
  const isChaCha20 = cipherWithoutHash.includes("CHACHA20");
  const is256 = isChaCha20 || cipherWithoutHash.includes("256");
  const is128 = !is256 && cipherWithoutHash.includes("128");
  const keyBits = is256 ? 256 : is128 ? 128 : 128;
  const isExplicitCbc =
    upper.includes("CBC") ||
    (!upper.includes("GCM") &&
      !upper.includes("CCM") &&
      !upper.includes("POLY1305") &&
      /[-_]SHA(1|256|384)?$/.test(upper));
  const isAead =
    !isExplicitCbc &&
    (upper.includes("GCM") ||
      upper.includes("POLY1305") ||
      upper.includes("CCM") ||
      (!rawMac && (upper.startsWith("TLS_AES_") || upper.startsWith("TLS_CHACHA20"))));

  const cipherSpecLink = isChaCha20 ? STANDARDS_LINKS.RFC_8439 : STANDARDS_LINKS.NIST_SP_800_38D;
  const isAes256Aead = !isChaCha20 && cipherWithoutHash.includes("AES") && keyBits >= 256;

  if (isAead) {
    return {
      displayName: rawCipher,
      rawCipher,
      rawMac,
      keyBits,
      quantumGroverBits: keyBits / 2,
      isAead: true,
      is256BitStrong: isAes256Aead,
      points: 15,
      maxPoints: 15,
      explanation: isAes256Aead
        ? "AES-256 AEAD retains ~128-bit margin under Grover's search (+5 bonus)."
        : isChaCha20
          ? "Modern 256-bit stream AEAD (mobile/client preference; negotiated AES-256-GCM earns +5)."
          : "Quantum-safe 128-bit AEAD (stock Chrome's 1st choice; negotiated AES-256-GCM earns +5).",
      links: [cipherSpecLink, STANDARDS_LINKS.NSA_CNSA2]
    };
  }

  return {
    displayName: rawMac ? `${rawCipher} (${rawMac})` : rawCipher,
    rawCipher,
    rawMac,
    keyBits,
    quantumGroverBits: keyBits / 2,
    isAead: false,
    is256BitStrong: false,
    points: 5,
    maxPoints: 15,
    explanation: "Legacy CBC mode; prefer AES-GCM or ChaCha20-Poly1305 AEAD.",
    links: [STANDARDS_LINKS.NIST_SP_800_38D]
  };
}

/**
 * Determine if a parsed classical certificate uses a transitional baseline key size
 * (`RSA-2048` / `<3072` or `EC-256` / `P-256` / `Ed25519`).
 */
function isTransitionalClassicalCertKey(certNode) {
  if (!certNode || !certNode.parsed || certNode.isPostQuantumCert) {
    return false;
  }
  if (
    certNode.publicKeyFamily === "RSA" &&
    certNode.publicKeyBits &&
    certNode.publicKeyBits >= 2048 &&
    certNode.publicKeyBits < 3072
  ) {
    return true;
  }
  if (
    (certNode.publicKeyFamily === "ECC" || certNode.publicKeyFamily === "EdDSA") &&
    certNode.publicKeyBits &&
    certNode.publicKeyBits >= 224 &&
    certNode.publicKeyBits < 384
  ) {
    return true;
  }
  return false;
}

/**
 * Analyze server certificate health, X.509 DER public key details, and PQC signature support.
 */
export function analyzeCertificate(certState = {}, overallSecurityState = "secure", issueIds = []) {
  const chainInfo = parseCertificateChain(certState.certificate);
  const tlsSchemeLeaf = decodeTlsSignatureScheme(certState.serverSignatureAlgorithm);
  const leaf = (chainInfo && chainInfo.leaf) || tlsSchemeLeaf || null;
  const keySource =
    chainInfo && chainInfo.leaf
      ? "X.509 DER Chain"
      : tlsSchemeLeaf
        ? `TLS Handshake (${tlsSchemeLeaf.schemeHex})`
        : "Browser Trust Metadata";

  const subjectName = certState.subjectName || "";
  const issuer = certState.issuer || "";
  const sanList = Array.isArray(certState.sanList) ? certState.sanList : null;
  const encryptedClientHello = Boolean(certState.encryptedClientHello);
  const validFrom = certState.validFrom || null;
  const validTo = certState.validTo || null;
  const nowSec = Math.floor(Date.now() / 1000);

  const isExpiredOrNotYetValid =
    (validTo && validTo < nowSec) || (validFrom && validFrom > nowSec + 300);

  const hasCertNetworkError = Boolean(certState.certificateNetworkError);
  const hasWeakSig =
    Boolean(certState.certificateHasWeakSignature) ||
    Boolean(certState.certificateHasSha1Signature) ||
    Boolean(chainInfo && chainInfo.anyWeakSignature) ||
    Boolean(leaf && leaf.hasWeakSignatureOid);

  const brokenKeySize =
    leaf &&
    ((leaf.publicKeyFamily === "RSA" && leaf.publicKeyBits && leaf.publicKeyBits < 2048) ||
      (leaf.publicKeyFamily === "ECC" && leaf.publicKeyBits && leaf.publicKeyBits < 224));

  const isBrokenSecurity =
    overallSecurityState === "insecure" ||
    overallSecurityState === "insecure-broken" ||
    hasCertNetworkError ||
    isExpiredOrNotYetValid ||
    hasWeakSig ||
    Boolean(brokenKeySize);

  const hasActiveMixedContent =
    issueIds.includes("ran-mixed-content") || issueIds.includes("insecure-input-events");
  const hasPassiveMixedContent =
    issueIds.includes("displayed-mixed-content") || issueIds.includes("mixed-content");

  const isPostQuantumCert = Boolean(leaf && leaf.isPostQuantumCert);
  const isHybridCert = Boolean(leaf && leaf.isHybridCert);
  const hasTransitionalKeySize = isTransitionalClassicalCertKey(leaf);

  // Detect P-256 CAs (upcoming Chrome 164 Mar 15, 2027 distrust!) and RSA-2048 CAs in chain
  const p256CaNames = [];
  const rsa2048CaNames = [];
  const inferredIssuerCa = lookupKnownIssuerCa(issuer);

  if (chainInfo && Array.isArray(chainInfo.chain) && chainInfo.chain.length > 1) {
    for (const caNode of chainInfo.chain.slice(1)) {
      if (!caNode || !caNode.parsed || caNode.isPostQuantumCert) continue;
      const caName = caNode.subjectLabel || caNode.position;
      if (
        (caNode.publicKeyFamily === "ECC" || caNode.publicKeyFamily === "EdDSA") &&
        caNode.publicKeyBits &&
        caNode.publicKeyBits <= 256
      ) {
        p256CaNames.push(caName);
      } else if (
        caNode.publicKeyFamily === "RSA" &&
        caNode.publicKeyBits &&
        caNode.publicKeyBits >= 2048 &&
        caNode.publicKeyBits < 3072
      ) {
        rsa2048CaNames.push(caName);
      }
    }
  } else if (inferredIssuerCa) {
    if (inferredIssuerCa.publicKeyFamily === "ECC" && inferredIssuerCa.publicKeyBits <= 256) {
      p256CaNames.push(inferredIssuerCa.issuerName);
    } else if (
      inferredIssuerCa.publicKeyFamily === "RSA" &&
      inferredIssuerCa.publicKeyBits >= 2048 &&
      inferredIssuerCa.publicKeyBits < 3072
    ) {
      rsa2048CaNames.push(inferredIssuerCa.issuerName);
    }
  }

  const hasP256CaInChain = p256CaNames.length > 0;
  const hasRsa2048CaInChain = rsa2048CaNames.length > 0;
  const caHasTransitionalKey = hasP256CaInChain || hasRsa2048CaInChain;

  let points = 10;
  let statusLabel = "Valid Trusted Certificate";
  let explanation = "";
  let links = [STANDARDS_LINKS.NIST_SP_800_57, STANDARDS_LINKS.NIST_IR_8547];

  if (isBrokenSecurity || hasActiveMixedContent) {
    points = 0;
    statusLabel = hasCertNetworkError
      ? `Certificate Error (${certState.certificateNetworkError})`
      : isExpiredOrNotYetValid
        ? "Certificate Expired / Not Yet Valid"
        : hasWeakSig
          ? "Weak Signature (SHA-1/MD5)"
          : brokenKeySize
            ? `Critically Weak Key (${leaf.keySummary})`
            : hasActiveMixedContent
              ? "Active Mixed Content"
              : "Untrusted Connection";
    explanation = "Transport authentication failed; connection cannot be trusted.";
  } else if (hasPassiveMixedContent || overallSecurityState === "neutral") {
    points = 5;
    statusLabel = "Valid Cert (Mixed Content)";
    explanation = "Certificate is valid, but page loads passive HTTP subresources.";
  } else if (isPostQuantumCert) {
    points = 10;
    statusLabel = isHybridCert
      ? "Post-Quantum Hybrid Certificate"
      : `Post-Quantum Certificate (${leaf.signatureAlgorithm || leaf.keySummary})`;
    explanation = "Post-quantum server authentication resists real-time quantum forgery (+10 bonus).";
    links =
      leaf.publicKeyFamily === "SLH-DSA"
        ? [STANDARDS_LINKS.FIPS_205, STANDARDS_LINKS.IETF_MTC]
        : [STANDARDS_LINKS.FIPS_204, STANDARDS_LINKS.IETF_MTC];
  } else {
    // Base classical certificate score with separate Leaf and CA-chain deductions
    const leafUnknownRsaModulus = Boolean(leaf && leaf.publicKeyFamily === "RSA" && !leaf.publicKeyBits);
    let score = leaf ? (leafUnknownRsaModulus ? 9 : 10) : 9;
    if (hasTransitionalKeySize) score -= 2; // -2 for RSA-2048 / EC-256 leaf
    if (hasP256CaInChain) score -= 4;       // -4 for P-256 CA (Chrome Mar 15, 2027 distrust!)
    else if (hasRsa2048CaInChain) score -= 1; // -1 for RSA-2048 CA in chain
    points = Math.max(2, score);

    if (hasP256CaInChain) {
      const caShort = p256CaNames[0].slice(0, 28);
      statusLabel = `${leaf ? leaf.keySummary : "Cert"} • P-256 CA Risk`;
      explanation = `CA chain uses P-256 (${caShort}); Chrome 164 distrusts P-256 CAs Mar 15, 2027.`;
      links = [STANDARDS_LINKS.CHROME_P256_CA, STANDARDS_LINKS.CHROME_ROOT_POLICY];
    } else if (hasRsa2048CaInChain && !hasTransitionalKeySize && leaf && !leafUnknownRsaModulus) {
      const caShort = rsa2048CaNames[0].slice(0, 28);
      statusLabel = `${leaf.keySummary} (RSA-2048 CA Chain)`;
      explanation = `Strong leaf key, but CA (${caShort}) uses weaker RSA-2048 signing key.`;
      links = [STANDARDS_LINKS.NIST_IR_8547, STANDARDS_LINKS.CHROME_ROOT_POLICY];
    } else if (hasRsa2048CaInChain) {
      const caShort = rsa2048CaNames[0].slice(0, 28);
      statusLabel = `${leaf ? leaf.keySummary : "RSA"} (RSA-2048 Chain)`;
      explanation = `Chain uses RSA-2048 CA (${caShort}); migrate toward P-384+ or RSA-3072+ CAs.`;
      links = [STANDARDS_LINKS.NIST_IR_8547, STANDARDS_LINKS.NIST_SP_800_57];
    } else if (hasTransitionalKeySize) {
      statusLabel = `${leaf.keySummary} (Transitional Leaf)`;
      explanation =
        "Safe against live forgery today (clean CA chain), but industry favors P-384+ / RSA-3072+.";
      links = [STANDARDS_LINKS.NIST_IR_8547, STANDARDS_LINKS.NIST_SP_800_57];
    } else if (leafUnknownRsaModulus) {
      statusLabel = `${leaf.keySummary}`;
      explanation = "RSA handshake verified; click All Origins ↻ to check 2048 vs 3072+ modulus bits.";
      links = [STANDARDS_LINKS.NIST_SP_800_57, STANDARDS_LINKS.NIST_IR_8547];
    } else if (leaf) {
      statusLabel = `${leaf.keySummary} (Strong Chain)`;
      explanation = "Meets P-384+ / RSA-3072+ key-size guidance across leaf and CA chain.";
      links = [STANDARDS_LINKS.NIST_SP_800_57, STANDARDS_LINKS.IETF_MTC];
    } else {
      statusLabel = subjectName || issuer ? "Trusted WebPKI Certificate" : "Trusted Certificate";
      explanation = "Trusted certificate; click All Origins ↻ to inspect raw key size.";
      links = [STANDARDS_LINKS.NIST_SP_800_57];
    }
  }

  return {
    subjectName,
    issuer,
    inferredIssuerCa,
    p256CaNames,
    rsa2048CaNames,
    hasP256CaInChain,
    hasRsa2048CaInChain,
    sanList,
    encryptedClientHello,
    keySource,
    validFrom,
    validTo,
    keySummary: leaf ? leaf.keySummary : "Classical WebPKI Key",
    publicKeyAlgorithm: leaf ? leaf.publicKeyAlgorithm : null,
    publicKeyBits: leaf ? leaf.publicKeyBits : null,
    curveName: leaf ? leaf.curveName : null,
    signatureAlgorithm: leaf ? leaf.signatureAlgorithm : null,
    chainLength: chainInfo ? chainInfo.chainLength : null,
    chain: chainInfo ? chainInfo.chain : null,
    isPostQuantumCert,
    isHybridCert,
    hasTransitionalKeySize,
    caHasTransitionalKey,
    allChainPostQuantum: Boolean(chainInfo && chainInfo.allChainPostQuantum),
    isBrokenSecurity,
    statusLabel,
    points,
    maxPoints: 10,
    explanation,
    links
  };
}

/**
 * Map numeric score + extra credit + critical security flags to the Classic Plus/Minus Scale:
 *   A+: 97–100+ (requires extraCreditPoints > 0; otherwise 97–100 maps to A)
 *   A : 93–96   (and 97–100 when extraCreditPoints === 0)
 *   A-: 90–92
 *   B+: 87–89
 *   B : 83–86
 *   B-: 80–82
 *   C+: 77–79
 *   C : 73–76
 *   C-: 70–72
 *   D+: 67–69
 *   D : 63–66
 *   D-: 60–62
 *   F : < 60 (or unencrypted HTTP / broken certificate / obsolete SSL–TLS 1.1)
 */
export function computeGrade(baseScore, extraCreditPoints, flags = {}) {
  if (flags.browserProtected) {
    return {
      grade: "N/A",
      verdict: "Browser-Protected Store Page",
      quantumReady: false,
      tier: "na"
    };
  }

  if (flags.notApplicable) {
    return {
      grade: "N/A",
      verdict: "Not a Network Web Page",
      quantumReady: false,
      tier: "na"
    };
  }

  if (flags.unencryptedHttp) {
    return {
      grade: "F",
      verdict: "Unencrypted HTTP — Not Secure",
      quantumReady: false,
      tier: "critical"
    };
  }

  if (flags.obsoleteProtocol) {
    return {
      grade: "F",
      verdict: "Obsolete SSL/TLS Protocol",
      quantumReady: false,
      tier: "critical"
    };
  }

  if (flags.brokenCert) {
    return {
      grade: "F",
      verdict: "Broken Certificate / Trust Failure",
      quantumReady: false,
      tier: "critical"
    };
  }

  const numericScore = baseScore + (extraCreditPoints || 0);
  const quantumReady = Boolean(flags.quantumKeyExchange);

  let grade;
  if (numericScore >= 97 && extraCreditPoints > 0) {
    grade = "A+";
  } else if (numericScore >= 93) {
    grade = "A";
  } else if (numericScore >= 90) {
    grade = "A-";
  } else if (numericScore >= 87) {
    grade = "B+";
  } else if (numericScore >= 83) {
    grade = "B";
  } else if (numericScore >= 80) {
    grade = "B-";
  } else if (numericScore >= 77) {
    grade = "C+";
  } else if (numericScore >= 73) {
    grade = "C";
  } else if (numericScore >= 70) {
    grade = "C-";
  } else if (numericScore >= 67) {
    grade = "D+";
  } else if (numericScore >= 63) {
    grade = "D";
  } else if (numericScore >= 60) {
    grade = "D-";
  } else {
    grade = "F";
  }

  let verdict;
  if (flags.p256CaDistrust && quantumReady) {
    verdict = "Quantum Ready — P-256 CA Distrust Warning";
  } else if (!quantumReady) {
    verdict =
      numericScore >= 60
        ? "Classical Modern — Not Quantum Ready"
        : "Classical TLS — Not Quantum Ready";
  } else if (grade === "A+") {
    verdict = "Quantum Ready + Extra Credit";
  } else if (grade === "A" || grade === "A-") {
    verdict = "Quantum Ready";
  } else {
    verdict = "Partially Quantum Ready";
  }

  return {
    grade,
    verdict,
    quantumReady,
    tier: quantumReady ? (grade === "A+" ? "quantum-plus" : "quantum-top") : "classical"
  };
}

export function parseUrlSafe(urlStr) {
  if (!urlStr || typeof urlStr !== "string") return null;
  if (typeof URL === "function") {
    try {
      return new URL(urlStr);
    } catch {
      return null;
    }
  }
  const m = urlStr.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^/?#]+)(\/[^?#]*)?/);
  if (!m) {
    const schemeOnly = urlStr.match(/^([a-zA-Z][a-zA-Z0-9+.-]*:)/);
    if (!schemeOnly) return null;
    return {
      protocol: schemeOnly[1].toLowerCase(),
      hostname: "",
      pathname: "",
      origin: urlStr
    };
  }
  const protocol = m[1].toLowerCase();
  const host = m[2];
  const pathname = m[3] || "/";
  const hostname = host.startsWith("[")
    ? host.slice(0, host.indexOf("]") + 1)
    : host.split(":")[0];
  return {
    protocol,
    host,
    hostname,
    pathname,
    origin: `${protocol}//${host}`
  };
}

/**
 * Chromium restricts all extensions (including `chrome.debugger` and `chrome.scripting`)
 * from accessing the Chrome Web Store / Edge Add-ons domains ("The extensions gallery
 * cannot be scripted."). Detecting these up front lets the popup render a clean `N/A` card.
 */
export function isBrowserProtectedUrl(urlStr) {
  const parsed = parseUrlSafe(urlStr);
  if (!parsed || (parsed.protocol !== "https:" && parsed.protocol !== "http:")) {
    return false;
  }
  const host = (parsed.hostname || "").toLowerCase();
  const path = parsed.pathname || "/";
  if (host === "chromewebstore.google.com") return true;
  if (host === "chrome.google.com" && (path === "/webstore" || path.startsWith("/webstore/"))) {
    return true;
  }
  if (
    host === "microsoftedge.microsoft.com" &&
    (path === "/addons" || path.startsWith("/addons/"))
  ) {
    return true;
  }
  return false;
}

export function evaluateConnection(input = {}) {
  const urlStr = input.url || "";
  const parsedUrl = parseUrlSafe(urlStr);

  const scheme = parsedUrl ? parsedUrl.protocol.replace(":", "").toLowerCase() : "";
  const origin = parsedUrl && (scheme === "https" || scheme === "http") ? parsedUrl.origin : urlStr;
  const hostname = parsedUrl ? parsedUrl.hostname : urlStr;

  // 1. Non-HTTP(S) internal browser / extension / file pages, or browser-protected store pages
  const certState = input.certificateSecurityState || null;
  const isProtectedStore =
    (!certState || !certState.protocol) &&
    (Boolean(input.browserProtected) || isBrowserProtectedUrl(urlStr));

  if (!parsedUrl || (scheme !== "https" && scheme !== "http") || isProtectedStore) {
    const gradeInfo = computeGrade(0, 0, {
      notApplicable: true,
      browserProtected: isProtectedStore
    });
    return {
      url: urlStr,
      origin,
      hostname,
      scheme,
      timestamp: Date.now(),
      source: input.source || "url-check",
      notApplicable: true,
      browserProtected: isProtectedStore,
      notApplicableReason: isProtectedStore
        ? "Chrome blocks all extensions from attaching DevTools to the Chrome Web Store for browser security. Switch to any standard https:// tab to inspect its post-quantum TLS readiness."
        : "",
      ...gradeInfo,
      baseScore: 0,
      extraCreditPoints: 0,
      totalScore: 0,
      maxBaseScore: 100,
      maxExtraCredit: 25,
      components: null,
      extraCredit: [],
      recommendations: [
        {
          title: "Switch Tab",
          text: "Open an https:// website to inspect its post-quantum TLS posture.",
          link: STANDARDS_LINKS.NIST_IR_8547
        }
      ]
    };
  }

  // 2. Plain unencrypted HTTP
  if (scheme === "http" && (!certState || !certState.protocol)) {
    const isLocal =
      hostname === "localhost" ||
      hostname === "127.0.0.1" ||
      hostname === "[::1]" ||
      hostname.endsWith(".localhost");
    const gradeInfo = computeGrade(0, 0, { unencryptedHttp: true });
    return {
      url: urlStr,
      origin,
      hostname,
      scheme,
      isLocalhost: isLocal,
      timestamp: Date.now(),
      source: input.source || "url-check",
      notApplicable: false,
      ...gradeInfo,
      baseScore: 0,
      extraCreditPoints: 0,
      totalScore: 0,
      maxBaseScore: 100,
      maxExtraCredit: 25,
      components: {
        keyExchange: analyzeKeyExchange("", "", ""),
        protocol: analyzeProtocol("HTTP (Unencrypted)"),
        cipher: analyzeCipher("", ""),
        certificate: {
          statusLabel: "No TLS Certificate",
          keySummary: "None",
          points: 0,
          maxPoints: 10,
          explanation: isLocal ? "Localhost HTTP without TLS." : "Cleartext HTTP without encryption.",
          links: [STANDARDS_LINKS.RFC_8446]
        }
      },
      extraCredit: buildExtraCreditItems({
        kex: { quantumReady: false, isCategory5Kem: false },
        cipher: { is256BitStrong: false },
        cert: { isPostQuantumCert: false },
        eligible: false
      }),
      recommendations: [
        {
          title: "Enable HTTPS + PQC",
          text: "Serve over TLS 1.3 with X25519MLKEM768 hybrid key exchange.",
          link: STANDARDS_LINKS.PQC_SERVER_GUIDE
        }
      ]
    };
  }

  // 3. HTTPS connection with security details
  const cs = certState || {};
  const securityState = input.securityState || "secure";
  const issueIds = Array.isArray(input.securityStateIssueIds) ? input.securityStateIssueIds : [];

  const kex = analyzeKeyExchange(cs.keyExchangeGroup, cs.keyExchange, cs.protocol);
  const proto = analyzeProtocol(cs.protocol);
  const cipher = analyzeCipher(cs.cipher, cs.mac);
  const cert = analyzeCertificate(cs, securityState, issueIds);

  let baseScore = kex.points + proto.points + cipher.points + cert.points;
  if (!kex.quantumReady && baseScore > 63) {
    baseScore = 63;
  }

  const extraCreditEligible =
    kex.quantumReady && !cert.isBrokenSecurity && !proto.isObsolete && cipher.points > 0;
  const extraCredit = buildExtraCreditItems({
    kex,
    cipher,
    cert,
    eligible: extraCreditEligible
  });

  const extraCreditPoints = extraCredit.reduce((sum, item) => sum + (item.awarded ? item.points : 0), 0);
  const totalScore = baseScore + extraCreditPoints;

  const gradeInfo = computeGrade(baseScore, extraCreditPoints, {
    unencryptedHttp: false,
    obsoleteProtocol: proto.isObsolete || Boolean(cs.obsoleteSslProtocol),
    brokenCert: cert.isBrokenSecurity,
    quantumKeyExchange: kex.quantumReady,
    p256CaDistrust: Boolean(cert.hasP256CaInChain)
  });

  const recommendations = buildRecommendations({ kex, proto, cipher, cert });

  return {
    url: urlStr,
    origin,
    hostname,
    scheme,
    timestamp: Date.now(),
    source: input.source || "cdp-security",
    notApplicable: false,
    securityState,
    ...gradeInfo,
    baseScore,
    extraCreditPoints,
    totalScore,
    maxBaseScore: 100,
    maxExtraCredit: 25,
    rawCertificateChain: Array.isArray(cs.certificate) ? cs.certificate : null,
    components: {
      keyExchange: kex,
      protocol: proto,
      cipher,
      certificate: cert
    },
    extraCredit,
    recommendations
  };
}

/**
 * Construct concise Extra Credit achievement items with standards links.
 */
function buildExtraCreditItems({ kex, cipher, cert, eligible }) {
  return [
    {
      id: "mlkem1024",
      title: "Category 5 KEM (ML-KEM-1024)",
      points: 10,
      met: Boolean(kex.isCategory5Kem),
      awarded: Boolean(eligible && kex.isCategory5Kem),
      detail: kex.isCategory5Kem
        ? `Negotiated ${kex.displayName} (NIST Category 5 margin).`
        : "Not negotiated (stock Chrome offers X25519MLKEM768 unless policy prefers ML-KEM-1024).",
      link: STANDARDS_LINKS.FIPS_203
    },
    {
      id: "cipher256",
      title: "AES-256 Grover-Resistant Cipher",
      points: 5,
      met: Boolean(cipher.is256BitStrong),
      awarded: Boolean(eligible && cipher.is256BitStrong),
      detail: cipher.is256BitStrong
        ? eligible
          ? `${cipher.displayName} keeps ~128-bit AES margin under Grover's search.`
          : `${cipher.displayName} is AES-256 (activates once ML-KEM is enabled).`
        : "Not negotiated (stock Chrome prefers AES-128-GCM unless client or server prioritizes AES-256).",
      link: STANDARDS_LINKS.NIST_SP_800_38D
    },
    {
      id: "pqcert",
      title: "Post-Quantum Server Certificate",
      points: 10,
      met: Boolean(cert.isPostQuantumCert),
      awarded: Boolean(eligible && cert.isPostQuantumCert),
      detail: cert.isPostQuantumCert
        ? `Authenticated via ${cert.signatureAlgorithm || cert.keySummary}.`
        : "Optional: Next-phase WebPKI rollout via Merkle Tree Certs & ML-DSA.",
      link: STANDARDS_LINKS.IETF_MTC
    }
  ];
}

/**
 * Generate concise, actionable items with authoritative reference links.
 */
function buildRecommendations({ kex, proto, cipher, cert }) {
  const recs = [];

  if (cert.isBrokenSecurity) {
    recs.push({
      title: "Fix TLS Trust",
      text: "Resolve certificate validation or mixed-content errors immediately.",
      link: STANDARDS_LINKS.RFC_8446
    });
  }
  if (!proto.isModernTls13) {
    recs.push({
      title: "Enable TLS 1.3",
      text: "Upgrade server transport to TLS 1.3 (required for browser ML-KEM).",
      link: STANDARDS_LINKS.RFC_8446
    });
  }
  if (!kex.quantumReady) {
    if (kex.tier === "unknown") {
      recs.push({
        title: "Refresh Handshake",
        text: "Click All Origins ↻ to capture a uncached TLS key exchange.",
        link: STANDARDS_LINKS.RFC_10024
      });
    } else {
      recs.push({
        title: "Deploy ML-KEM",
        text: kex.hasNarrowClassicalMargin
          ? "Enable X25519MLKEM768 on your server/CDN to replace 256-bit classical KEX."
          : "Enable X25519MLKEM768 hybrid key exchange to stop HNDL recording.",
        link: STANDARDS_LINKS.PQC_SERVER_GUIDE
      });
    }
  } else if (kex.isDraftPqc) {
    recs.push({
      title: "Finalize ML-KEM",
      text: "Update TLS stack from draft Kyber to standardized RFC 10024 X25519MLKEM768.",
      link: STANDARDS_LINKS.RFC_10024
    });
  } else if (kex.tier === "pqc-cat1") {
    recs.push({
      title: "Raise KEM Tier",
      text: "Move from ML-KEM-512 (Cat 1) to X25519MLKEM768 (Cat 3) or ML-KEM-1024.",
      link: STANDARDS_LINKS.FIPS_203
    });
  }

  if (cert.hasP256CaInChain && !cert.isBrokenSecurity) {
    recs.push({
      title: "Urgent: Replace P-256 CA",
      text: "Re-issue under a P-384+ or RSA-3072+ CA before Chrome's Mar 15, 2027 distrust.",
      link: STANDARDS_LINKS.CHROME_P256_CA
    });
  } else if (cert.hasRsa2048CaInChain && !cert.isBrokenSecurity) {
    recs.push({
      title: "Migrate RSA-2048 CA",
      text: "Move to an issuing CA hierarchy using ECDSA P-384+ or RSA-3072+ keys.",
      link: STANDARDS_LINKS.NIST_IR_8547
    });
  }

  if (cert.hasTransitionalKeySize && !cert.isBrokenSecurity) {
    recs.push({
      title: "Upgrade Leaf Key",
      text: `Move leaf key (${cert.keySummary}) to ECDSA P-384+ or RSA-3072+ on next renewal.`,
      link: STANDARDS_LINKS.NIST_SP_800_57
    });
  }

  if (!cipher.isAead) {
    recs.push({
      title: "Use AEAD Ciphers",
      text: "Replace legacy CBC suites with AES-256-GCM or ChaCha20-Poly1305.",
      link: STANDARDS_LINKS.NIST_SP_800_38D
    });
  } else if (kex.quantumReady && !cipher.is256BitStrong) {
    recs.push({
      title: "Negotiated Cipher",
      text: `Session used ${cipher.displayName} (client preference); AES-256-GCM requires client or server override.`,
      link: STANDARDS_LINKS.NIST_SP_800_38D
    });
  }

  if (recs.length === 0) {
    recs.push({
      title: "Posture Verified",
      text:
        cert.isPostQuantumCert && kex.isCategory5Kem
          ? "Meets Category 5 KEM & post-quantum authentication benchmarks."
          : "ML-KEM protects traffic today; track Merkle Tree Certs for PQC auth next.",
      link: cert.isPostQuantumCert ? STANDARDS_LINKS.FIPS_204 : STANDARDS_LINKS.IETF_MTC
    });
  }

  return recs;
}

/**
 * Aggregate per-origin reports across all subresources loaded by a website.
 */
export function summarizeWebsiteOrigins(originReports = [], mainOrigin = "") {
  const validReports = originReports.filter((r) => !r.notApplicable);
  if (validReports.length === 0) {
    return null;
  }

  const sorted = [...validReports].sort((a, b) => {
    if (a.origin === mainOrigin && b.origin !== mainOrigin) return -1;
    if (b.origin === mainOrigin && a.origin !== mainOrigin) return 1;
    if (a.quantumReady !== b.quantumReady) return a.quantumReady ? 1 : -1;
    return a.origin.localeCompare(b.origin);
  });

  const totalOrigins = sorted.length;
  const quantumReadyOrigins = sorted.filter((r) => r.quantumReady).length;
  const insecureOrigins = sorted.filter(
    (r) =>
      r.scheme === "http" ||
      (r.components && r.components.certificate && r.components.certificate.isBrokenSecurity) ||
      (r.components && r.components.protocol && r.components.protocol.isObsolete)
  ).length;
  const classicalOrigins = totalOrigins - quantumReadyOrigins - insecureOrigins;
  const readinessPercent = Math.round((quantumReadyOrigins / totalOrigins) * 100);

  return {
    totalOrigins,
    quantumReadyOrigins,
    classicalOrigins: Math.max(0, classicalOrigins),
    insecureOrigins,
    readinessPercent,
    allOriginsQuantumReady: quantumReadyOrigins === totalOrigins,
    origins: sorted
  };
}
