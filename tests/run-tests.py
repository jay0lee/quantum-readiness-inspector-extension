#!/usr/bin/env python3
"""
Automated Verification Suite for Quantum Readiness Inspector Chrome Extension.

Tests:
1. Manifest V3 schema, referenced file existence, ES module imports, and CSP safety.
2. Pure-JS ASN.1 DER X.509 parser (`src/shared/x509.js`) against real OpenSSL-generated
   RSA-2048, RSA-4096, ECDSA P-256, ECDSA P-384, Ed25519 certificates AND synthetic
   DER-encoded NIST FIPS 204 ML-DSA-65 & Composite ML-DSA X.509 certificates.
3. Quantum Readiness grading & Extra Credit engine (`src/shared/grader.js`),
   badge palette (`src/shared/badge.js`), and HTML report renderer XSS escaping
   (`src/ui/report-renderer.js`) executed in macOS JavaScriptCore (`osascript -l JavaScript`).
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = ROOT / "extension"


def eval_js(script_code: str, expect_async_marker: bool = False) -> str:
    """Execute JavaScript using Node.js (Linux/CI) or macOS JavaScriptCore (`osascript`)."""
    node_bin = shutil.which("node")
    if node_bin:
        wrapped = script_code
        if not expect_async_marker:
            # In Node, print the final expression value if the script ends with JSON.stringify(...)
            lines = script_code.rstrip().splitlines()
            if lines and lines[-1].startswith("JSON.stringify("):
                expr = lines[-1].rstrip().rstrip(";")
                lines[-1] = f"console.log({expr});"
                wrapped = "\n".join(lines)
        proc = subprocess.run([node_bin, "-e", wrapped], capture_output=True, text=True)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            raise RuntimeError(f"Node JS execution failed:\n{combined}")
        return combined.strip()

    osascript_bin = shutil.which("osascript")
    if osascript_bin:
        proc = subprocess.run(
            [osascript_bin, "-l", "JavaScript", "-e", script_code],
            capture_output=True,
            text=True,
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0:
            raise RuntimeError(f"JXA JS execution failed:\n{combined}")
        return (proc.stdout or "").strip() if not expect_async_marker else combined.strip()

    raise RuntimeError("Neither 'node' nor 'osascript' JavaScript runtime was found.")


def assert_true(cond, msg):
    if not cond:
        raise AssertionError(f"ASSERTION FAILED: {msg}")


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_len(len(content)) + content


def der_oid(dotted: str) -> bytes:
    arcs = [int(x) for x in dotted.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
            continue
        chunks = []
        while arc > 0:
            chunks.append(arc & 0x7F)
            arc >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return der_tlv(0x06, bytes(out))


def build_synthetic_pqc_x509_der_b64(oid_str: str, pubkey_size: int = 1952) -> str:
    """Construct a valid ASN.1 DER X.509 v3 certificate structure with a PQC OID."""
    version = der_tlv(0xA0, der_tlv(0x02, b"\x02"))  # v3
    serial = der_tlv(0x02, b"\x01\x42")
    sig_alg = der_tlv(0x30, der_oid(oid_str))
    issuer = der_tlv(0x30, b"")
    validity = der_tlv(
        0x30,
        der_tlv(0x17, b"260101000000Z") + der_tlv(0x17, b"350101000000Z"),
    )
    subject = der_tlv(0x30, b"")
    spki = der_tlv(
        0x30,
        der_tlv(0x30, der_oid(oid_str)) + der_tlv(0x03, b"\x00" + (b"\xAB" * pubkey_size)),
    )
    tbs = der_tlv(0x30, version + serial + sig_alg + issuer + validity + subject + spki)
    sig_val = der_tlv(0x03, b"\x00" + (b"\xCD" * 64))
    cert = der_tlv(0x30, tbs + sig_alg + sig_val)
    return base64.b64encode(cert).decode("ascii")


def generate_openssl_cert_b64(key_args, digest="-sha256") -> str:
    """Generate a real self-signed X.509 DER certificate using system OpenSSL."""
    with tempfile.TemporaryDirectory() as tmp:
        key_path = os.path.join(tmp, "key.pem")
        der_path = os.path.join(tmp, "cert.der")
        subprocess.run(
            ["openssl", "genpkey", *key_args, "-out", key_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cmd = [
            "openssl",
            "req",
            "-new",
            "-x509",
            "-key",
            key_path,
            "-subj",
            "/CN=quantum-test.example",
            "-days",
            "365",
            "-outform",
            "DER",
            "-out",
            der_path,
        ]
        if digest:
            cmd.append(digest)
        subprocess.run(
            cmd,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(der_path, "rb") as f:
            return base64.b64encode(f.read()).decode("ascii")


def check_manifest_and_assets():
    print("1. Checking Manifest V3 configuration, asset paths, and CSP compliance...")
    manifest_path = EXT_DIR / "manifest.json"
    assert_true(manifest_path.exists(), "extension/manifest.json must exist")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert_true(manifest["manifest_version"] == 3, "manifest_version must be 3")
    assert_true(
        bool(re.fullmatch(r"https://[a-z0-9-]+\.github\.io/[^/]+/hosted/update\.xml", manifest.get("update_url", ""))),
        f"manifest.json must include valid GitHub Pages self-hosted update_url, got: {manifest.get('update_url')}",
    )
    assert_true("debugger" in manifest["permissions"], "debugger permission required")
    assert_true("tabs" in manifest["permissions"], "tabs permission required")
    assert_true("storage" in manifest["permissions"], "storage permission required")

    rel_paths = [
        manifest["action"]["default_popup"],
        manifest["background"]["service_worker"],
        manifest["devtools_page"],
        *manifest["icons"].values(),
        *manifest["action"]["default_icon"].values(),
    ]
    for rel in rel_paths:
        full = EXT_DIR / rel
        assert_true(full.exists(), f"Referenced file missing: {rel}")

    # Verify PNG headers on icons
    for size, icon_rel in manifest["icons"].items():
        raw = (EXT_DIR / icon_rel).read_bytes()
        assert_true(raw.startswith(b"\x89PNG\r\n\x1a\n"), f"Invalid PNG signature on {icon_rel}")

    # Verify HTML files have no inline scripts or inline event handlers (MV3 CSP)
    # and all referenced local assets exist
    for html_path in EXT_DIR.glob("src/**/*.html"):
        html = html_path.read_text(encoding="utf-8")
        assert_true("onclick=" not in html.lower(), f"Inline onclick forbidden in {html_path}")
        for match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.S | re.I):
            attrs, body = match.group(1), match.group(2).strip()
            assert_true("src=" in attrs and body == "", f"Inline script body forbidden in {html_path}")
        for ref in re.findall(r'(?:src|href)="([^"]+)"', html):
            resolved = (html_path.parent / ref).resolve()
            assert_true(resolved.exists(), f"Broken HTML asset ref {ref} in {html_path}")

    # Verify all ES module relative imports resolve and every JS file parses cleanly
    for js_path in EXT_DIR.glob("src/**/*.js"):
        code = js_path.read_text(encoding="utf-8")
        for imp in re.findall(r'from\s+"([^"]+)"', code):
            resolved = (js_path.parent / imp).resolve()
            assert_true(resolved.exists(), f"Broken JS import {imp} in {js_path}")
        stripped = strip_esm_syntax(code)
        syntax_check = f"new Function({json.dumps(stripped)}); JSON.stringify('OK');"
        eval_js(syntax_check)

    # Verify get-extension-id.sh produces a valid 32-char [a-p] Chrome Extension ID
    id_script = ROOT / "get-extension-id.sh"
    assert_true(id_script.exists(), "get-extension-id.sh must exist")
    with tempfile.TemporaryDirectory() as tmp:
        key_file = os.path.join(tmp, "test.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key_file],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ext_id = subprocess.check_output(["bash", str(id_script), key_file], text=True).strip()
        assert_true(bool(re.fullmatch(r"[a-p]{32}", ext_id)), f"Expected 32-char [a-p] extension ID, got: {ext_id}")

    print("   ✓ Manifest V3, icons, HTML/JS imports, JS syntax, CSP, and get-extension-id.sh verified.")


def strip_esm_syntax(js_code: str) -> str:
    """Convert simple ES module export/import lines into plain JS bundle for JXA execution."""
    lines = []
    for line in js_code.splitlines():
        if line.strip().startswith("import "):
            continue
        line = re.sub(r"^export\s+(async\s+function|function|const|let|class)\b", r"\1", line)
        lines.append(line)
    return "\n".join(lines)


def run_js_engine_tests():
    print("2. Generating real X.509 DER certificates via OpenSSL + synthetic PQC certs...")
    certs = {
        "rsa2048": generate_openssl_cert_b64(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "-sha256"),
        "rsa4096": generate_openssl_cert_b64(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"], "-sha384"),
        "ecdsa_p256": generate_openssl_cert_b64(["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "-sha256"),
        "ecdsa_p384": generate_openssl_cert_b64(["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "-sha384"),
        "ed25519": generate_openssl_cert_b64(["-algorithm", "ED25519"], None),
        "mldsa65": build_synthetic_pqc_x509_der_b64("2.16.840.1.101.3.4.3.18", 1952),
        "composite_mldsa65_p256": build_synthetic_pqc_x509_der_b64("1.3.6.1.5.5.7.6.45", 2017),
        "mtc_proof": build_synthetic_pqc_x509_der_b64("1.3.6.1.5.5.7.6.67", 65),
    }
    print("   ✓ Generated 8 X.509 DER test certificates.")

    print("3. Executing JavaScript unit & integration tests (x509.js, grader.js, badge.js, report-renderer.js)...")
    bundle_parts = [
        strip_esm_syntax((EXT_DIR / "src/shared/x509.js").read_text(encoding="utf-8")),
        strip_esm_syntax((EXT_DIR / "src/shared/badge.js").read_text(encoding="utf-8")),
        strip_esm_syntax((EXT_DIR / "src/shared/grader.js").read_text(encoding="utf-8")),
        strip_esm_syntax((EXT_DIR / "src/ui/report-renderer.js").read_text(encoding="utf-8")),
    ]

    test_harness = f"""
const TEST_CERTS = {json.dumps(certs)};

function assertEq(actual, expected, label) {{
  if (actual !== expected) {{
    throw new Error(label + ": expected " + JSON.stringify(expected) + ", got " + JSON.stringify(actual));
  }}
}}

function assertCond(cond, label) {{
  if (!cond) {{
    throw new Error("Assertion failed: " + label);
  }}
}}

// --- A. X.509 ASN.1 DER Parser Tests ---
const rsa2048 = parseX509Certificate(TEST_CERTS.rsa2048);
assertEq(rsa2048.parsed, true, "RSA-2048 parsed");
assertEq(rsa2048.publicKeyAlgorithm, "RSA", "RSA-2048 alg");
assertEq(rsa2048.publicKeyBits, 2048, "RSA-2048 bits");
assertEq(rsa2048.signatureAlgorithm, "SHA-256 with RSA", "RSA-2048 sig");
assertEq(rsa2048.isPostQuantumCert, false, "RSA-2048 not PQ");

const rsa4096 = parseX509Certificate(TEST_CERTS.rsa4096);
assertEq(rsa4096.publicKeyBits, 4096, "RSA-4096 bits");
assertEq(rsa4096.signatureAlgorithm, "SHA-384 with RSA", "RSA-4096 sig");

const p256 = parseX509Certificate(TEST_CERTS.ecdsa_p256);
assertEq(p256.publicKeyAlgorithm, "ECDSA", "ECDSA P-256 alg");
assertEq(p256.curveName, "P-256", "ECDSA P-256 curve");
assertEq(p256.publicKeyBits, 256, "ECDSA P-256 bits");
assertEq(p256.signatureAlgorithm, "ECDSA with SHA-256", "ECDSA P-256 sig");

const p384 = parseX509Certificate(TEST_CERTS.ecdsa_p384);
assertEq(p384.curveName, "P-384", "ECDSA P-384 curve");
assertEq(p384.publicKeyBits, 384, "ECDSA P-384 bits");
assertEq(p384.signatureAlgorithm, "ECDSA with SHA-384", "ECDSA P-384 sig");

const ed = parseX509Certificate(TEST_CERTS.ed25519);
assertEq(ed.publicKeyAlgorithm, "Ed25519", "Ed25519 alg");
assertEq(ed.publicKeyBits, 256, "Ed25519 bits");

const mldsa = parseX509Certificate(TEST_CERTS.mldsa65);
assertEq(mldsa.parsed, true, "ML-DSA-65 parsed");
assertEq(mldsa.publicKeyAlgorithm, "ML-DSA-65", "ML-DSA-65 alg");
assertEq(mldsa.isPostQuantumCert, true, "ML-DSA-65 isPostQuantumCert");
assertEq(mldsa.pqCategory, 3, "ML-DSA-65 NIST Category 3");
assertEq(mldsa.publicKeyByteLength, 1952, "ML-DSA-65 public key bytes");

const comp = parseX509Certificate(TEST_CERTS.composite_mldsa65_p256);
assertEq(comp.isPostQuantumCert, true, "Composite ML-DSA is PQ");
assertEq(comp.isHybridCert, true, "Composite ML-DSA is hybrid");

const mtc = parseX509Certificate(TEST_CERTS.mtc_proof);
assertEq(mtc.isPostQuantumCert, true, "Merkle Tree Certificate is PQ");
assertEq(mtc.signatureAlgorithm, "Merkle Tree Certificate Proof (MTC)", "MTC signature alg");

// --- B. Quantum Readiness Grading & Extra Credit Rubric Tests ---
const nowSec = Math.floor(Date.now() / 1000);

// 1a. Standard Top Grade A (100/100): TLS 1.3 + X25519MLKEM768 + AES_128_GCM + Strong P-384 cert (10/10)
const repTopStandard = evaluateConnection({{
  url: "https://top-standard.example/dashboard",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchange: "",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_128_GCM",
    certificate: [TEST_CERTS.ecdsa_p384],
    subjectName: "top-standard.example",
    issuer: "Example ECC P-384 CA",
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repTopStandard.baseScore, 100, "X25519MLKEM768 + AES-128 + P-384 cert earns full 100 base score");
assertEq(repTopStandard.extraCreditPoints, 0, "AES-128 + MLKEM768 + classical cert has 0 extra credit");
assertEq(repTopStandard.totalScore, 100, "Total score 100");
assertEq(repTopStandard.grade, "A", "X25519MLKEM768 earns top standard Grade A");
assertEq(repTopStandard.quantumReady, true, "Quantum ready flag true");

// 1b. Realistic Transitional Cert Margin: TLS 1.3 + X25519MLKEM768 + AES_128_GCM + EC-256 (P-256) cert (8/10 -> 98/100 Grade A)
const repTransitionalCert = evaluateConnection({{
  url: "https://ec256-cert.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_128_GCM",
    certificate: [TEST_CERTS.ecdsa_p256],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repTransitionalCert.components.certificate.points, 8, "EC-256 cert receives 8/10 transitional margin score");
assertEq(repTransitionalCert.baseScore, 98, "Base score 98/100 (measured -2 deduction without overstating risk)");
assertEq(repTransitionalCert.grade, "A", "Still earns Grade A when ML-KEM-768 protects confidentiality");

// 2. QUIC (HTTP/3) + X25519MLKEM768 + AES_256_GCM + EC-256 cert -> Grade A+ (103/100: 98 base + 5 Grover bonus)
const repQuic256 = evaluateConnection({{
  url: "https://cloudflare.com/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "QUIC",
    keyExchange: "",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    certificate: [TEST_CERTS.ecdsa_p256],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repQuic256.baseScore, 98, "QUIC + X25519MLKEM768 + EC-256 cert = 98 base");
assertEq(repQuic256.extraCreditPoints, 5, "AES_256_GCM adds +5 Grover extra credit");
assertEq(repQuic256.totalScore, 103, "Total score 103/100");
assertEq(repQuic256.grade, "A+", "Unlocks A+ with extra credit");

// 3. MLKEM1024 / SecP384r1MLKEM1024 + ChaCha20-Poly1305 + P-384 cert -> Grade A+ (110/100; ChaCha20 gets 15/15 base, +0 EC)
const repMlkem1024 = evaluateConnection({{
  url: "https://cat5.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchange: "",
    keyExchangeGroup: "SecP384r1MLKEM1024",
    cipher: "TLS_CHACHA20_POLY1305_SHA256",
    certificate: [TEST_CERTS.ecdsa_p384],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repMlkem1024.baseScore, 100, "MLKEM1024 + P-384 cert base score 100");
assertEq(repMlkem1024.components.cipher.points, 15, "ChaCha20-Poly1305 earns full 15/15 base AEAD points");
assertEq(repMlkem1024.components.cipher.is256BitStrong, false, "ChaCha20-Poly1305 does NOT earn AES-256 Extra Credit");
assertEq(repMlkem1024.extraCreditPoints, 10, "+10 MLKEM1024 only (+0 for ChaCha20)");
assertEq(repMlkem1024.totalScore, 110, "Total score 110/100");
assertEq(repMlkem1024.grade, "A+", "MLKEM1024 earns A+");

// 4. Maximum Post-Quantum Stack: Pure MLKEM1024 + AES-256-GCM + ML-DSA-65 Cert -> A+ (125/100)
const repMaxPq = evaluateConnection({{
  url: "https://vanguard.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchange: "ML-KEM",
    keyExchangeGroup: "MLKEM1024",
    cipher: "AES_256_GCM",
    certificate: [TEST_CERTS.mldsa65],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repMaxPq.baseScore, 100, "Max PQ base 100");
assertEq(repMaxPq.extraCreditPoints, 25, "+10 MLKEM1024 + +5 AES-256 + +10 ML-DSA-65 cert");
assertEq(repMaxPq.totalScore, 125, "Max total score 125/100");
assertEq(repMaxPq.grade, "A+", "Max PQ grade A+");

// 5. Draft Kyber (X25519Kyber768Draft00) + RSA-4096 cert -> Grade A- (93 base)
const repDraftKyber = evaluateConnection({{
  url: "https://draft-kyber.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519Kyber768Draft00",
    cipher: "AES_128_GCM",
    certificate: [TEST_CERTS.rsa4096],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repDraftKyber.baseScore, 93, "Draft Kyber + RSA-4096 base score 93");
assertEq(repDraftKyber.grade, "A", "93% maps to Grade A on Classic Plus/Minus Scale");
assertEq(repDraftKyber.quantumReady, true, "Draft Kyber still HNDL quantum-ready");

// 5b. Draft Kyber + RSA-2048 cert (8/10) -> 91/100 -> Grade A- (90-92%)
const repDraftKyberAminus = evaluateConnection({{
  url: "https://draft-kyber-2048.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519Kyber768Draft00",
    cipher: "AES_128_GCM",
    certificate: [TEST_CERTS.rsa2048],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repDraftKyberAminus.totalScore, 91, "91/100 total score");
assertEq(repDraftKyberAminus.grade, "A-", "91% maps to Grade A- (90-92%)");

// 6a. Modern Classical 256-bit KEX + RSA-2048 cert (TLS 1.3 + P-256 + RSA-2048) -> 57/100 -> Grade F (<60%)
const repClassical = evaluateConnection({{
  url: "https://classical.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "P-256",
    cipher: "AES_256_GCM",
    certificate: [TEST_CERTS.rsa2048],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repClassical.components.keyExchange.points, 14, "Standalone P-256 KEX receives 14/55 due to narrowing quantum margin");
assertEq(repClassical.components.certificate.points, 8, "RSA-2048 cert receives 8/10 transitional margin");
assertEq(repClassical.baseScore, 57, "Classical TLS 1.3 + P-256 + RSA-2048 = 57/100");
assertEq(repClassical.extraCreditPoints, 0, "Classical connection does not unlock PQ extra credit");
assertEq(repClassical.grade, "F", "57% (<60%) maps to Grade F on Classic Scale");
assertEq(repClassical.quantumReady, false, "Classical P-256 is not quantum ready");

// 6b. Stronger Classical Interim (TLS 1.3 + P-384 KEX + ECDSA P-384 cert) -> 63/100 -> Grade D (63-66%)
const repStrongClassical = evaluateConnection({{
  url: "https://classical-p384.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "P-384",
    cipher: "AES_256_GCM",
    certificate: [TEST_CERTS.ecdsa_p384],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repStrongClassical.baseScore, 63, "Stronger classical P-384 KEX + P-384 cert = 63/100");
assertEq(repStrongClassical.grade, "D", "63% maps to Grade D (63-66%)");

// 7. Legacy TLS 1.2 + ECDHE_RSA (P-256) + RSA-2048 -> 47/100 -> Grade F (<60%)
const repTls12 = evaluateConnection({{
  url: "https://legacy-tls12.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.2",
    keyExchange: "ECDHE_RSA",
    keyExchangeGroup: "P-256",
    cipher: "AES_128_GCM",
    certificate: [TEST_CERTS.rsa2048],
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 90
  }}
}});
assertEq(repTls12.baseScore, 47, "TLS 1.2 + P-256 + RSA-2048 = 47/100");
assertEq(repTls12.grade, "F", "47% (<60%) maps to Grade F");

// 7b. Direct Classic Plus/Minus Band Boundary Verification
assertEq(computeGrade(100, 0, {{ quantumKeyExchange: true }}).grade, "A", "100 without Extra Credit stays A");
assertEq(computeGrade(95, 5, {{ quantumKeyExchange: true }}).grade, "A+", "100 with Extra Credit unlocks A+");
assertEq(computeGrade(93, 4, {{ quantumKeyExchange: true }}).grade, "A+", "97 with Extra Credit unlocks A+");
assertEq(computeGrade(91, 5, {{ quantumKeyExchange: true }}).grade, "A", "96 even with Extra Credit is A (93-96)");
assertEq(computeGrade(92, 0, {{ quantumKeyExchange: true }}).grade, "A-", "92 is A-");
assertEq(computeGrade(88, 0, {{ quantumKeyExchange: true }}).grade, "B+", "88 is B+");
assertEq(computeGrade(85, 0, {{ quantumKeyExchange: true }}).grade, "B", "85 is B");
assertEq(computeGrade(80, 0, {{ quantumKeyExchange: true }}).grade, "B-", "80 is B-");
assertEq(computeGrade(78, 0, {{ quantumKeyExchange: true }}).grade, "C+", "78 is C+");
assertEq(computeGrade(74, 0, {{ quantumKeyExchange: true }}).grade, "C", "74 is C");
assertEq(computeGrade(70, 0, {{ quantumKeyExchange: true }}).grade, "C-", "70 is C-");
assertEq(computeGrade(68, 0, {{ quantumKeyExchange: false }}).grade, "D+", "68 is D+");
assertEq(computeGrade(64, 0, {{ quantumKeyExchange: false }}).grade, "D", "64 is D");
assertEq(computeGrade(60, 0, {{ quantumKeyExchange: false }}).grade, "D-", "60 is D-");
assertEq(computeGrade(59, 0, {{ quantumKeyExchange: false }}).grade, "F", "59 is F");

// 8. Unencrypted HTTP -> Grade F (0/100) & chrome:// -> Grade N/A
const repHttp = evaluateConnection({{ url: "http://insecure.example/login" }});
assertEq(repHttp.grade, "F", "HTTP Grade F");
assertEq(repHttp.totalScore, 0, "HTTP score 0");

const repChrome = evaluateConnection({{ url: "chrome://extensions" }});
assertEq(repChrome.grade, "N/A", "chrome:// Grade N/A");
assertEq(repChrome.notApplicable, true, "chrome:// notApplicable");

const repCwsDev = evaluateConnection({{
  url: "https://chrome.google.com/webstore/devconsole/f59b3da6-cb3f-4136-8174-07c9c8e8ea96/cmbdhhdilepfcndlalhjoialbfllcblg/edit/status"
}});
assertEq(repCwsDev.grade, "N/A", "Chrome Web Store devconsole Grade N/A");
assertEq(repCwsDev.notApplicable, true, "Chrome Web Store devconsole notApplicable");
assertEq(repCwsDev.browserProtected, true, "Chrome Web Store devconsole browserProtected");
assertEq(isBrowserProtectedUrl("https://chromewebstore.google.com/detail/foo/abc"), true, "chromewebstore.google.com protected");
assertEq(isBrowserProtectedUrl("https://www.google.com/search?q=webstore"), false, "google.com is NOT protected");

// 8b. TLS Handshake SignatureScheme + WebPKI Issuing CA Registry Fallback (when Chrome omits raw DER bytes)
// Case i: console.cloud.google.com (ECDSA P-256 leaf 0x0403 + Google Trust Services WE2 P-256 CA!)
const repNoDerP256 = evaluateConnection({{
  url: "https://console.cloud.google.com/iam-admin/essential-contacts",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    serverSignatureAlgorithm: 0x0403, // ecdsa_secp256r1_sha256 (1027)
    subjectName: "*.googlecode.com",
    sanList: ["*.cloud.google.com", "console.cloud.google.com"],
    issuer: "WE2",
    validFrom: nowSec - 86400,
    validTo: nowSec + 86400 * 60
  }}
}});
assertEq(repNoDerP256.components.certificate.publicKeyBits, 256, "0x0403 identifies 256-bit P-256 without DER");
assertEq(repNoDerP256.components.certificate.hasP256CaInChain, true, "WE2 identified as ECDSA P-256 CA");
assertEq(repNoDerP256.components.certificate.points, 4, "10 - 2 (P-256 leaf) - 4 (WE2 P-256 CA) = 4/10");
assertEq(repNoDerP256.baseScore, 94, "Base score 94/100");
assertEq(repNoDerP256.totalScore, 99, "Total score 99/100 with +5 AES-256");
assertEq(repNoDerP256.grade, "A+", "99/100 with +5 Extra Credit maps to A+ (with P-256 CA distrust warning)");

// Case ii: csrc.nist.gov (ECDSA P-256 leaf 0x0403 + Let's Encrypt YE1 clean P-384 CA!)
const repCleanCaP256Leaf = evaluateConnection({{
  url: "https://csrc.nist.gov/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    serverSignatureAlgorithm: 0x0403,
    issuer: "YE1"
  }}
}});
assertEq(repCleanCaP256Leaf.components.certificate.hasP256CaInChain, false, "YE1 is P-384 CA, not P-256");
assertEq(repCleanCaP256Leaf.components.certificate.points, 8, "Only -2 leaf deduction -> 8/10");
assertEq(repCleanCaP256Leaf.totalScore, 103, "csrc.nist.gov scores 103/100 A+");
assertEq(repCleanCaP256Leaf.grade, "A+", "Clean P-384 CA allows A+");

// Case iii: pqc.ninja (Strong ECDSA P-384 leaf 0x0503 + Google Trust Services WR1 RSA-2048 CA!)
const repStrongLeafWeakRsaCa = evaluateConnection({{
  url: "https://pqc.ninja/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    serverSignatureAlgorithm: 0x0503,
    issuer: "WR1"
  }}
}});
assertEq(repStrongLeafWeakRsaCa.components.certificate.hasRsa2048CaInChain, true, "WR1 flagged as RSA-2048 CA");
assertEq(repStrongLeafWeakRsaCa.components.certificate.points, 9, "-1 deduction for RSA-2048 CA -> 9/10");
assertEq(repStrongLeafWeakRsaCa.totalScore, 104, "pqc.ninja scores 104/100 A+");

// Case iv: Full DER Chain tests — RSA-4096 leaf + RSA-2048 CA, and P-384 leaf + P-256 CA
const repDerRsa4096LeafRsa2048Ca = evaluateConnection({{
  url: "https://rsa4096-under-rsa2048ca.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_128_GCM",
    certificate: [TEST_CERTS.rsa4096, TEST_CERTS.rsa2048],
    validFrom: nowSec - 3600,
    validTo: nowSec + 86400
  }}
}});
assertEq(repDerRsa4096LeafRsa2048Ca.components.certificate.hasRsa2048CaInChain, true, "DER RSA-2048 CA detected under RSA-4096 leaf");
assertEq(repDerRsa4096LeafRsa2048Ca.components.certificate.points, 9, "9/10 for RSA-4096 leaf + RSA-2048 CA");

const repDerP384LeafP256Ca = evaluateConnection({{
  url: "https://p384-under-p256ca.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    certificate: [TEST_CERTS.ecdsa_p384, TEST_CERTS.ecdsa_p256],
    validFrom: nowSec - 3600,
    validTo: nowSec + 86400
  }}
}});
assertEq(repDerP384LeafP256Ca.components.certificate.hasP256CaInChain, true, "DER P-256 CA detected under P-384 leaf");
assertEq(repDerP384LeafP256Ca.components.certificate.points, 6, "10 - 4 (P-256 CA) = 6/10");
assertEq(repDerP384LeafP256Ca.totalScore, 101, "96 base + 5 AES-256 = 101");
assertEq(repDerP384LeafP256Ca.grade, "A+", "101 with Extra Credit maps cleanly on Classic Scale");

const repNoDerP384 = evaluateConnection({{
  url: "https://p384-noder.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    serverSignatureAlgorithm: 0x0503 // ecdsa_secp384r1_sha384 (1283)
  }}
}});
assertEq(repNoDerP384.components.certificate.publicKeyBits, 384, "0x0503 identifies 384-bit P-384 without DER");
assertEq(repNoDerP384.components.certificate.points, 10, "0x0503 scores full 10/10");
assertEq(repNoDerP384.totalScore, 105, "0x0503 scores 105/100 A+");

const repNoDerMldsa = evaluateConnection({{
  url: "https://mldsa-noder.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "MLKEM1024",
    cipher: "AES_256_GCM",
    serverSignatureAlgorithm: 0x0905 // mldsa65 (2309)
  }}
}});
assertEq(repNoDerMldsa.components.certificate.isPostQuantumCert, true, "0x0905 identifies ML-DSA-65 without DER");
assertEq(repNoDerMldsa.totalScore, 125, "0x0905 unlocks full 125/100 A+");

// 9. Multi-origin Website Summary & Renderer XSS Escaping
const summary = summarizeWebsiteOrigins(
  [repQuic256, repClassical, repTopStandard],
  "https://cloudflare.com"
);
assertEq(summary.totalOrigins, 3, "3 distinct origins");
assertEq(summary.quantumReadyOrigins, 2, "2 quantum ready origins");
assertEq(summary.classicalOrigins, 1, "1 classical origin");
assertEq(summary.readinessPercent, 67, "67% PQC readiness");
assertEq(summary.origins[0].origin, "https://cloudflare.com", "Main origin sorted first");
assertEq(summary.origins[1].origin, "https://classical.example", "Non-PQ origin sorted second to highlight weak link");

// Test DOM renderer escaping against malicious certificate subjectName
const mockContainer = {{ innerHTML: "", querySelector: () => null }};
const xssReport = evaluateConnection({{
  url: "https://xss.example/",
  securityState: "secure",
  certificateSecurityState: {{
    protocol: "TLS 1.3",
    keyExchangeGroup: "X25519MLKEM768",
    cipher: "AES_256_GCM",
    subjectName: '<img src=x onerror="alert(1)">',
    issuer: "Test CA"
  }}
}});
xssReport.websiteOrigins = summary;
renderQuantumReport(mockContainer, xssReport, {{ note: "<script>evil()</script>" }});
assertCond(!mockContainer.innerHTML.includes('<img src=x'), "Subject XSS escaped");
assertCond(!mockContainer.innerHTML.includes('<script>evil()'), "Note XSS escaped");
assertCond(mockContainer.innerHTML.includes("&lt;img src=x"), "Escaped entity present");
assertCond(mockContainer.innerHTML.includes('href="https://csrc.nist.gov/pubs/fips/203/final"'), "FIPS 203 standards link rendered");
assertCond(mockContainer.innerHTML.includes('href="https://www.rfc-editor.org/rfc/rfc10024"'), "RFC 10024 standards link rendered");

// Verify red P-256 CA warning pill links to #section-cert and auto-expands chain details
const p256Container = {{ innerHTML: "", querySelector: () => null }};
renderQuantumReport(p256Container, repNoDerP256, {{}});
assertCond(p256Container.innerHTML.includes('href="#section-cert"'), "Red warning pill links to #section-cert");
assertCond(p256Container.innerHTML.includes('data-expand-details="true"'), "Red warning pill auto-expands cert details");
assertCond(p256Container.innerHTML.includes('id="section-cert"'), "Target #section-cert card exists");

// Enforce conciseness (no walls of text) & valid https:// links across reports
for (const rep of [repTopStandard, repTransitionalCert, repQuic256, repMlkem1024, repClassical, repTls12, repNoDerP256, repStrongLeafWeakRsaCa, repDerP384LeafP256Ca]) {{
  for (const [k, comp] of Object.entries(rep.components)) {{
    assertCond(comp.explanation.length <= 120, k + " explanation must be concise (<=120 chars), got: " + comp.explanation);
    assertCond(Array.isArray(comp.links) && comp.links.length > 0, k + " must link to authoritative standard");
    for (const lnk of comp.links) {{
      assertCond(lnk.url.startsWith("https://"), k + " link must be https://");
    }}
  }}
  for (const rec of rep.recommendations) {{
    assertCond(typeof rec.title === "string" && rec.text.length <= 115, "Recommendation must be concise");
    assertCond(rec.link && rec.link.url.startsWith("https://"), "Recommendation must include https:// standard link");
  }}
}}
assertEq(renderRefLink({{ label: "bad", url: "javascript:alert(1)" }}), "", "Non-https ref link rejected");

JSON.stringify({{ status: "ALL_JS_TESTS_PASSED", testedScenarios: 16 }});
"""

    full_script = "\n\n".join(bundle_parts) + "\n\n" + test_harness
    raw_out = eval_js(full_script)
    result = json.loads(raw_out.splitlines()[-1].strip())
    assert_true(result.get("status") == "ALL_JS_TESTS_PASSED", "Expected ALL_JS_TESTS_PASSED")
    print(f"   ✓ All {result['testedScenarios']} JavaScript test suites passed!")

    print("4. Executing MV3 Background Service Worker CDP & DevTools HAR integration tests...")
    sw_bundle = "\n\n".join(
        [
            strip_esm_syntax((EXT_DIR / "src/shared/x509.js").read_text(encoding="utf-8")),
            strip_esm_syntax((EXT_DIR / "src/shared/badge.js").read_text(encoding="utf-8")),
            strip_esm_syntax((EXT_DIR / "src/shared/grader.js").read_text(encoding="utf-8")),
        ]
    )
    sw_code = strip_esm_syntax((EXT_DIR / "src/background/service-worker.js").read_text(encoding="utf-8"))

    sw_test = f"""
const CERT_P256 = {json.dumps(certs["ecdsa_p256"])};
const nowSec = Math.floor(Date.now() / 1000);

// Minimal synchronous/microtask timer & Chrome MV3 API mock for JXA
let timerQueue = [];
function setTimeout(fn, _ms) {{
  const id = timerQueue.length + 1;
  timerQueue.push({{ id, fn, cancelled: false }});
  return id;
}}
function clearTimeout(id) {{
  for (const t of timerQueue) {{
    if (t.id === id) t.cancelled = true;
  }}
}}

const sessionStore = {{}};
const localStore = {{}};
const badgeState = {{}};
let attachShouldFailBusy = false;
let attachCount = 0;
let detachCount = 0;
let cacheDisabledHistory = [];
const debuggerListeners = [];
let swMessageListener = null;

const chrome = {{
  runtime: {{
    lastError: null,
    onMessage: {{
      addListener(fn) {{ swMessageListener = fn; }}
    }},
    sendMessage(_msg) {{
      return Promise.resolve({{ ok: true }});
    }}
  }},
  storage: {{
    session: {{
      get(k) {{ return Promise.resolve({{ [k]: sessionStore[k] }}); }},
      set(obj) {{ Object.assign(sessionStore, obj); return Promise.resolve(); }},
      remove(k) {{ delete sessionStore[k]; return Promise.resolve(); }}
    }},
    local: {{
      get(k) {{ return Promise.resolve({{ [k]: localStore[k] }}); }},
      set(obj) {{ Object.assign(localStore, obj); return Promise.resolve(); }}
    }}
  }},
  action: {{
    setBadgeText({{ tabId, text }}) {{ badgeState[tabId] = {{ ...(badgeState[tabId] || {{}}), text }}; return Promise.resolve(); }},
    setBadgeBackgroundColor({{ tabId, color }}) {{ badgeState[tabId] = {{ ...(badgeState[tabId] || {{}}), bg: color }}; return Promise.resolve(); }},
    setBadgeTextColor({{ tabId, color }}) {{ badgeState[tabId] = {{ ...(badgeState[tabId] || {{}}), fg: color }}; return Promise.resolve(); }}
  }},
  tabs: {{
    get(tabId) {{
      return Promise.resolve({{ id: tabId, url: "https://pq.cloudflareresearch.com/" }});
    }},
    onUpdated: {{ addListener() {{}} }},
    onRemoved: {{ addListener() {{}} }}
  }},
  debugger: {{
    onEvent: {{
      addListener(fn) {{ debuggerListeners.push(fn); }},
      removeListener(fn) {{
        const idx = debuggerListeners.indexOf(fn);
        if (idx >= 0) debuggerListeners.splice(idx, 1);
      }}
    }},
    attach({{ tabId }}, _ver, cb) {{
      if (attachShouldFailBusy) {{
        chrome.runtime.lastError = {{ message: "Another debugger is already attached to the tab with id: " + tabId }};
        cb();
        chrome.runtime.lastError = null;
        return;
      }}
      attachCount++;
      cb();
    }},
    detach(_target, cb) {{
      detachCount++;
      cb();
    }},
    sendCommand({{ tabId }}, method, params, cb) {{
      // Enforce real Chrome extension boundary: Security.* is NOT exposed to chrome.debugger!
      if (method.startsWith("Security.")) {{
        chrome.runtime.lastError = {{
          message: JSON.stringify({{ code: -32601, message: "'" + method + "' wasn't found" }})
        }};
        cb();
        chrome.runtime.lastError = null;
        return;
      }}
      if (method === "Network.getCertificate") {{
        cb({{ tableNames: [CERT_P256] }});
        return;
      }}
      if (method === "Page.getFrameTree") {{
        cb({{ frameTree: {{ frame: {{ id: "main-frame-1" }} }} }});
        return;
      }}
      if (method === "Page.createIsolatedWorld") {{
        cb({{ executionContextId: 99 }});
        return;
      }}
      if (method === "Runtime.evaluate") {{
        // Simulate Chrome Network response from the zero-reload HEAD probe
        for (const l of [...debuggerListeners]) {{
          l({{ tabId }}, "Network.responseReceived", {{
            type: "Fetch",
            response: {{
              url: "https://pq.cloudflareresearch.com/favicon.ico?_qr=1",
              securityState: "secure",
              securityDetails: {{
                protocol: "TLS 1.3",
                keyExchange: "",
                keyExchangeGroup: "X25519MLKEM768",
                cipher: "AES_256_GCM",
                subjectName: "pq.cloudflareresearch.com",
                issuer: "Cloudflare ECC CA",
                validFrom: nowSec - 3600,
                validTo: nowSec + 86400
              }}
            }}
          }});
        }}
        cb({{ result: {{ type: "undefined" }} }});
        return;
      }}
      if (method === "Network.setCacheDisabled") {{
        cacheDisabledHistory.push(params.cacheDisabled);
      }} else if (method === "Page.reload") {{
        for (const l of [...debuggerListeners]) {{
          l({{ tabId }}, "Network.responseReceived", {{
            type: "Document",
            response: {{
              url: "https://pq.cloudflareresearch.com/",
              securityState: "secure",
              securityDetails: {{
                protocol: "TLS 1.3",
                keyExchangeGroup: "X25519MLKEM768",
                cipher: "AES_256_GCM",
                subjectName: "pq.cloudflareresearch.com",
                issuer: "Cloudflare ECC CA",
                validFrom: nowSec - 3600,
                validTo: nowSec + 86400
              }}
            }}
          }});
          l({{ tabId }}, "Network.responseReceived", {{
            type: "Script",
            response: {{
              url: "https://legacy-cdn.example/app.js",
              securityState: "secure",
              securityDetails: {{
                protocol: "TLS 1.3",
                keyExchangeGroup: "X25519",
                cipher: "AES_128_GCM"
              }}
            }}
          }});
          l({{ tabId }}, "Page.loadEventFired", {{}});
        }}
        // Trigger settle timer synchronously
        for (const t of timerQueue) {{
          if (!t.cancelled) {{
            t.cancelled = true;
            t.fn();
          }}
        }}
      }}
      cb({{}});
    }}
  }}
}};

{sw_bundle}
{sw_code}

// Verify peer message is NOT claimed by service worker onMessage router
let peerPreempted = false;
const claimedPeer = swMessageListener({{ type: "REQUEST_DEVTOOLS_HAR_SYNC", tabId: 7 }}, {{}}, () => {{ peerPreempted = true; }});
if (claimedPeer !== false || peerPreempted) {{
  throw new Error("Service worker must not claim REQUEST_DEVTOOLS_HAR_SYNC peer messages");
}}

let finalOutcome = null;
let errorOutcome = null;

(async () => {{
  // 1. Instant scan attaches, inspects EC-256 X.509 (8/10) + PQC KEM (55) + TLS 1.3 (20) + AES-256 (15 + 5 EC) = 103 A+
  const r1 = await inspectTabInstant(42);
  if (!r1.ok || r1.report.grade !== "A+" || r1.report.totalScore !== 103) {{
    throw new Error("Instant scan unexpected result: " + JSON.stringify(r1));
  }}
  if (attachCount !== 1 || detachCount !== 1) {{
    throw new Error("Debugger attach/detach mismatch after instant scan: " + attachCount + "/" + detachCount);
  }}
  if (badgeState[42].text !== "A+") {{
    throw new Error("Expected toolbar badge A+, got " + JSON.stringify(badgeState[42]));
  }}
  if (r1.report.components.certificate.publicKeyBits !== 256) {{
    throw new Error("Expected parsed 256-bit ECDSA key");
  }}

  // 2. Deep all-origins scan disables cache, reloads, grades main + subresource origins, restores cache, detaches
  const r2 = await inspectTabDeepOrigins(42);
  if (!r2.ok || !r2.report.websiteOrigins || r2.report.websiteOrigins.totalOrigins !== 2) {{
    throw new Error("Deep scan origins failed: " + JSON.stringify(r2));
  }}
  if (r2.report.websiteOrigins.quantumReadyOrigins !== 1 || r2.report.websiteOrigins.classicalOrigins !== 1) {{
    throw new Error("Deep scan origin classification mismatch");
  }}
  if (JSON.stringify(cacheDisabledHistory) !== JSON.stringify([true, false, true, false])) {{
    throw new Error("Cache disable/restore sequence mismatch: " + JSON.stringify(cacheDisabledHistory));
  }}
  if (attachCount !== 2 || detachCount !== 2) {{
    throw new Error("Debugger attach/detach mismatch after deep scan");
  }}

  // 3. Simulate DevTools open (debugger busy) -> falls back to DevTools HAR & preserves X.509 DER chain!
  attachShouldFailBusy = true;
  await ingestDevToolsHar(42, "https://pq.cloudflareresearch.com/", [
    {{
      url: "https://pq.cloudflareresearch.com/",
      resourceType: "document",
      securityDetails: {{
        protocol: "QUIC",
        keyExchangeGroup: "SecP384r1MLKEM1024",
        cipher: "AES_256_GCM"
      }}
    }}
  ]);
  const r3 = await inspectTabInstant(42);
  if (!r3.ok || r3.report.totalScore !== 113 || r3.report.grade !== "A+") {{
    throw new Error("DevTools HAR busy fallback failed: " + JSON.stringify(r3));
  }}
  if (r3.report.components.certificate.publicKeyBits !== 256) {{
    throw new Error("Expected X.509 DER publicKeyBits preserved across HAR update");
  }}

  console.log("JXA_RESULT:" + JSON.stringify({{ status: "SW_INTEGRATION_PASSED" }}));
}})().catch((e) => {{
  const errMsg = e ? ((e.message ? e.message + " " : "") + (e.stack || String(e))) : "unknown error";
  console.log("JXA_ERROR:" + errMsg);
}});
"""

    combined_out = eval_js(sw_test, expect_async_marker=True)
    if "JXA_ERROR:" in combined_out or "JXA_RESULT:" not in combined_out:
        print("Service Worker Test Failure Output:\n", combined_out, file=sys.stderr)
        sys.exit(1)
    result_line = [line for line in combined_out.splitlines() if "JXA_RESULT:" in line][0]
    sw_res = json.loads(result_line.split("JXA_RESULT:", 1)[1].strip())
    assert_true(sw_res.get("status") == "SW_INTEGRATION_PASSED", "Expected SW_INTEGRATION_PASSED")
    print("   ✓ MV3 Service Worker CDP attach/detach, Deep Origins Scan, and DevTools HAR bridge verified!")


def der_b64_to_pem(b64_str: str) -> str:
    lines = [b64_str[i : i + 64] for i in range(0, len(b64_str), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def run_cli_parity_tests():
    print("5. Verifying GRADING_SPEC.md & quantum-grade.sh CLI parity (no ANSI/emoji, fail-fast PQC check, 1:1 scores)...")
    spec_path = ROOT / "GRADING_SPEC.md"
    cli_path = ROOT / "quantum-grade.sh"
    assert_true(spec_path.is_file(), "GRADING_SPEC.md must exist at repo root")
    assert_true(cli_path.is_file() and os.access(cli_path, os.X_OK), "quantum-grade.sh must exist and be executable")

    spec_txt = spec_path.read_text(encoding="utf-8")
    for required_heading in [
        "Quantum Readiness Grading Specification (`v1.0`)",
        "2.1 Pillar 1",
        "2.2 Pillar 2",
        "2.3 Pillar 3",
        "2.4 Pillar 4",
        "3. Extra Credit Rules",
        "4. Letter Grade & Verdict Mapping",
    ]:
        assert_true(required_heading in spec_txt, f"GRADING_SPEC.md missing section: {required_heading}")

    def assert_strict_plain_ascii(text: str, label: str):
        assert_true("\x1b" not in text, f"{label}: must not contain ANSI escape codes")
        non_ascii = [ch for ch in text if ord(ch) >= 128]
        assert_true(len(non_ascii) == 0, f"{label}: must be pure 7-bit ASCII (no emojis/non-ASCII), found {non_ascii[:5]}")

    with tempfile.TemporaryDirectory() as tmp:
        # --- A. Non-PQC curl preflight fail-fast tests (LibreSSL & OpenSSL 3.0) ---
        for bad_name, ver_str in [
            ("curl_libressl.sh", "curl 8.7.1 (x86_64-apple-darwin) libcurl/8.7.1 (SecureTransport) LibreSSL/3.3.6"),
            ("curl_ossl30.sh", "curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3"),
        ]:
            bad_curl = Path(tmp) / bad_name
            bad_curl.write_text(f'#!/usr/bin/env bash\nif [ "$1" = "--version" ]; then echo "{ver_str}"; exit 0; fi\nexit 1\n')
            bad_curl.chmod(0o755)
            res = subprocess.run(
                ["bash", str(cli_path), "--curl", str(bad_curl), "https://example.com/"],
                capture_output=True,
                text=True,
            )
            assert_true(res.returncode == 2, f"{bad_name}: expected exit code 2, got {res.returncode}")
            assert_true("Post-quantum-ready curl client required" in res.stderr, f"{bad_name}: expected graceful PQC error")
            assert_strict_plain_ascii(res.stdout + res.stderr, f"{bad_name} error output")

        # Runtime exit-code 59 guard (curl claims OpenSSL 3.5+ in --version, but rejects --curves X25519MLKEM768)
        rc59_curl = Path(tmp) / "curl_rc59.sh"
        rc59_curl.write_text(
            '#!/usr/bin/env bash\n'
            'if [ "$1" = "--version" ]; then echo "curl 8.12.0 libcurl/8.12.0 OpenSSL/3.5.0"; exit 0; fi\n'
            'echo "* failed setting curves list: X25519MLKEM768" >&2\n'
            'exit 59\n'
        )
        rc59_curl.chmod(0o755)
        res59 = subprocess.run(
            ["bash", str(cli_path), "--curl", str(rc59_curl), "https://example.com/"],
            capture_output=True,
            text=True,
        )
        assert_true(res59.returncode == 2, f"rc59 guard: expected exit code 2, got {res59.returncode}")
        assert_strict_plain_ascii(res59.stdout + res59.stderr, "rc59 error output")

        # --- B. 1:1 Cross-Implementation Parity Matrix (Extension JS vs. quantum-grade.sh) ---
        certs_b64 = {
            "rsa2048": generate_openssl_cert_b64(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "-sha256"),
            "rsa4096": generate_openssl_cert_b64(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:4096"], "-sha384"),
            "p256": generate_openssl_cert_b64(["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"], "-sha256"),
            "p384": generate_openssl_cert_b64(["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"], "-sha384"),
            "sha1": generate_openssl_cert_b64(["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], "-sha1"),
            "mldsa65": build_synthetic_pqc_x509_der_b64("2.16.840.1.101.3.4.3.18", 1952),
            "mtc": build_synthetic_pqc_x509_der_b64("1.3.6.1.5.5.7.6.67", 65),
        }

        vectors = [
            {
                "name": "Full CNSA 2.0 + ML-DSA-65 (125/100 A+)",
                "url": "https://cnsa2.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "SecP384r1MLKEM1024", "group_curl": "SecP384r1MLKEM1024",
                "cipher_js": "TLS_AES_256_GCM_SHA384", "mac_js": "", "cipher_curl": "TLS_AES_256_GCM_SHA384",
                "chain": ["mldsa65", "p384"], "verify_ok": True,
                "expected_base": 100, "expected_ec": 25, "expected_total": 125, "expected_grade": "A+",
            },
            {
                "name": "QUIC Hybrid Cat-3 + AES-256 + Strong P-384 chain (105/100 A+)",
                "url": "https://quic-strong.example/",
                "proto_js": "QUIC", "proto_curl": "TLSv1.3", "http_ver": "3",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_256_GCM_SHA384", "mac_js": "", "cipher_curl": "TLS_AES_256_GCM_SHA384",
                "chain": ["p384", "p384"], "verify_ok": True,
                "expected_base": 100, "expected_ec": 5, "expected_total": 105, "expected_grade": "A+",
            },
            {
                "name": "Hybrid Cat-3 + AES-128 (TLS_AES_128_GCM_SHA256) + Strong chain -> 100/100 Grade A (0 EC)",
                "url": "https://std-grade-a.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_128_GCM_SHA256", "mac_js": "", "cipher_curl": "TLS_AES_128_GCM_SHA256",
                "chain": ["p384", "p384"], "verify_ok": True,
                "expected_base": 100, "expected_ec": 0, "expected_total": 100, "expected_grade": "A",
            },
            {
                "name": "Hybrid Cat-3 + ChaCha20-Poly1305 + Strong chain -> 100/100 Grade A (15/15 base, 0 EC)",
                "url": "https://chacha20-grade-a.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_CHACHA20_POLY1305_SHA256", "mac_js": "", "cipher_curl": "TLS_CHACHA20_POLY1305_SHA256",
                "chain": ["p384", "p384"], "verify_ok": True,
                "expected_base": 100, "expected_ec": 0, "expected_total": 100, "expected_grade": "A",
            },
            {
                "name": "Hybrid Cat-3 + AES-256 + P-256 leaf & P-256 CA (99/100 A+ with P-256 CA warning)",
                "url": "https://p256ca-ec.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_256_GCM_SHA384", "mac_js": "", "cipher_curl": "TLS_AES_256_GCM_SHA384",
                "chain": ["p256", "p256"], "verify_ok": True,
                "expected_base": 94, "expected_ec": 5, "expected_total": 99, "expected_grade": "A+",
            },
            {
                "name": "Hybrid Cat-3 + AES-128 + P-256 leaf & P-256 CA (94/100 A with P-256 CA warning)",
                "url": "https://p256ca-noec.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_128_GCM_SHA256", "mac_js": "", "cipher_curl": "TLS_AES_128_GCM_SHA256",
                "chain": ["p256", "p256"], "verify_ok": True,
                "expected_base": 94, "expected_ec": 0, "expected_total": 94, "expected_grade": "A",
            },
            {
                "name": "Hybrid Cat-3 + AES-128 + RSA-4096 leaf & RSA-2048 CA (99/100 A, 0 EC)",
                "url": "https://rsa4096-rsa2048ca.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_128_GCM_SHA256", "mac_js": "", "cipher_curl": "TLS_AES_128_GCM_SHA256",
                "chain": ["rsa4096", "rsa2048"], "verify_ok": True,
                "expected_base": 99, "expected_ec": 0, "expected_total": 99, "expected_grade": "A",
            },
            {
                "name": "Merkle Tree Certificate + Hybrid Cat-3 + AES-128 (110/100 A+, +10 MTC EC only)",
                "url": "https://mtc.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_128_GCM_SHA256", "mac_js": "", "cipher_curl": "TLS_AES_128_GCM_SHA256",
                "chain": ["mtc", "p384"], "verify_ok": True,
                "expected_base": 100, "expected_ec": 10, "expected_total": 110, "expected_grade": "A+",
            },
            {
                "name": "Draft Kyber + AES-128 + P-256 leaf & P-384 CA (91/100 A-)",
                "url": "https://kyber-draft.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519Kyber768Draft00", "group_curl": "X25519Kyber768Draft00",
                "cipher_js": "TLS_AES_128_GCM_SHA256", "mac_js": "", "cipher_curl": "TLS_AES_128_GCM_SHA256",
                "chain": ["p256", "p384"], "verify_ok": True,
                "expected_base": 91, "expected_ec": 0, "expected_total": 91, "expected_grade": "A-",
            },
            {
                "name": "Strongest Classical P-384 TLS 1.3 (63/100 D, +0 EC)",
                "url": "https://classical-p384.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "P-384", "group_curl": "secp384r1",
                "cipher_js": "TLS_AES_256_GCM_SHA384", "mac_js": "", "cipher_curl": "TLS_AES_256_GCM_SHA384",
                "chain": ["p384", "p384"], "verify_ok": True,
                "expected_base": 63, "expected_ec": 0, "expected_total": 63, "expected_grade": "D",
            },
            {
                "name": "Classical X25519 TLS 1.3 + P-256 leaf & RSA-2048 CA (56/100 F)",
                "url": "https://classical-x25519.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519", "group_curl": "X25519",
                "cipher_js": "TLS_AES_256_GCM_SHA384", "mac_js": "", "cipher_curl": "TLS_AES_256_GCM_SHA384",
                "chain": ["p256", "rsa2048"], "verify_ok": True,
                "expected_base": 56, "expected_ec": 0, "expected_total": 56, "expected_grade": "F",
            },
            {
                "name": "Legacy TLS 1.2 Static RSA + AES-128-CBC (22/100 F)",
                "url": "https://legacy-static-rsa-cbc.example/",
                "proto_js": "TLS 1.2", "proto_curl": "TLSv1.2", "http_ver": "1.1",
                "kex_js": "RSA", "group_js": "", "group_curl": "[blank]",
                "cipher_js": "AES_128_CBC", "mac_js": "HMAC-SHA1", "cipher_curl": "AES128-SHA",
                "chain": ["rsa2048", "rsa2048"], "verify_ok": True,
                "expected_base": 22, "expected_ec": 0, "expected_total": 22, "expected_grade": "F",
            },
            {
                "name": "Broken SHA-1 Certificate Signature Override (Grade F)",
                "url": "https://sha1-broken.example/",
                "proto_js": "TLS 1.3", "proto_curl": "TLSv1.3", "http_ver": "2",
                "kex_js": "", "group_js": "X25519MLKEM768", "group_curl": "X25519MLKEM768",
                "cipher_js": "TLS_AES_256_GCM_SHA384", "mac_js": "", "cipher_curl": "TLS_AES_256_GCM_SHA384",
                "chain": ["sha1", "rsa2048"], "verify_ok": True,
                "expected_base": 90, "expected_ec": 0, "expected_total": 90, "expected_grade": "F",
            },
        ]

        # Evaluate all vectors in JS extension grader first
        js_bundle = "\n\n".join([
            strip_esm_syntax((EXT_DIR / "src/shared/x509.js").read_text(encoding="utf-8")),
            strip_esm_syntax((EXT_DIR / "src/shared/badge.js").read_text(encoding="utf-8")),
            strip_esm_syntax((EXT_DIR / "src/shared/grader.js").read_text(encoding="utf-8")),
        ])
        now_sec = int(__import__("time").time())
        js_inputs = []
        for v in vectors:
            js_inputs.append({
                "url": v["url"],
                "securityState": "secure" if v["verify_ok"] else "insecure",
                "certificateSecurityState": {
                    "protocol": v["proto_js"],
                    "keyExchange": v["kex_js"],
                    "keyExchangeGroup": v["group_js"],
                    "cipher": v["cipher_js"],
                    "mac": v["mac_js"],
                    "certificate": [certs_b64[k] for k in v["chain"]],
                    "validFrom": now_sec - 3600,
                    "validTo": now_sec + 86400 * 30,
                },
            })
        # Also include special URLs (cleartext HTTP, chrome://, Chrome Web Store)
        special_urls = [
            "http://neverssl.example/",
            "chrome://extensions",
            "https://chrome.google.com/webstore/devconsole/abc",
        ]
        for su in special_urls:
            js_inputs.append({"url": su})

        js_eval_script = (
            js_bundle
            + f"\nconst INPS = {json.dumps(js_inputs)};\n"
            + "JSON.stringify(INPS.map(x => evaluateConnection(x)));\n"
        )
        raw_js_out = eval_js(js_eval_script)
        js_reports = json.loads(raw_js_out)

        # Build fixture-driven mock PQC curl binary for quantum-grade.sh
        fixture_map = {}
        for v in vectors:
            fixture_map[v["url"]] = {
                "proto": v["proto_curl"],
                "cipher": v["cipher_curl"],
                "group": v["group_curl"],
                "http_ver": v["http_ver"],
                "verify_ok": v["verify_ok"],
                "pems": "\n".join(der_b64_to_pem(certs_b64[k]) for k in v["chain"]),
            }
        fixture_json_path = Path(tmp) / "fixtures.json"
        fixture_json_path.write_text(json.dumps(fixture_map), encoding="utf-8")

        mock_curl = Path(tmp) / "mock_pqc_curl.py"
        mock_curl.write_text(
            f"#!/usr/bin/env python3\n"
            f"import json, sys\n"
            f"args = sys.argv[1:]\n"
            f"if '--version' in args:\n"
            f"    print('curl 8.23.0 (x86_64) libcurl/8.23.0 OpenSSL/4.1.0 zlib/1.3 nghttp2/1.69.0 ngtcp2/1.20.0')\n"
            f"    sys.exit(0)\n"
            f"fixtures = json.load(open({json.dumps(str(fixture_json_path))}))\n"
            f"url = args[-1]\n"
            f"wfmt = args[args.index('-w') + 1] if '-w' in args else ''\n"
            f"fx = fixtures[url]\n"
            f"if not fx['verify_ok'] and '-k' not in args:\n"
            f"    sys.stderr.write('* SSL certificate problem: certificate verify failed\\n')\n"
            f"    sys.exit(60)\n"
            f"sys.stderr.write(f'* SSL connection using {{fx[\"proto\"]}} / {{fx[\"cipher\"]}} / {{fx[\"group\"]}} / id-ecPublicKey\\n')\n"
            f"out = (wfmt.replace('%{{certs}}', fx['pems'])\n"
            f"           .replace('%{{url_effective}}', url)\n"
            f"           .replace('%{{scheme}}', 'HTTPS')\n"
            f"           .replace('%{{http_version}}', fx['http_ver'])\n"
            f"           .replace('%{{ssl_verify_result}}', '0' if fx['verify_ok'] else '1'))\n"
            f"sys.stdout.write(out)\n",
            encoding="utf-8",
        )
        mock_curl.chmod(0o755)

        all_cases = [(v["name"], v["url"], v) for v in vectors] + [(f"Special URL {u}", u, None) for u in special_urls]
        for idx, (label, url, vec_spec) in enumerate(all_cases):
            exp = js_reports[idx]

            if vec_spec is not None:
                assert_true(
                    exp["baseScore"] == vec_spec["expected_base"],
                    f"{label}: spec base {vec_spec['expected_base']} != JS {exp['baseScore']}",
                )
                assert_true(
                    exp["extraCreditPoints"] == vec_spec["expected_ec"],
                    f"{label}: spec EC {vec_spec['expected_ec']} != JS {exp['extraCreditPoints']}",
                )
                assert_true(
                    exp["totalScore"] == vec_spec["expected_total"],
                    f"{label}: spec total {vec_spec['expected_total']} != JS {exp['totalScore']}",
                )
                assert_true(
                    exp["grade"] == vec_spec["expected_grade"],
                    f"{label}: spec grade {vec_spec['expected_grade']} != JS {exp['grade']}",
                )

            # 1) Plain-text report check (strictly 7-bit ASCII, no ANSI, no emoji, contains grade & score)
            txt_res = subprocess.run(
                ["bash", str(cli_path), "--curl", str(mock_curl), url],
                capture_output=True,
                text=True,
                check=True,
            )
            assert_strict_plain_ascii(txt_res.stdout, f"{label} CLI text")
            assert_true(f"Grade:             {exp['grade']}" in txt_res.stdout, f"{label}: text grade mismatch")
            assert_true(
                "https://github.com/jay0lee/quantum-readiness-inspector-extension/blob/main/GRADING_SPEC.md" in txt_res.stdout,
                f"{label}: expected link to GRADING_SPEC.md",
            )

            # 2) Machine-readable --json parity check against extension evaluateConnection()
            json_res = subprocess.run(
                ["bash", str(cli_path), "--curl", str(mock_curl), "--json", url],
                capture_output=True,
                text=True,
                check=True,
            )
            cli_rep = json.loads(json_res.stdout)

            assert_true(cli_rep["grade"] == exp["grade"], f"{label}: grade {cli_rep['grade']} != {exp['grade']}")
            assert_true(cli_rep["baseScore"] == exp["baseScore"], f"{label}: baseScore {cli_rep['baseScore']} != {exp['baseScore']}")
            assert_true(
                cli_rep["extraCreditPoints"] == exp["extraCreditPoints"],
                f"{label}: extraCreditPoints {cli_rep['extraCreditPoints']} != {exp['extraCreditPoints']}",
            )
            assert_true(cli_rep["totalScore"] == exp["totalScore"], f"{label}: totalScore {cli_rep['totalScore']} != {exp['totalScore']}")
            assert_true(
                cli_rep["quantumReady"] == exp["quantumReady"],
                f"{label}: quantumReady {cli_rep['quantumReady']} != {exp['quantumReady']}",
            )
            assert_true(
                cli_rep["notApplicable"] == exp["notApplicable"],
                f"{label}: notApplicable {cli_rep['notApplicable']} != {exp['notApplicable']}",
            )

            norm_js_verdict = exp["verdict"].replace("\u2014", "--")
            assert_true(
                cli_rep["verdict"] == norm_js_verdict,
                f"{label}: verdict '{cli_rep['verdict']}' != '{norm_js_verdict}'",
            )

            if not exp["notApplicable"]:
                for comp_key in ["keyExchange", "protocol", "cipher", "certificate"]:
                    c_pts = cli_rep["components"][comp_key]["points"]
                    j_pts = exp["components"][comp_key]["points"]
                    assert_true(c_pts == j_pts, f"{label} [{comp_key}]: CLI {c_pts} != JS {j_pts}")

        # --- C. Client-Behavior Modifier Flags Verification (Strengthening & Weakening) ---
        arg_capture_path = Path(tmp) / "captured_args.json"
        adaptive_curl = Path(tmp) / "adaptive_pqc_curl.py"
        adaptive_curl.write_text(
            f"#!/usr/bin/env python3\n"
            f"import json, sys\n"
            f"args = sys.argv[1:]\n"
            f"if '--version' in args:\n"
            f"    print('curl 8.23.0 (x86_64) libcurl/8.23.0 OpenSSL/4.1.0 zlib/1.3 nghttp2/1.69.0 ngtcp2/1.20.0')\n"
            f"    sys.exit(0)\n"
            f"json.dump(args, open({json.dumps(str(arg_capture_path))}, 'w'))\n"
            f"curves = args[args.index('--curves') + 1].split(':')\n"
            f"t13 = args[args.index('--tls13-ciphers') + 1].split(':')\n"
            f"t12 = args[args.index('--ciphers') + 1].split(':')\n"
            f"wfmt = args[args.index('-w') + 1]\n"
            f"url = args[-1]\n"
            f"is_t12 = '--tls-max' in args and args[args.index('--tls-max') + 1] == '1.2'\n"
            f"proto = 'TLSv1.2' if is_t12 else 'TLSv1.3'\n"
            f"cipher = t12[0] if is_t12 else t13[0]\n"
            f"group = 'X25519' if is_t12 else curves[0]\n"
            f"pems = {json.dumps(der_b64_to_pem(certs_b64['p384']) + chr(10) + der_b64_to_pem(certs_b64['p384']))}\n"
            f"sys.stderr.write(f'* SSL connection using {{proto}} / {{cipher}} / {{group}} / id-ecPublicKey\\n')\n"
            f"out = (wfmt.replace('%{{certs}}', pems)\n"
            f"           .replace('%{{url_effective}}', url)\n"
            f"           .replace('%{{scheme}}', 'HTTPS')\n"
            f"           .replace('%{{http_version}}', '1.1' if '--http1.1' in args else '2')\n"
            f"           .replace('%{{ssl_verify_result}}', '0'))\n"
            f"sys.stdout.write(out)\n",
            encoding="utf-8",
        )
        adaptive_curl.chmod(0o755)

        # 1) Default stock Chrome profile -> X25519MLKEM768 + TLS_AES_128_GCM_SHA256 -> 100/100 Grade A
        r_def = json.loads(
            subprocess.check_output(
                ["bash", str(cli_path), "--curl", str(adaptive_curl), "--json", "https://adaptive.example/"],
                text=True,
            )
        )
        assert_true(r_def["totalScore"] == 100 and r_def["grade"] == "A", f"Default profile expected 100 A, got {r_def}")

        # 2) Strengthened client (--prefer-mlkem1024 --prefer-aes256 --tls13-only) -> 115/100 Grade A+
        r_str = json.loads(
            subprocess.check_output(
                [
                    "bash", str(cli_path), "--curl", str(adaptive_curl),
                    "--prefer-mlkem1024", "--prefer-aes256", "--tls13-only", "--json", "https://adaptive.example/",
                ],
                text=True,
            )
        )
        cap_str = json.loads(arg_capture_path.read_text(encoding="utf-8"))
        assert_true("--tlsv1.3" in cap_str, "Expected --tlsv1.3 passed to curl")
        assert_true(r_str["totalScore"] == 115 and r_str["grade"] == "A+", f"Strengthened expected 115 A+, got {r_str}")

        # 3) Mobile stream-cipher client (--prefer-chacha20) -> 100/100 Grade A (0 Extra Credit)
        r_cha = json.loads(
            subprocess.check_output(
                ["bash", str(cli_path), "--curl", str(adaptive_curl), "--prefer-chacha20", "--json", "https://adaptive.example/"],
                text=True,
            )
        )
        assert_true(r_cha["totalScore"] == 100 and r_cha["extraCreditPoints"] == 0, f"ChaCha20 expected 100/0 EC, got {r_cha}")

        # 4) Weakened / legacy client (--no-pqc) -> X25519 + TLS 1.3 -> 14 + 20 + 15 + 10 = 59/100 Grade F
        r_nopq = json.loads(
            subprocess.check_output(
                ["bash", str(cli_path), "--curl", str(adaptive_curl), "--no-pqc", "--json", "https://adaptive.example/"],
                text=True,
            )
        )
        assert_true(r_nopq["totalScore"] == 59 and r_nopq["grade"] == "F", f"--no-pqc expected 59 F, got {r_nopq}")

        # 5) Legacy TLS 1.2 + CBC-preferring client (--tls12-only --prefer-cbc --http1.1) -> 14 + 10 + 5 + 10 = 39/100 Grade F
        r_t12 = json.loads(
            subprocess.check_output(
                [
                    "bash", str(cli_path), "--curl", str(adaptive_curl),
                    "--tls12-only", "--prefer-cbc", "--http1.1", "--json", "https://adaptive.example/",
                ],
                text=True,
            )
        )
        cap_t12 = json.loads(arg_capture_path.read_text(encoding="utf-8"))
        assert_true("--tls-max" in cap_t12 and "1.2" in cap_t12 and "--http1.1" in cap_t12, "Expected --tls-max 1.2 & --http1.1")
        assert_true(r_t12["totalScore"] == 39 and r_t12["grade"] == "F", f"--tls12-only --prefer-cbc expected 39 F, got {r_t12}")

    print("   ✓ GRADING_SPEC.md, 16 parity vectors, and CLI client-behavior modifiers verified (zero drift, pure ASCII)!")


if __name__ == "__main__":
    check_manifest_and_assets()
    run_js_engine_tests()
    run_cli_parity_tests()
    print("\n✅ ALL VERIFICATION CHECKS PASSED!")
