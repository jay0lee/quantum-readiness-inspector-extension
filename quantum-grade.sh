#!/usr/bin/env bash
# quantum-grade.sh
#
# Command-line TLS Post-Quantum Readiness Grader using curl + openssl.
# Implements Quantum Readiness Grading Specification v1.0 (see GRADING_SPEC.md),
# producing identical scores, deductions, Extra Credit awards, and letter grades
# as the Quantum Readiness Inspector Chrome Extension.
#
# Output is strictly plain ASCII text (no ANSI escape codes, no emojis).

set -euo pipefail

SPEC_VERSION="1.0"

# ClientHello profiles (GRADING_SPEC.md Section 5)
CHROME_DEFAULT_CURVES="X25519MLKEM768:X25519:P-256:P-384"
MLKEM1024_PREF_CURVES="MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:X25519:P-256:P-384"
PQC_ONLY_CURVES="X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:SecP256r1MLKEM768:MLKEM768"
CLASSICAL_ONLY_CURVES="X25519:P-256:P-384"

CHROME_TLS13_CIPHERS="TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"
AES256_TLS13_CIPHERS="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
CHACHA20_TLS13_CIPHERS="TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384"

CHROME_TLS12_CIPHERS="ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"
AES256_TLS12_CIPHERS="ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-SHA:AES128-SHA"
CHACHA20_TLS12_CIPHERS="ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"
CBC_PREF_TLS12_CIPHERS="ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-SHA:AES256-SHA:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-GCM-SHA384"

# Official reference URLs (synchronized with STANDARDS_LINKS in extension/src/shared/grader.js)
REF_CHROME_P256_CA="https://blog.google/security/keeping-https-connections-safe-in-chrome/"
REF_CHROME_ROOT_POLICY="https://www.chromium.org/Home/chromium-security/root-ca-policy/"
REF_FIPS_203="https://csrc.nist.gov/pubs/fips/203/final"
REF_FIPS_204="https://csrc.nist.gov/pubs/fips/204/final"
REF_FIPS_205="https://csrc.nist.gov/pubs/fips/205/final"
REF_NIST_IR_8547="https://csrc.nist.gov/pubs/ir/8547/final"
REF_NIST_SP_800_57="https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final"
REF_NIST_SP_800_38D="https://csrc.nist.gov/pubs/sp/800/38/d/final"
REF_RFC_10024="https://www.rfc-editor.org/rfc/rfc10024"
REF_RFC_8446="https://www.rfc-editor.org/rfc/rfc8446"
REF_RFC_9001="https://www.rfc-editor.org/rfc/rfc9001"
REF_RFC_8439="https://www.rfc-editor.org/rfc/rfc8439"
REF_IETF_MTC="https://datatracker.ietf.org/doc/draft-ietf-plants-merkle-tree-certs/"
REF_NSA_CNSA2="https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF"
REF_PQC_SERVER_GUIDE="https://developers.cloudflare.com/ssl/post-quantum-cryptography/"
REF_GRADING_SPEC="https://github.com/jay0lee/quantum-readiness-inspector-extension/blob/main/GRADING_SPEC.md"

usage() {
  cat <<'EOF'
Usage: quantum-grade.sh [options] <url>

Grades the TLS / QUIC connection jointly negotiated between client and server
according to GRADING_SPEC.md (v1.0). Defaults to stock Chrome's ClientHello
preferences and allows modifying client negotiation behavior in any direction.
Requires a post-quantum-ready curl client (OpenSSL >= 3.5, BoringSSL, AWS-LC,
GnuTLS >= 3.8.8, or wolfSSL >= 5.7).

Client Key-Exchange Modifiers:
  --prefer-mlkem1024     Prefer MLKEM1024 / SecP384r1MLKEM1024 ahead of X25519MLKEM768
  --pqc-only             Offer only post-quantum ML-KEM groups (refuse classical ECDHE)
  --no-pqc               Disable ML-KEM and offer only classical X25519:P-256:P-384
  --classical-only       Alias for --no-pqc
  --curves <list>        Explicit colon-separated ClientHello key-exchange groups

Client Cipher Modifiers:
  --prefer-aes256        Prefer TLS_AES_256_GCM_SHA384 / AES256-GCM first
  --prefer-aes128        Prefer TLS_AES_128_GCM_SHA256 / AES128-GCM first (default)
  --prefer-chacha20      Prefer ChaCha20-Poly1305 first (mobile / non-AES-NI profile)
  --prefer-cbc           Prefer legacy TLS 1.2 CBC / Static-RSA suites ahead of AEAD
  --tls13-ciphers <list> Explicit colon-separated TLS 1.3 cipher suite list
  --tls12-ciphers <list> Explicit colon-separated TLS 1.2 cipher suite list

Client Protocol & Transport Modifiers:
  --tls13-only           Require TLS 1.3 minimum (refuse TLS 1.2 fallback)
  --tls12-only           Cap client at TLS 1.2 maximum (test legacy TLS 1.2 fallback)
  --http3                Request HTTP/3 (QUIC) transport
  --http1.1              Force HTTP/1.1 ALPN

General Options:
  --curl <path>          Explicit path to a PQC-ready curl binary (or set CURL_BIN)
  --openssl <path>       Explicit path to an openssl binary (or set OPENSSL_BIN)
  --timeout <sec>        Connection timeout in seconds (default: 10)
  --json                 Output machine-readable JSON matching the Extension schema
  -h, --help             Show this help text and exit

Exit Codes:
  0  Grading report completed (including Grade F or N/A targets)
  1  Invalid CLI arguments, rejected custom cipher/curve list, or unreachable host
  2  Local curl or openssl client is missing or not post-quantum ready
EOF
}

to_upper() {
  printf '%s' "$1" | tr '[:lower:]' '[:upper:]'
}

normalize_token() {
  printf '%s' "$1" | tr '[:lower:]' '[:upper:]' | tr -d ' _\t\r\n-'
}

json_escape() {
  printf '%s' "$1" | awk '
    BEGIN { ORS="" }
    {
      gsub(/\\/, "\\\\")
      gsub(/"/, "\\\"")
      gsub(/\t/, "\\t")
      gsub(/\r/, "")
      if (NR > 1) printf "\\n"
      printf "%s", $0
    }
  '
}

# Check whether a given curl binary is linked against a PQC-capable TLS library
# and supports `-w %{certs}` (curl >= 7.88.0).
# Outputs "<version_line>" on stdout and returns 0 if PQC-ready; returns 1 otherwise.
check_curl_pqc_ready() {
  local bin="$1"
  if [ -z "$bin" ] || [ ! -x "$bin" ]; then
    PQC_REJECT_REASON="Binary not found or not executable: ${bin:-<none>}"
    return 1
  fi

  local ver_out
  if ! ver_out=$("$bin" --version 2>/dev/null); then
    PQC_REJECT_REASON="Failed to execute '$bin --version'"
    return 1
  fi

  local line1
  line1=$(printf '%s\n' "$ver_out" | head -n 1 | tr -d '\r')
  DETECTED_CURL_LINE="$line1"

  # Verify curl version >= 7.88.0 (required for -w '%{certs}' PEM chain export)
  local cver cmaj cmin
  cver=$(printf '%s' "$line1" | awk '{print $2}')
  cmaj=$(printf '%s' "$cver" | cut -d. -f1)
  cmin=$(printf '%s' "$cver" | cut -d. -f2)
  if [ -z "$cmaj" ] || [ -z "$cmin" ] || ! [ "$cmaj" -eq "$cmaj" ] 2>/dev/null; then
    PQC_REJECT_REASON="Unable to parse curl version from: $line1"
    return 1
  fi
  if [ "$cmaj" -lt 7 ] || { [ "$cmaj" -eq 7 ] && [ "$cmin" -lt 88 ]; }; then
    PQC_REJECT_REASON="curl $cver is too old (need curl >= 8.5 with PQC TLS backend and %{certs} support)"
    return 1
  fi

  # Evaluate TLS backend in line 1
  # Reject Apple LibreSSL / SecureTransport, OpenSSL < 3.5, NSS, mbedTLS, Schannel
  if printf '%s' "$line1" | grep -Eq 'LibreSSL/'; then
    PQC_REJECT_REASON="Linked against LibreSSL ($line1), which does not support NIST FIPS 203 ML-KEM (X25519MLKEM768)."
    return 1
  fi

  if printf '%s' "$line1" | grep -Eq 'OpenSSL/[0-9]+\.[0-9]+'; then
    local ossl_tok omaj omin
    ossl_tok=$(printf '%s' "$line1" | grep -Eo 'OpenSSL/[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
    omaj=$(printf '%s' "${ossl_tok#OpenSSL/}" | cut -d. -f1)
    omin=$(printf '%s' "${ossl_tok#OpenSSL/}" | cut -d. -f2)
    if [ "$omaj" -gt 3 ] || { [ "$omaj" -eq 3 ] && [ "$omin" -ge 5 ]; }; then
      return 0
    fi
    PQC_REJECT_REASON="Linked against $ossl_tok ($line1); native FIPS 203 ML-KEM requires OpenSSL >= 3.5."
    return 1
  fi

  if printf '%s' "$line1" | grep -Eqi '(BoringSSL|AWS-LC)'; then
    return 0
  fi

  if printf '%s' "$line1" | grep -Eq 'GnuTLS/[0-9]+\.[0-9]+'; then
    local gt_tok gmaj gmin gpat
    gt_tok=$(printf '%s' "$line1" | grep -Eo 'GnuTLS/[0-9]+\.[0-9]+(\.[0-9]+)?' | head -n 1)
    gmaj=$(printf '%s' "${gt_tok#GnuTLS/}" | cut -d. -f1)
    gmin=$(printf '%s' "${gt_tok#GnuTLS/}" | cut -d. -f2)
    gpat=$(printf '%s' "${gt_tok#GnuTLS/}" | cut -d. -f3)
    gpat=${gpat:-0}
    if [ "$gmaj" -gt 3 ] || { [ "$gmaj" -eq 3 ] && [ "$gmin" -gt 8 ]; } || { [ "$gmaj" -eq 3 ] && [ "$gmin" -eq 8 ] && [ "$gpat" -ge 8 ]; }; then
      return 0
    fi
    PQC_REJECT_REASON="Linked against $gt_tok ($line1); ML-KEM requires GnuTLS >= 3.8.8."
    return 1
  fi

  if printf '%s' "$line1" | grep -Eqi 'wolfSSL/[0-9]+\.[0-9]+'; then
    local wf_tok wmaj wmin
    wf_tok=$(printf '%s' "$line1" | grep -Eoi 'wolfSSL/[0-9]+\.[0-9]+' | head -n 1)
    wmaj=$(printf '%s' "$wf_tok" | sed 's#^[^/]*/##' | cut -d. -f1)
    wmin=$(printf '%s' "$wf_tok" | sed 's#^[^/]*/##' | cut -d. -f2)
    if [ "$wmaj" -gt 5 ] || { [ "$wmaj" -eq 5 ] && [ "$wmin" -ge 7 ]; }; then
      return 0
    fi
    PQC_REJECT_REASON="Linked against $wf_tok ($line1); ML-KEM requires wolfSSL >= 5.7."
    return 1
  fi

  PQC_REJECT_REASON="Unrecognized or non-PQC TLS backend in: $line1"
  return 1
}

fail_non_pqc_curl() {
  local attempted_bin="$1"
  local detected_line="$2"
  local reason="$3"

  {
    printf 'ERROR: Post-quantum-ready curl client required.\n'
    printf 'Checked binary:  %s\n' "${attempted_bin:-<not found>}"
    if [ -n "$detected_line" ]; then
      printf 'Detected build:  %s\n' "$detected_line"
    fi
    printf 'Failure reason:  %s\n' "$reason"
    printf '\n'
    printf 'This grader requires a curl binary capable of negotiating NIST FIPS 203 ML-KEM\n'
    printf '(such as X25519MLKEM768) so it will not falsely downgrade quantum-ready websites.\n'
    printf '\n'
    printf 'How to fix:\n'
    printf '  macOS (Homebrew):  brew install curl\n'
    printf '                     (installs curl linked against OpenSSL >= 3.5 / 4.x;\n'
    printf '                     quantum-grade.sh automatically detects Homebrew keg-only curl)\n'
    printf '  Linux / Custom:    Install curl linked against OpenSSL >= 3.5, BoringSSL, or AWS-LC,\n'
    printf '                     or specify CURL_BIN=/path/to/curl ./quantum-grade.sh <url>\n'
  } >&2
  exit 2
}

resolve_pqc_curl() {
  local explicit_bin="$1"
  DETECTED_CURL_LINE=""
  PQC_REJECT_REASON=""

  if [ -n "$explicit_bin" ]; then
    if check_curl_pqc_ready "$explicit_bin"; then
      RESOLVED_CURL="$explicit_bin"
      RESOLVED_CURL_VERSION="$DETECTED_CURL_LINE"
      return 0
    fi
    fail_non_pqc_curl "$explicit_bin" "$DETECTED_CURL_LINE" "$PQC_REJECT_REASON"
  fi

  local path_curl=""
  path_curl=$(command -v curl 2>/dev/null || true)
  local first_bin="$path_curl"
  local first_line=""
  local first_reason="curl binary not found in PATH"

  if [ -n "$path_curl" ]; then
    if check_curl_pqc_ready "$path_curl"; then
      RESOLVED_CURL="$path_curl"
      RESOLVED_CURL_VERSION="$DETECTED_CURL_LINE"
      return 0
    fi
    first_line="$DETECTED_CURL_LINE"
    first_reason="$PQC_REJECT_REASON"
  fi

  # Check standard Homebrew keg-only curl locations on macOS / Linuxbrew
  local candidate
  for candidate in \
    /opt/homebrew/opt/curl/bin/curl \
    /usr/local/opt/curl/bin/curl \
    /home/linuxbrew/.linuxbrew/opt/curl/bin/curl; do
    if [ -x "$candidate" ]; then
      if check_curl_pqc_ready "$candidate"; then
        RESOLVED_CURL="$candidate"
        RESOLVED_CURL_VERSION="$DETECTED_CURL_LINE"
        return 0
      fi
    fi
  done

  fail_non_pqc_curl "$first_bin" "$first_line" "$first_reason"
}

resolve_openssl_bin() {
  local explicit_bin="$1"
  if [ -n "$explicit_bin" ]; then
    if [ -x "$explicit_bin" ]; then
      RESOLVED_OPENSSL="$explicit_bin"
      return 0
    fi
    printf 'ERROR: Specified openssl binary is not executable: %s\n' "$explicit_bin" >&2
    exit 2
  fi

  local candidate
  for candidate in \
    /opt/homebrew/opt/openssl@4/bin/openssl \
    /opt/homebrew/opt/openssl@3/bin/openssl \
    /opt/homebrew/bin/openssl \
    /usr/local/opt/openssl@4/bin/openssl \
    /usr/local/opt/openssl@3/bin/openssl \
    /usr/local/bin/openssl \
    "$(command -v openssl 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      RESOLVED_OPENSSL="$candidate"
      return 0
    fi
  done

  printf 'ERROR: openssl binary not found (required for local X.509 certificate chain parsing).\n' >&2
  exit 2
}

# Known Public WebPKI Issuing CA Registry (matches KNOWN_WEBPKI_ISSUER_CAS in extension/src/shared/x509.js)
# Outputs "<family>|<bits>|<label>" or empty string if unknown.
lookup_known_issuer_ca() {
  local raw_issuer="$1"
  if [ -z "$raw_issuer" ]; then
    return 0
  fi

  # Extract CN value if formatted as DN (e.g., "C=US, O=Google Trust Services, CN=WE1" or "CN = WE1")
  local cn
  cn=$(printf '%s' "$raw_issuer" | sed -n 's/.*CN *= *\([^,;/]*\).*/\1/p' | sed 's/[[:space:]]*$//')
  if [ -z "$cn" ]; then
    cn=$(printf '%s' "$raw_issuer" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  fi

  case "$cn" in
    WE1|WE2|WE3|WE4|WE5) printf 'ECC|256|Google Trust Services %s' "$cn" ;;
    "GTS CA 1P5") printf 'ECC|256|Google Trust Services 1P5' ;;
    WR1|WR2|WR3|WR4|WR5) printf 'RSA|2048|Google Trust Services %s' "$cn" ;;
    "GTS CA 1C3"|"GTS CA 1D4"|"GTS CA 1O3") printf 'RSA|2048|Google Trust Services %s' "${cn#GTS CA }" ;;
    E1|E2|E5|E6|E7|E8|E9|YE1|YE2|YE3) printf "ECC|384|Let's Encrypt %s" "$cn" ;;
    R3|R10|R11|R12|R13|R14|YR1|YR2|YR3) printf "RSA|2048|Let's Encrypt %s" "$cn" ;;
    "Sectigo Public Server Authentication CA DV E36") printf 'ECC|256|Sectigo DV E36' ;;
    "Sectigo Public Server Authentication CA OV E36") printf 'ECC|256|Sectigo OV E36' ;;
    "Sectigo Public Server Authentication CA EV E36") printf 'ECC|256|Sectigo EV E36' ;;
    "Sectigo ECC Domain Validation Secure Server CA") printf 'ECC|256|Sectigo ECC DV CA' ;;
    "Sectigo ECC Organization Validation Secure Server CA") printf 'ECC|256|Sectigo ECC OV CA' ;;
    "Sectigo ECC Extended Validation Secure Server CA") printf 'ECC|256|Sectigo ECC EV CA' ;;
    "ZeroSSL ECC Domain Secure Site CA") printf 'ECC|256|ZeroSSL ECC CA' ;;
    "Sectigo Public Server Authentication CA DV R36") printf 'RSA|2048|Sectigo DV R36' ;;
    "Sectigo Public Server Authentication CA OV R36") printf 'RSA|2048|Sectigo OV R36' ;;
    "Sectigo Public Server Authentication CA EV R36") printf 'RSA|2048|Sectigo EV R36' ;;
    "Sectigo RSA Domain Validation Secure Server CA") printf 'RSA|2048|Sectigo RSA DV CA' ;;
    "Sectigo RSA Organization Validation Secure Server CA") printf 'RSA|2048|Sectigo RSA OV CA' ;;
    "Sectigo RSA Extended Validation Secure Server CA") printf 'RSA|2048|Sectigo RSA EV CA' ;;
    "ZeroSSL RSA Domain Secure Site CA") printf 'RSA|2048|ZeroSSL RSA CA' ;;
    "Cloudflare Inc ECC CA-3"|"Cloudflare TLS Issuing ECC CA 1") printf 'ECC|256|%s' "$cn" ;;
    "Amazon ECDSA 256 M01"|"Amazon ECDSA 256 M02"|"Amazon ECDSA 256 M03"|"Amazon ECDSA 256 M04") printf 'ECC|256|%s' "$cn" ;;
    "Amazon ECDSA 384 M01"|"Amazon ECDSA 384 M02"|"Amazon ECDSA 384 M03"|"Amazon ECDSA 384 M04") printf 'ECC|384|%s' "$cn" ;;
    "Amazon RSA 2048 "*) printf 'RSA|2048|%s' "$cn" ;;
    "DigiCert Global G2 TLS RSA SHA256 2020 CA1"|"DigiCert TLS RSA SHA256 2020 CA1"|"DigiCert SHA2 Extended Validation Server CA"|"DigiCert EV RSA CA G2")
      printf 'RSA|2048|%s' "$cn" ;;
    "DigiCert Global G3 TLS ECC SHA384 2020 CA1"|"DigiCert TLS Hybrid ECC SHA384 2020 CA1")
      printf 'ECC|384|%s' "$cn" ;;
    *) ;;
  esac
}

# Parse URL components: sets URL_SCHEME, URL_HOST, URL_HOSTNAME, URL_PATH, URL_ORIGIN
parse_url() {
  local raw="$1"
  URL_SCHEME=""
  URL_HOST=""
  URL_HOSTNAME=""
  URL_PATH="/"
  URL_ORIGIN="$raw"

  if printf '%s' "$raw" | grep -Eq '^[a-zA-Z][a-zA-Z0-9+.-]*://'; then
    URL_SCHEME=$(printf '%s' "$raw" | sed 's#^\([a-zA-Z][a-zA-Z0-9+.-]*\)://.*#\1#' | tr '[:upper:]' '[:lower:]')
    local rest="${raw#*://}"
    URL_HOST="${rest%%[/?#]*}"
    local after_host="${rest#"$URL_HOST"}"
    if [ -n "$after_host" ] && [ "${after_host#\/}" != "$after_host" ]; then
      URL_PATH="${after_host%%[\?#]*}"
    else
      URL_PATH="/"
    fi
    if [ "${URL_HOST#\[}" != "$URL_HOST" ]; then
      URL_HOSTNAME="${URL_HOST%%\]*}]"
    else
      URL_HOSTNAME="${URL_HOST%%:*}"
    fi
    if [ "$URL_SCHEME" = "https" ] || [ "$URL_SCHEME" = "http" ]; then
      URL_ORIGIN="${URL_SCHEME}://${URL_HOST}"
    fi
    return 0
  fi

  if printf '%s' "$raw" | grep -Eq '^[a-zA-Z][a-zA-Z0-9+.-]*:'; then
    URL_SCHEME=$(printf '%s' "$raw" | sed 's#^\([a-zA-Z][a-zA-Z0-9+.-]*\):.*#\1#' | tr '[:upper:]' '[:lower:]')
    return 0
  fi

  return 1
}

is_browser_protected_url() {
  local host_lc
  host_lc=$(printf '%s' "$URL_HOSTNAME" | tr '[:upper:]' '[:lower:]')
  if [ "$URL_SCHEME" != "https" ] && [ "$URL_SCHEME" != "http" ]; then
    return 1
  fi
  if [ "$host_lc" = "chromewebstore.google.com" ]; then
    return 0
  fi
  if [ "$host_lc" = "chrome.google.com" ]; then
    case "$URL_PATH" in
      /webstore|/webstore/*) return 0 ;;
    esac
  fi
  if [ "$host_lc" = "microsoftedge.microsoft.com" ]; then
    case "$URL_PATH" in
      /addons|/addons/*) return 0 ;;
    esac
  fi
  return 1
}

# Pillar 1: Key Exchange (GRADING_SPEC.md Section 2.1)
grade_key_exchange() {
  local raw_group="$1"
  local raw_kex="$2"
  local raw_proto="$3"

  local combined
  combined=$(printf '%s %s' "$raw_group" "$raw_kex" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  local norm
  norm=$(normalize_token "$combined")

  KEX_POINTS=0
  KEX_MAX=55
  KEX_QUANTUM_READY=0
  KEX_IS_CAT5=0
  KEX_IS_DRAFT=0
  KEX_NARROW_MARGIN=0
  KEX_TIER="unknown"
  KEX_DISPLAY=""
  KEX_SUMMARY=""
  KEX_RULE=""
  KEX_ASSESSMENT=""
  KEX_REFS="$REF_RFC_10024"

  if [ -z "$combined" ]; then
    if [ -n "$raw_proto" ]; then
      KEX_DISPLAY="Unknown / Unreported"
    else
      KEX_DISPLAY="None"
    fi
    KEX_SUMMARY="Unknown"
    KEX_RULE="+0/55 pts -- No key exchange reported."
    KEX_ASSESSMENT="Key exchange not reported."
    return 0
  fi

  # 1. Category 5 ML-KEM-1024
  if printf '%s' "$norm" | grep -q 'MLKEM1024'; then
    KEX_POINTS=55
    KEX_QUANTUM_READY=1
    KEX_IS_CAT5=1
    KEX_TIER="pqc-cat5"
    KEX_DISPLAY="${raw_group:-$raw_kex}"
    local cpart=""
    if printf '%s' "$norm" | grep -Eq '(SECP384|P384)'; then cpart="P-384 (384-bit ECC)"
    elif printf '%s' "$norm" | grep -Eq '(SECP521|P521)'; then cpart="P-521 (521-bit ECC)"
    elif printf '%s' "$norm" | grep -q 'X448'; then cpart="X448 (448-bit ECC)"
    elif printf '%s' "$norm" | grep -q 'X25519'; then cpart="X25519 (256-bit ECC)"
    fi
    if [ -n "$cpart" ]; then
      KEX_SUMMARY="${cpart} + ML-KEM-1024 (NIST Cat 5)"
    else
      KEX_SUMMARY="Pure ML-KEM-1024 (NIST Cat 5)"
    fi
    KEX_RULE="+55/55 pts -- Standardized NIST FIPS 203 Category 5 ML-KEM (eligible for +10 Extra Credit)."
    KEX_ASSESSMENT="Category 5 post-quantum key exchange blocks Harvest-Now-Decrypt-Later (+10 bonus)."
    KEX_REFS="$REF_FIPS_203 $REF_NSA_CNSA2 $REF_RFC_10024"
    return 0
  fi

  # 2. Category 3 ML-KEM-768
  if printf '%s' "$norm" | grep -q 'MLKEM768'; then
    KEX_POINTS=55
    KEX_QUANTUM_READY=1
    KEX_TIER="pqc-standard"
    KEX_DISPLAY="${raw_group:-$raw_kex}"
    local is_hyb=0 cpart="Classical ECC"
    if printf '%s' "$norm" | grep -q 'X25519'; then is_hyb=1; cpart="X25519 (256-bit ECC)"
    elif printf '%s' "$norm" | grep -Eq '(SECP256|P256)'; then is_hyb=1; cpart="P-256 (256-bit ECC)"
    elif printf '%s' "$norm" | grep -Eq '(SECP384|P384)'; then is_hyb=1; cpart="P-384 (384-bit ECC)"
    fi
    if [ "$is_hyb" -eq 1 ]; then
      KEX_SUMMARY="${cpart} + ML-KEM-768 (NIST Cat 3)"
      KEX_ASSESSMENT="Standard hybrid ML-KEM-768 protects traffic against Harvest-Now-Decrypt-Later."
    else
      KEX_SUMMARY="Pure ML-KEM-768 (NIST Cat 3)"
      KEX_ASSESSMENT="Standardized ML-KEM-768 protects traffic against Harvest-Now-Decrypt-Later."
    fi
    KEX_RULE="+55/55 pts -- Standardized NIST FIPS 203 Category 3 ML-KEM."
    KEX_REFS="$REF_FIPS_203 $REF_RFC_10024"
    return 0
  fi

  # 3. Category 1 ML-KEM-512
  if printf '%s' "$norm" | grep -q 'MLKEM512'; then
    KEX_POINTS=48
    KEX_QUANTUM_READY=1
    KEX_TIER="pqc-cat1"
    KEX_DISPLAY="${raw_group:-$raw_kex}"
    if printf '%s' "$norm" | grep -Eq '(X25519|SECP256|P256)'; then
      KEX_SUMMARY="Hybrid ML-KEM-512 (NIST Cat 1)"
    else
      KEX_SUMMARY="ML-KEM-512 (NIST Cat 1)"
    fi
    KEX_RULE="+48/55 pts (55 base - 7 Category 1 margin deduction) -- NIST Category 1 ML-KEM-512."
    KEX_ASSESSMENT="Quantum-resistant Category 1 KEM; ML-KEM-768+ is recommended for full margin."
    KEX_REFS="$REF_FIPS_203 $REF_RFC_10024"
    return 0
  fi

  # 4. Pre-standard / alternative / broken PQC KEMs
  if printf '%s' "$norm" | grep -Eq '(KYBER|CECPQ2|FRODO|BIKE|HQC|NTRU|SIKE)'; then
    KEX_DISPLAY="${raw_group:-$raw_kex}"
    if printf '%s' "$norm" | grep -q 'SIKE'; then
      KEX_POINTS=10
      KEX_QUANTUM_READY=0
      KEX_NARROW_MARGIN=1
      KEX_TIER="broken-pqc"
      KEX_SUMMARY="Broken SIKE candidate"
      KEX_RULE="+10/55 pts -- Classically broken SIKE candidate (not quantum ready)."
      KEX_ASSESSMENT="SIKE was broken classically; migrate immediately to FIPS 203 ML-KEM."
      KEX_REFS="$REF_FIPS_203"
      return 0
    fi
    if printf '%s' "$norm" | grep -Eq '(KYBER|CECPQ2|DRAFT)'; then
      KEX_POINTS=48
      KEX_QUANTUM_READY=1
      KEX_IS_DRAFT=1
      KEX_TIER="pqc-draft"
      KEX_SUMMARY="Pre-FIPS 203 Draft Hybrid PQC"
      KEX_RULE="+48/55 pts (55 base - 7 pre-standard draft deduction) -- Draft post-quantum group."
      KEX_ASSESSMENT="Quantum-resistant draft group; upgrade server TLS to final RFC 10024 ML-KEM."
    else
      KEX_POINTS=52
      KEX_QUANTUM_READY=1
      KEX_TIER="pqc-alt"
      KEX_SUMMARY="Alternative PQC KEM"
      KEX_RULE="+52/55 pts (55 base - 3 non-FIPS KEM deduction) -- Alternative post-quantum KEM."
      KEX_ASSESSMENT="Quantum-resistant key encapsulation mechanism."
    fi
    KEX_REFS="$REF_RFC_10024 $REF_FIPS_203"
    return 0
  fi

  # 5. Classical Ephemeral Diffie-Hellman (ECDHE / DHE / X25519 / P-256 / P-384 / P-521 / FFDHE)
  if printf '%s' "$norm" | grep -Eq '(X25519|X448|P256|SECP256R1|PRIME256V1|P384|SECP384R1|P521|SECP521R1|ECDHE|FFDHE|DHE)'; then
    if [ -n "$raw_group" ] && [ -n "$raw_kex" ]; then
      KEX_DISPLAY="${raw_kex} (${raw_group})"
    else
      KEX_DISPLAY="${raw_group:-$raw_kex}"
    fi

    local stronger=0
    if printf '%s' "$norm" | grep -Eq '(P384|SECP384|P521|SECP521|X448|FFDHE3072|FFDHE4096)'; then
      stronger=1
    fi

    if printf '%s' "$norm" | grep -q 'X25519'; then KEX_SUMMARY="256-bit ECC (X25519 -- Narrowing Quantum Margin)"
    elif printf '%s' "$norm" | grep -q 'X448'; then KEX_SUMMARY="448-bit ECC (X448)"
    elif printf '%s' "$norm" | grep -Eq '(P256|SECP256|PRIME256)'; then KEX_SUMMARY="256-bit ECC (NIST P-256 -- Narrowing Quantum Margin)"
    elif printf '%s' "$norm" | grep -Eq '(P384|SECP384)'; then KEX_SUMMARY="384-bit ECC (NIST P-384)"
    elif printf '%s' "$norm" | grep -Eq '(P521|SECP521)'; then KEX_SUMMARY="521-bit ECC (NIST P-521)"
    elif printf '%s' "$norm" | grep -q 'FFDHE4096'; then KEX_SUMMARY="4096-bit Finite-Field DH"
    elif printf '%s' "$norm" | grep -q 'FFDHE3072'; then KEX_SUMMARY="3072-bit Finite-Field DH"
    elif printf '%s' "$norm" | grep -q 'FFDHE2048'; then KEX_SUMMARY="2048-bit Finite-Field DH (Narrowing Margin)"
    else KEX_SUMMARY="Classical Ephemeral DH"
    fi

    if [ "$stronger" -eq 1 ]; then
      KEX_POINTS=18
      KEX_NARROW_MARGIN=0
      KEX_TIER="classical-strong"
      KEX_RULE="+18/55 pts (-37 deduction: no ML-KEM post-quantum protection; +4 classical margin over 256-bit ECC)."
      KEX_ASSESSMENT="Wider classical margin than P-256, but vulnerable to Shor's algorithm and HNDL recording."
    else
      KEX_POINTS=14
      KEX_NARROW_MARGIN=1
      KEX_TIER="classical-256"
      KEX_RULE="+14/55 pts (-41 deduction: classical 256-bit ECC / 2048-bit DH lacks post-quantum protection)."
      KEX_ASSESSMENT="Vulnerable to Shor's algorithm with shrinking 256-bit qubit estimates; exposed to HNDL."
    fi
    KEX_REFS="$REF_NIST_IR_8547 $REF_RFC_10024"
    return 0
  fi

  # 6. Static RSA or obsolete non-ephemeral key exchange
  KEX_POINTS=0
  KEX_QUANTUM_READY=0
  KEX_NARROW_MARGIN=1
  KEX_TIER="classical-obsolete"
  KEX_DISPLAY="${raw_group:-${raw_kex:-Legacy RSA / Static Key Exchange}}"
  KEX_SUMMARY="Static / Non-Ephemeral Classical"
  KEX_RULE="+0/55 pts (-55 deduction: static non-ephemeral key transport lacks forward secrecy and PQC)."
  KEX_ASSESSMENT="Lacks both forward secrecy and post-quantum protection."
  KEX_REFS="$REF_RFC_8446 $REF_NIST_IR_8547"
}

# Pillar 2: Transport Protocol (GRADING_SPEC.md Section 2.2)
grade_protocol() {
  local raw_proto="$1"
  local upper
  upper=$(to_upper "$raw_proto")

  PROTO_POINTS=0
  PROTO_MAX=20
  PROTO_IS_TLS13=0
  PROTO_IS_OBSOLETE=0
  PROTO_DISPLAY=""
  PROTO_RULE=""
  PROTO_ASSESSMENT=""
  PROTO_REFS="$REF_RFC_8446"

  if printf '%s' "$upper" | grep -Eq '(TLS 1\.3|TLSV1\.3|^TLS1\.3$|QUIC|HTTP/3)'; then
    PROTO_POINTS=20
    PROTO_IS_TLS13=1
    if printf '%s' "$upper" | grep -Eq '(QUIC|HTTP/3)'; then
      PROTO_DISPLAY="QUIC (TLS 1.3 / HTTP/3)"
      PROTO_RULE="+20/20 pts -- Modern QUIC (HTTP/3) transport with encrypted TLS 1.3 handshake."
      PROTO_ASSESSMENT="HTTP/3 QUIC transport with encrypted TLS 1.3 handshake and PQC key-share support."
      PROTO_REFS="$REF_RFC_9001 $REF_RFC_8446"
    else
      PROTO_DISPLAY="TLS 1.3"
      PROTO_RULE="+20/20 pts -- Modern TLS 1.3 encrypted handshake capable of PQC key shares."
      PROTO_ASSESSMENT="Encrypted handshake required for hybrid post-quantum key exchange."
      PROTO_REFS="$REF_RFC_8446"
    fi
    return 0
  fi

  if printf '%s' "$upper" | grep -Eq '(TLS 1\.2|TLSV1\.2|^TLS1\.2$)'; then
    PROTO_POINTS=10
    PROTO_DISPLAY="TLS 1.2"
    PROTO_RULE="+10/20 pts (-10 deduction: legacy TLS 1.2 handshake cannot negotiate RFC 10024 ML-KEM)."
    PROTO_ASSESSMENT="Legacy handshake; browsers require TLS 1.3 to negotiate ML-KEM."
    PROTO_REFS="$REF_RFC_8446 $REF_RFC_10024"
    return 0
  fi

  if printf '%s' "$upper" | grep -Eq '(TLS 1\.1|TLSV1\.1|TLS 1\.0|TLSV1\.0|SSL)'; then
    PROTO_POINTS=0
    PROTO_IS_OBSOLETE=1
    PROTO_DISPLAY="${raw_proto:-Obsolete SSL/TLS}"
    PROTO_RULE="+0/20 pts (-20 deduction: deprecated transport version triggers Hard F override)."
    PROTO_ASSESSMENT="Deprecated and insecure transport version."
    return 0
  fi

  PROTO_POINTS=0
  PROTO_IS_OBSOLETE=1
  PROTO_DISPLAY="${raw_proto:-Unencrypted / None}"
  PROTO_RULE="+0/20 pts (-20 deduction: no TLS transport encryption)."
  PROTO_ASSESSMENT="No TLS transport encryption."
}

# Pillar 3: Symmetric Cipher (GRADING_SPEC.md Section 2.3)
grade_cipher() {
  local raw_cipher="$1"
  local raw_mac="$2"
  local upper
  upper=$(to_upper "$raw_cipher")
  local upper_mac
  upper_mac=$(to_upper "$raw_mac")

  CIPHER_POINTS=0
  CIPHER_MAX=15
  CIPHER_BITS=0
  CIPHER_GROVER_BITS=0
  CIPHER_IS_AEAD=0
  CIPHER_IS_256_STRONG=0
  CIPHER_DISPLAY="${raw_cipher:-None}"
  CIPHER_RULE=""
  CIPHER_ASSESSMENT=""
  CIPHER_REFS=""

  if [ -z "$raw_cipher" ]; then
    CIPHER_RULE="+0/15 pts -- No symmetric cipher negotiated."
    CIPHER_ASSESSMENT="No symmetric cipher negotiated."
    return 0
  fi

  if printf '%s' "$upper" | grep -Eq '(RC4|3DES|DES|NULL|EXPORT)' || [ "$upper_mac" = "MD5" ]; then
    if [ -n "$raw_mac" ]; then CIPHER_DISPLAY="${raw_cipher} (${raw_mac})"; fi
    if printf '%s' "$upper" | grep -q '3DES'; then
      CIPHER_BITS=112; CIPHER_GROVER_BITS=56
    else
      CIPHER_BITS=64; CIPHER_GROVER_BITS=32
    fi
    CIPHER_POINTS=0
    CIPHER_RULE="+0/15 pts (-15 deduction: broken legacy cipher)."
    CIPHER_ASSESSMENT="Broken legacy cipher; upgrade to 256-bit AEAD."
    CIPHER_REFS="$REF_NIST_SP_800_38D"
    return 0
  fi

  # Strip trailing PRF/HKDF/MAC hash suffix (e.g. _SHA256 in TLS_AES_128_GCM_SHA256
  # or -SHA256 in ECDHE-RSA-AES128-GCM-SHA256) BEFORE checking bulk key bit size!
  local cipher_no_hash
  cipher_no_hash=$(printf '%s' "$upper" | sed -E 's/[-_]SHA(1|224|256|384|512)$//')

  local is_chacha=0
  if printf '%s' "$cipher_no_hash" | grep -q 'CHACHA20'; then is_chacha=1; fi

  if [ "$is_chacha" -eq 1 ] || printf '%s' "$cipher_no_hash" | grep -q '256'; then
    CIPHER_BITS=256
    CIPHER_GROVER_BITS=128
  else
    CIPHER_BITS=128
    CIPHER_GROVER_BITS=64
  fi

  local is_explicit_cbc=0
  if printf '%s' "$upper" | grep -q 'CBC'; then
    is_explicit_cbc=1
  elif ! printf '%s' "$upper" | grep -Eq '(GCM|CCM|POLY1305)' && printf '%s' "$upper" | grep -Eq '[-_]SHA(1|256|384)?$'; then
    is_explicit_cbc=1
  fi

  if [ "$is_explicit_cbc" -eq 0 ] && {
    printf '%s' "$upper" | grep -Eq '(GCM|POLY1305|CCM)' ||
    { [ -z "$raw_mac" ] && printf '%s' "$upper" | grep -Eq '^TLS_(AES_|CHACHA20)'; }
  }; then
    CIPHER_IS_AEAD=1
    CIPHER_POINTS=15
    local spec_ref="$REF_NIST_SP_800_38D"
    if [ "$is_chacha" -eq 1 ]; then spec_ref="$REF_RFC_8439"; fi
    CIPHER_REFS="$spec_ref $REF_NSA_CNSA2"

    if [ "$is_chacha" -eq 0 ] && printf '%s' "$cipher_no_hash" | grep -q 'AES' && [ "$CIPHER_BITS" -ge 256 ]; then
      CIPHER_IS_256_STRONG=1
      CIPHER_RULE="+15/15 pts -- AES-256 AEAD cipher (~128-bit Grover strength; eligible for +5 Extra Credit)."
      CIPHER_ASSESSMENT="AES-256 AEAD retains ~128-bit margin under Grover's search (+5 bonus)."
    elif [ "$is_chacha" -eq 1 ]; then
      CIPHER_IS_256_STRONG=0
      CIPHER_RULE="+15/15 pts -- 256-bit ChaCha20-Poly1305 AEAD (+0 Extra Credit; +5 bonus requires AES-256-GCM)."
      CIPHER_ASSESSMENT="Modern 256-bit stream AEAD; +5 Extra Credit requires AES-256-GCM (SHA-384)."
    else
      CIPHER_IS_256_STRONG=0
      CIPHER_RULE="+15/15 pts -- 128-bit AEAD cipher (~64-bit Grover strength; +5 Extra Credit requires AES-256-GCM)."
      CIPHER_ASSESSMENT="Practically quantum-safe 128-bit AEAD; AES-256-GCM adds ~128-bit Grover margin."
    fi
    return 0
  fi

  if [ -n "$raw_mac" ]; then CIPHER_DISPLAY="${raw_cipher} (${raw_mac})"; fi
  CIPHER_IS_AEAD=0
  CIPHER_IS_256_STRONG=0
  CIPHER_POINTS=5
  CIPHER_RULE="+5/15 pts (-10 deduction: non-AEAD legacy CBC block cipher mode)."
  CIPHER_ASSESSMENT="Legacy CBC mode; prefer AES-GCM or ChaCha20-Poly1305 AEAD."
  CIPHER_REFS="$REF_NIST_SP_800_38D"
}

# Parse a single X.509 PEM certificate file using openssl.
# Sets NODE_SUBJ, NODE_ISSUER, NODE_NOT_BEFORE, NODE_NOT_AFTER, NODE_EXPIRED,
# NODE_FAMILY, NODE_BITS, NODE_CURVE, NODE_KEY_SUMMARY, NODE_SIG_ALG,
# NODE_WEAK_SIG, NODE_IS_PQ, NODE_IS_HYBRID.
inspect_pem_cert() {
  local pem_file="$1"
  NODE_SUBJ=""
  NODE_ISSUER=""
  NODE_NOT_BEFORE=""
  NODE_NOT_AFTER=""
  NODE_EXPIRED=0
  NODE_FAMILY="UNKNOWN"
  NODE_BITS=0
  NODE_CURVE=""
  NODE_KEY_SUMMARY="Unknown Key"
  NODE_SIG_ALG=""
  NODE_WEAK_SIG=0
  NODE_IS_PQ=0
  NODE_IS_HYBRID=0

  local txt asn1
  txt=$("$RESOLVED_OPENSSL" x509 -in "$pem_file" -noout -subject -issuer -dates -text 2>/dev/null || true)
  asn1=$("$RESOLVED_OPENSSL" asn1parse -in "$pem_file" 2>/dev/null || true)

  NODE_SUBJ=$(printf '%s\n' "$txt" | sed -n 's/^subject= *//p' | head -n 1)
  NODE_ISSUER=$(printf '%s\n' "$txt" | sed -n 's/^issuer= *//p' | head -n 1)
  NODE_NOT_BEFORE=$(printf '%s\n' "$txt" | sed -n 's/^notBefore=//p' | head -n 1)
  NODE_NOT_AFTER=$(printf '%s\n' "$txt" | sed -n 's/^notAfter=//p' | head -n 1)

  if ! "$RESOLVED_OPENSSL" x509 -in "$pem_file" -noout -checkend 0 >/dev/null 2>&1; then
    NODE_EXPIRED=1
  fi

  NODE_SIG_ALG=$(printf '%s\n' "$txt" | sed -n 's/^[[:space:]]*Signature Algorithm:[[:space:]]*//p' | head -n 1)
  local pk_alg
  pk_alg=$(printf '%s\n' "$txt" | sed -n 's/^[[:space:]]*Public Key Algorithm:[[:space:]]*//p' | head -n 1)

  # Check weak hash signature (MD2, MD4, MD5, SHA-1)
  local sig_lc
  sig_lc=$(printf '%s' "$NODE_SIG_ALG" | tr '[:upper:]' '[:lower:]')
  if printf '%s' "$sig_lc" | grep -Eq '(^|[^a-z0-9])(md2|md4|md5|sha1|sha-1)([^0-9]|$)'; then
    NODE_WEAK_SIG=1
  fi

  # Check Post-Quantum / Composite / IETF PLANTS Merkle Tree Certificate algorithms & OIDs
  local combined_oids="${pk_alg} ${NODE_SIG_ALG} ${txt} ${asn1}"
  if printf '%s' "$combined_oids" | grep -Eq '(1\.3\.6\.1\.5\.5\.7\.6\.(67|36)|1\.3\.6\.1\.4\.1\.44363\.47\.0)'; then
    NODE_IS_PQ=1
    NODE_FAMILY="MTC"
    NODE_KEY_SUMMARY="Merkle Tree Certificate Proof (MTC)"
    if [ -z "$NODE_SIG_ALG" ]; then NODE_SIG_ALG="Merkle Tree Certificate Proof (MTC)"; fi
    return 0
  fi

  if printf '%s' "$combined_oids" | grep -Eq '1\.3\.6\.1\.5\.5\.7\.6\.(3[7-9]|4[5-7]|49|50|51)'; then
    NODE_IS_PQ=1
    NODE_IS_HYBRID=1
    NODE_FAMILY="Composite-ML-DSA"
    NODE_KEY_SUMMARY="Composite ML-DSA Hybrid Key"
    return 0
  fi

  if printf '%s' "$combined_oids" | grep -Eq '(ML-DSA|HashML-DSA|2\.16\.840\.1\.101\.3\.4\.3\.(17|18|19|32|33|34))'; then
    NODE_IS_PQ=1
    NODE_FAMILY="ML-DSA"
    NODE_KEY_SUMMARY="${pk_alg:-ML-DSA}"
    return 0
  fi

  if printf '%s' "$combined_oids" | grep -Eq '(SLH-DSA|2\.16\.840\.1\.101\.3\.4\.3\.(2[0-9]|30|31))'; then
    NODE_IS_PQ=1
    NODE_FAMILY="SLH-DSA"
    NODE_KEY_SUMMARY="${pk_alg:-SLH-DSA}"
    return 0
  fi

  if printf '%s' "$combined_oids" | grep -Eq '(Falcon|FN-DSA|1\.3\.9999\.3\.(6|9|11|14)|Dilithium|1\.3\.6\.1\.4\.1\.2\.267\.7\.(4\.4|6\.5|8\.7))'; then
    NODE_IS_PQ=1
    NODE_FAMILY="PQC-DSA"
    NODE_KEY_SUMMARY="${pk_alg:-Post-Quantum Key}"
    return 0
  fi

  # Extract Subject Public Key Info section for classical key sizing
  local spki_block
  spki_block=$(printf '%s\n' "$txt" | awk '
    /Subject Public Key Info:/ { flag=1 }
    flag { print }
    flag && /X509v3 extensions:|Signature Algorithm:/ && NR > 5 { if (/X509v3 extensions:/) flag=0 }
  ')
  local spki_bits
  spki_bits=$(printf '%s\n' "$spki_block" | sed -n 's/.*Public-Key:[[:space:]]*(\([0-9][0-9]*\) bit.*/\1/p' | head -n 1)

  case "$pk_alg" in
    *rsaEncryption*|*rsassaPss*|*RSA*)
      NODE_FAMILY="RSA"
      NODE_BITS="${spki_bits:-0}"
      if [ "$NODE_BITS" -gt 0 ]; then
        NODE_KEY_SUMMARY="RSA ${NODE_BITS}-bit"
      else
        NODE_KEY_SUMMARY="RSA"
      fi
      ;;
    *ED25519*|*Ed25519*)
      NODE_FAMILY="EdDSA"
      NODE_CURVE="Ed25519"
      NODE_BITS=256
      NODE_KEY_SUMMARY="Ed25519 (256-bit)"
      ;;
    *ED448*|*Ed448*)
      NODE_FAMILY="EdDSA"
      NODE_CURVE="Ed448"
      NODE_BITS=448
      NODE_KEY_SUMMARY="Ed448 (448-bit)"
      ;;
    *id-ecPublicKey*|*EC*)
      NODE_FAMILY="ECC"
      local asn1_crv
      asn1_crv=$(printf '%s\n' "$spki_block" | sed -n 's/^[[:space:]]*ASN1 OID:[[:space:]]*//p' | head -n 1)
      case "$asn1_crv" in
        prime256v1|secp256r1|P-256) NODE_CURVE="P-256"; NODE_BITS=256 ;;
        secp384r1|P-384)            NODE_CURVE="P-384"; NODE_BITS=384 ;;
        secp521r1|P-521)            NODE_CURVE="P-521"; NODE_BITS=521 ;;
        secp224r1|P-224)            NODE_CURVE="P-224"; NODE_BITS=224 ;;
        secp256k1)                  NODE_CURVE="secp256k1"; NODE_BITS=256 ;;
        *)
          NODE_CURVE="${asn1_crv:-ECC}"
          NODE_BITS="${spki_bits:-0}"
          ;;
      esac
      if [ "$NODE_BITS" -gt 0 ]; then
        NODE_KEY_SUMMARY="ECDSA ${NODE_CURVE} (${NODE_BITS}-bit)"
      else
        NODE_KEY_SUMMARY="ECDSA ${NODE_CURVE}"
      fi
      ;;
    *)
      NODE_FAMILY="UNKNOWN"
      NODE_BITS="${spki_bits:-0}"
      NODE_KEY_SUMMARY="${pk_alg:-Classical Key}"
      ;;
  esac
}

# Pillar 4: Server Certificate & CA Chain (GRADING_SPEC.md Section 2.4)
grade_certificate_chain() {
  local cert_dir="$1"
  local cert_count="$2"
  local verify_failed="$3"
  local verify_err_msg="$4"
  local fallback_issuer="$5"

  CERT_POINTS=10
  CERT_MAX=10
  CERT_IS_BROKEN=0
  CERT_IS_PQ=0
  CERT_IS_HYBRID=0
  CERT_TRANSITIONAL_LEAF=0
  CERT_HAS_P256_CA=0
  CERT_HAS_RSA2048_CA=0
  CERT_P256_CA_NAME=""
  CERT_RSA2048_CA_NAME=""
  CERT_STATUS_LABEL="Valid Trusted Certificate"
  CERT_LEAF_SUMMARY="Unknown"
  CERT_LEAF_SUBJ=""
  CERT_LEAF_ISSUER="$fallback_issuer"
  CERT_LEAF_VALIDITY=""
  CERT_LEAF_SIG=""
  CERT_MATH_LINES=""
  CERT_CHAIN_LINES=""
  CERT_ASSESSMENT=""
  CERT_REFS="$REF_NIST_SP_800_57 $REF_NIST_IR_8547"

  local any_weak_sig=0
  local leaf_expired=0
  local leaf_broken_size=0
  local leaf_parsed=0
  local leaf_family="UNKNOWN"
  local leaf_bits=0

  local idx=0
  while [ "$idx" -lt "$cert_count" ]; do
    inspect_pem_cert "${cert_dir}/cert_${idx}.pem"

    if [ "$NODE_WEAK_SIG" -eq 1 ]; then
      any_weak_sig=1
    fi

    local role_tag="CA  "
    local risk_note=""
    if [ "$idx" -eq 0 ]; then
      role_tag="Leaf"
      leaf_parsed=1
      leaf_family="$NODE_FAMILY"
      leaf_bits="$NODE_BITS"
      CERT_LEAF_SUMMARY="$NODE_KEY_SUMMARY"
      CERT_LEAF_SUBJ="$NODE_SUBJ"
      CERT_LEAF_ISSUER="$NODE_ISSUER"
      CERT_LEAF_SIG="$NODE_SIG_ALG"
      if [ -n "$NODE_NOT_BEFORE" ] || [ -n "$NODE_NOT_AFTER" ]; then
        if [ "$NODE_EXPIRED" -eq 1 ]; then
          CERT_LEAF_VALIDITY="${NODE_NOT_BEFORE} to ${NODE_NOT_AFTER} (EXPIRED / NOT VALID)"
        else
          CERT_LEAF_VALIDITY="${NODE_NOT_BEFORE} to ${NODE_NOT_AFTER} (Valid)"
        fi
      fi
      leaf_expired="$NODE_EXPIRED"
      CERT_IS_PQ="$NODE_IS_PQ"
      CERT_IS_HYBRID="$NODE_IS_HYBRID"

      if [ "$NODE_FAMILY" = "RSA" ] && [ "$NODE_BITS" -gt 0 ] && [ "$NODE_BITS" -lt 2048 ]; then
        leaf_broken_size=1
      elif [ "$NODE_FAMILY" = "ECC" ] && [ "$NODE_BITS" -gt 0 ] && [ "$NODE_BITS" -lt 224 ]; then
        leaf_broken_size=1
      fi

      if [ "$NODE_IS_PQ" -eq 0 ]; then
        if [ "$NODE_FAMILY" = "RSA" ] && [ "$NODE_BITS" -ge 2048 ] && [ "$NODE_BITS" -lt 3072 ]; then
          CERT_TRANSITIONAL_LEAF=1
          risk_note=" [TRANSITIONAL LEAF KEY]"
        elif { [ "$NODE_FAMILY" = "ECC" ] || [ "$NODE_FAMILY" = "EdDSA" ]; } && [ "$NODE_BITS" -ge 224 ] && [ "$NODE_BITS" -lt 384 ]; then
          CERT_TRANSITIONAL_LEAF=1
          risk_note=" [TRANSITIONAL LEAF KEY]"
        fi
      fi
    else
      # CA certificate node (index >= 1)
      local ca_short
      ca_short=$(printf '%s' "$NODE_SUBJ" | sed -n 's/.*CN *= *\([^,;/]*\).*/\1/p' | head -n 1)
      if [ -z "$ca_short" ]; then ca_short="$NODE_SUBJ"; fi

      if [ "$NODE_IS_PQ" -eq 0 ]; then
        if { [ "$NODE_FAMILY" = "ECC" ] || [ "$NODE_FAMILY" = "EdDSA" ]; } && [ "$NODE_BITS" -gt 0 ] && [ "$NODE_BITS" -le 256 ]; then
          CERT_HAS_P256_CA=1
          if [ -z "$CERT_P256_CA_NAME" ]; then CERT_P256_CA_NAME="$ca_short"; fi
          risk_note=" [P-256 CA]"
        elif [ "$NODE_FAMILY" = "RSA" ] && [ "$NODE_BITS" -ge 2048 ] && [ "$NODE_BITS" -lt 3072 ]; then
          CERT_HAS_RSA2048_CA=1
          if [ -z "$CERT_RSA2048_CA_NAME" ]; then CERT_RSA2048_CA_NAME="$ca_short"; fi
          risk_note=" [RSA-2048 CA]"
        fi
      fi
    fi

    local role_pad="${role_tag}:"
    if [ "$role_tag" = "CA  " ]; then role_pad="CA:  "; fi
    local line_entry="[${idx}] ${role_pad} ${NODE_SUBJ:-Unknown} | ${NODE_KEY_SUMMARY}${risk_note} | ${NODE_SIG_ALG:-Unknown}"
    if [ -z "$CERT_CHAIN_LINES" ]; then
      CERT_CHAIN_LINES="$line_entry"
    else
      CERT_CHAIN_LINES="${CERT_CHAIN_LINES}
${line_entry}"
    fi

    idx=$((idx + 1))
  done

  # Fallback to Known WebPKI Issuing CA Registry when server sent <= 1 cert
  if [ "$cert_count" -le 1 ] && [ -n "$CERT_LEAF_ISSUER" ]; then
    local known_ca
    known_ca=$(lookup_known_issuer_ca "$CERT_LEAF_ISSUER")
    if [ -n "$known_ca" ]; then
      local k_fam k_bits k_lbl
      k_fam=$(printf '%s' "$known_ca" | cut -d'|' -f1)
      k_bits=$(printf '%s' "$known_ca" | cut -d'|' -f2)
      k_lbl=$(printf '%s' "$known_ca" | cut -d'|' -f3)
      if [ "$k_fam" = "ECC" ] && [ "$k_bits" -le 256 ]; then
        CERT_HAS_P256_CA=1
        CERT_P256_CA_NAME="$k_lbl"
      elif [ "$k_fam" = "RSA" ] && [ "$k_bits" -ge 2048 ] && [ "$k_bits" -lt 3072 ]; then
        CERT_HAS_RSA2048_CA=1
        CERT_RSA2048_CA_NAME="$k_lbl"
      fi
    fi
  fi

  # Step A: Hard Trust & Integrity Failures
  CERT_DEDUCTION_LINES=""
  if [ "$verify_failed" -eq 1 ] || [ "$leaf_expired" -eq 1 ] || [ "$any_weak_sig" -eq 1 ] || [ "$leaf_broken_size" -eq 1 ]; then
    CERT_POINTS=0
    CERT_IS_BROKEN=1
    if [ "$verify_failed" -eq 1 ]; then
      CERT_STATUS_LABEL="Certificate Verification Failed (${verify_err_msg:-Untrusted})"
      CERT_DEDUCTION_LINES="                          -10 pts: TLS certificate trust verification failed"
    elif [ "$leaf_expired" -eq 1 ]; then
      CERT_STATUS_LABEL="Certificate Expired / Not Yet Valid"
      CERT_DEDUCTION_LINES="                          -10 pts: Leaf certificate expired or outside validity window"
    elif [ "$any_weak_sig" -eq 1 ]; then
      CERT_STATUS_LABEL="Weak Signature (SHA-1/MD5)"
      CERT_DEDUCTION_LINES="                          -10 pts: Weak SHA-1 or MD5 signature in chain"
    else
      CERT_STATUS_LABEL="Critically Weak Key (${CERT_LEAF_SUMMARY})"
      CERT_DEDUCTION_LINES="                          -10 pts: Critically weak leaf key (${CERT_LEAF_SUMMARY})"
    fi
    CERT_ASSESSMENT="Transport authentication failed; connection cannot be trusted."
    return 0
  fi

  # Step C: Post-Quantum / Hybrid / Merkle Tree Certificate
  if [ "$CERT_IS_PQ" -eq 1 ]; then
    CERT_POINTS=10
    if [ "$CERT_IS_HYBRID" -eq 1 ]; then
      CERT_STATUS_LABEL="Post-Quantum Hybrid Certificate"
    else
      CERT_STATUS_LABEL="Post-Quantum Certificate (${CERT_LEAF_SIG:-$CERT_LEAF_SUMMARY})"
    fi
    CERT_ASSESSMENT="Post-quantum server authentication resists real-time quantum forgery (+10 bonus)."
    if [ "$leaf_family" = "SLH-DSA" ]; then
      CERT_REFS="$REF_FIPS_205 $REF_IETF_MTC"
    else
      CERT_REFS="$REF_FIPS_204 $REF_IETF_MTC"
    fi
    return 0
  fi

  # Step D: Classical Trusted Certificate Base & Deductions
  local unknown_rsa_mod=0
  if [ "$leaf_parsed" -eq 1 ] && [ "$leaf_family" = "RSA" ] && [ "$leaf_bits" -eq 0 ]; then
    unknown_rsa_mod=1
  fi

  local score=10
  if [ "$leaf_parsed" -eq 0 ] || [ "$unknown_rsa_mod" -eq 1 ]; then
    score=9
    CERT_DEDUCTION_LINES="                          -1 pt:  Unverified raw leaf key bit length"
  fi

  if [ "$CERT_TRANSITIONAL_LEAF" -eq 1 ]; then
    score=$((score - 2))
    local lline="                          -2 pts: Transitional leaf key (${CERT_LEAF_SUMMARY})"
    CERT_DEDUCTION_LINES="${CERT_DEDUCTION_LINES:+${CERT_DEDUCTION_LINES}
}${lline}"
  fi

  if [ "$CERT_HAS_P256_CA" -eq 1 ]; then
    score=$((score - 4))
    local pline="                          -4 pts: ECDSA P-256 CA in chain (${CERT_P256_CA_NAME} -- Chrome distrusts 2027-03-15)"
    CERT_DEDUCTION_LINES="${CERT_DEDUCTION_LINES:+${CERT_DEDUCTION_LINES}
}${pline}"
  elif [ "$CERT_HAS_RSA2048_CA" -eq 1 ]; then
    score=$((score - 1))
    local rline="                          -1 pt:  RSA-2048 CA in chain (${CERT_RSA2048_CA_NAME})"
    CERT_DEDUCTION_LINES="${CERT_DEDUCTION_LINES:+${CERT_DEDUCTION_LINES}
}${rline}"
  fi

  if [ "$score" -lt 2 ]; then
    score=2
  fi
  CERT_POINTS="$score"

  if [ "$CERT_HAS_P256_CA" -eq 1 ]; then
    CERT_STATUS_LABEL="${CERT_LEAF_SUMMARY} * P-256 CA Risk"
    CERT_ASSESSMENT="CA chain uses P-256 (${CERT_P256_CA_NAME}); Chrome 164 distrusts P-256 CAs Mar 15, 2027."
    CERT_REFS="$REF_CHROME_P256_CA $REF_CHROME_ROOT_POLICY"
  elif [ "$CERT_HAS_RSA2048_CA" -eq 1 ] && [ "$CERT_TRANSITIONAL_LEAF" -eq 0 ] && [ "$leaf_parsed" -eq 1 ] && [ "$unknown_rsa_mod" -eq 0 ]; then
    CERT_STATUS_LABEL="${CERT_LEAF_SUMMARY} (RSA-2048 CA Chain)"
    CERT_ASSESSMENT="Strong leaf key, but CA (${CERT_RSA2048_CA_NAME}) uses weaker RSA-2048 signing key."
    CERT_REFS="$REF_NIST_IR_8547 $REF_CHROME_ROOT_POLICY"
  elif [ "$CERT_HAS_RSA2048_CA" -eq 1 ]; then
    CERT_STATUS_LABEL="${CERT_LEAF_SUMMARY} (RSA-2048 Chain)"
    CERT_ASSESSMENT="Chain uses RSA-2048 CA (${CERT_RSA2048_CA_NAME}); migrate toward P-384+ or RSA-3072+ CAs."
    CERT_REFS="$REF_NIST_IR_8547 $REF_NIST_SP_800_57"
  elif [ "$CERT_TRANSITIONAL_LEAF" -eq 1 ]; then
    CERT_STATUS_LABEL="${CERT_LEAF_SUMMARY} (Transitional Leaf)"
    CERT_ASSESSMENT="Safe against live forgery today (clean CA chain), but industry favors P-384+ / RSA-3072+."
    CERT_REFS="$REF_NIST_IR_8547 $REF_NIST_SP_800_57"
  elif [ "$leaf_parsed" -eq 1 ] && [ "$unknown_rsa_mod" -eq 0 ]; then
    CERT_STATUS_LABEL="${CERT_LEAF_SUMMARY} (Strong Chain)"
    CERT_ASSESSMENT="Meets P-384+ / RSA-3072+ key-size guidance across leaf and CA chain."
    CERT_REFS="$REF_NIST_SP_800_57 $REF_IETF_MTC"
  else
    CERT_STATUS_LABEL="Trusted WebPKI Certificate"
    CERT_ASSESSMENT="Trusted certificate; raw key size unavailable."
    CERT_REFS="$REF_NIST_SP_800_57"
  fi
}

# Compute final letter grade & verdict (GRADING_SPEC.md Section 4)
compute_final_grade() {
  local base_score="$1"
  local ec_points="$2"
  local f_na="$3"
  local f_prot="$4"
  local f_http="$5"
  local f_obs="$6"
  local f_broken="$7"
  local f_pq_kex="$8"
  local f_p256_ca="$9"

  FINAL_GRADE="F"
  FINAL_VERDICT=""
  FINAL_RULE=""
  FINAL_QUANTUM_READY=0

  if [ "$f_prot" -eq 1 ]; then
    FINAL_GRADE="N/A"
    FINAL_VERDICT="Browser-Protected Store Page"
    FINAL_RULE="Browser-protected store URL -> Grade N/A (Spec v1.0 Section 4.1)"
    return 0
  fi

  if [ "$f_na" -eq 1 ]; then
    FINAL_GRADE="N/A"
    FINAL_VERDICT="Not a Network Web Page"
    FINAL_RULE="Non-HTTP(S) URI scheme -> Grade N/A (Spec v1.0 Section 4.1)"
    return 0
  fi

  if [ "$f_http" -eq 1 ]; then
    FINAL_GRADE="F"
    FINAL_VERDICT="Unencrypted HTTP -- Not Secure"
    FINAL_RULE="Hard Override: Cleartext HTTP without TLS -> Grade F (Spec v1.0 Section 4.1)"
    return 0
  fi

  if [ "$f_obs" -eq 1 ]; then
    FINAL_GRADE="F"
    FINAL_VERDICT="Obsolete SSL/TLS Protocol"
    FINAL_RULE="Hard Override: Obsolete SSL/TLS protocol -> Grade F (Spec v1.0 Section 4.1)"
    return 0
  fi

  if [ "$f_broken" -eq 1 ]; then
    FINAL_GRADE="F"
    FINAL_VERDICT="Broken Certificate / Trust Failure"
    FINAL_RULE="Hard Override: Certificate trust or key integrity failure -> Grade F (Spec v1.0 Section 4.1)"
    return 0
  fi

  local total=$((base_score + ec_points))
  FINAL_QUANTUM_READY="$f_pq_kex"
  if [ "$total" -ge 97 ] && [ "$ec_points" -gt 0 ]; then
    FINAL_GRADE="A+"
    FINAL_RULE="Total ${total} >= 97 AND Extra Credit (+${ec_points}) > 0 -> Grade A+ (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 93 ]; then
    FINAL_GRADE="A"
    if [ "$total" -ge 97 ]; then
      FINAL_RULE="Total ${total} >= 97 with +0 Extra Credit -> Grade A (A+ requires Extra Credit > 0; Spec v1.0 Section 4.2)"
    else
      FINAL_RULE="93 <= Total ${total} <= 96 -> Grade A (Spec v1.0 Section 4.2)"
    fi
  elif [ "$total" -ge 90 ]; then FINAL_GRADE="A-"; FINAL_RULE="90 <= Total ${total} <= 92 -> Grade A- (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 87 ]; then FINAL_GRADE="B+"; FINAL_RULE="87 <= Total ${total} <= 89 -> Grade B+ (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 83 ]; then FINAL_GRADE="B";  FINAL_RULE="83 <= Total ${total} <= 86 -> Grade B (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 80 ]; then FINAL_GRADE="B-"; FINAL_RULE="80 <= Total ${total} <= 82 -> Grade B- (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 77 ]; then FINAL_GRADE="C+"; FINAL_RULE="77 <= Total ${total} <= 79 -> Grade C+ (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 73 ]; then FINAL_GRADE="C";  FINAL_RULE="73 <= Total ${total} <= 76 -> Grade C (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 70 ]; then FINAL_GRADE="C-"; FINAL_RULE="70 <= Total ${total} <= 72 -> Grade C- (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 67 ]; then FINAL_GRADE="D+"; FINAL_RULE="67 <= Total ${total} <= 69 -> Grade D+ (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 63 ]; then FINAL_GRADE="D";  FINAL_RULE="63 <= Total ${total} <= 66 -> Grade D (Spec v1.0 Section 4.2)"
  elif [ "$total" -ge 60 ]; then FINAL_GRADE="D-"; FINAL_RULE="60 <= Total ${total} <= 62 -> Grade D- (Spec v1.0 Section 4.2)"
  else
    FINAL_GRADE="F"
    FINAL_RULE="Total ${total} < 60 -> Grade F (Spec v1.0 Section 4.2)"
  fi

  if [ "$f_p256_ca" -eq 1 ] && [ "$f_pq_kex" -eq 1 ]; then
    FINAL_VERDICT="Quantum Ready -- P-256 CA Distrust Warning"
  elif [ "$f_pq_kex" -eq 0 ]; then
    if [ "$total" -ge 60 ]; then
      FINAL_VERDICT="Classical Modern -- Not Quantum Ready"
    else
      FINAL_VERDICT="Classical TLS -- Not Quantum Ready"
    fi
  elif [ "$FINAL_GRADE" = "A+" ]; then
    FINAL_VERDICT="Quantum Ready + Extra Credit"
  elif [ "$FINAL_GRADE" = "A" ] || [ "$FINAL_GRADE" = "A-" ]; then
    FINAL_VERDICT="Quantum Ready"
  else
    FINAL_VERDICT="Partially Quantum Ready"
  fi
}

print_refs() {
  local refs="$1"
  local r
  for r in $refs; do
    printf '    Reference:       %s\n' "$r"
  done
}

# ------------------------- CLI Argument Parsing -------------------------
EXPLICIT_CURL="${CURL_BIN:-}"
EXPLICIT_OPENSSL="${OPENSSL_BIN:-}"
ACTIVE_CURVES="$CHROME_DEFAULT_CURVES"
ACTIVE_TLS13_CIPHERS="$CHROME_TLS13_CIPHERS"
ACTIVE_TLS12_CIPHERS="$CHROME_TLS12_CIPHERS"
TLS_PROTO_MODE="default"   # default (1.2-1.3), tls13-only, tls12-only
HTTP_ALPN_MODE="default"   # default, http3, http1.1
USER_CUSTOM_CRYPTO=0
CLIENT_MODIFIERS=""
TIMEOUT_SEC=10
OUTPUT_JSON=0
RAW_INPUT_URL=""

append_modifier() {
  if [ -z "$CLIENT_MODIFIERS" ]; then
    CLIENT_MODIFIERS="$1"
  else
    CLIENT_MODIFIERS="${CLIENT_MODIFIERS} $1"
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --curl)
      [ "$#" -ge 2 ] || { printf 'ERROR: --curl requires a path argument.\n' >&2; exit 1; }
      EXPLICIT_CURL="$2"; shift 2 ;;
    --openssl)
      [ "$#" -ge 2 ] || { printf 'ERROR: --openssl requires a path argument.\n' >&2; exit 1; }
      EXPLICIT_OPENSSL="$2"; shift 2 ;;
    --prefer-mlkem1024|--probe-cat5)
      ACTIVE_CURVES="$MLKEM1024_PREF_CURVES"
      append_modifier "--prefer-mlkem1024"; shift ;;
    --pqc-only)
      ACTIVE_CURVES="$PQC_ONLY_CURVES"
      append_modifier "--pqc-only"; shift ;;
    --no-pqc|--classical-only)
      ACTIVE_CURVES="$CLASSICAL_ONLY_CURVES"
      USER_CUSTOM_CRYPTO=1
      append_modifier "--no-pqc"; shift ;;
    --curves)
      [ "$#" -ge 2 ] || { printf 'ERROR: --curves requires a colon-separated group list.\n' >&2; exit 1; }
      ACTIVE_CURVES="$2"
      USER_CUSTOM_CRYPTO=1
      append_modifier "--curves=${2}"; shift 2 ;;
    --prefer-aes256)
      ACTIVE_TLS13_CIPHERS="$AES256_TLS13_CIPHERS"
      ACTIVE_TLS12_CIPHERS="$AES256_TLS12_CIPHERS"
      append_modifier "--prefer-aes256"; shift ;;
    --prefer-aes128)
      ACTIVE_TLS13_CIPHERS="$CHROME_TLS13_CIPHERS"
      ACTIVE_TLS12_CIPHERS="$CHROME_TLS12_CIPHERS"
      append_modifier "--prefer-aes128"; shift ;;
    --prefer-chacha20)
      ACTIVE_TLS13_CIPHERS="$CHACHA20_TLS13_CIPHERS"
      ACTIVE_TLS12_CIPHERS="$CHACHA20_TLS12_CIPHERS"
      append_modifier "--prefer-chacha20"; shift ;;
    --prefer-cbc)
      ACTIVE_TLS12_CIPHERS="$CBC_PREF_TLS12_CIPHERS"
      append_modifier "--prefer-cbc"; shift ;;
    --tls13-ciphers)
      [ "$#" -ge 2 ] || { printf 'ERROR: --tls13-ciphers requires a cipher suite list.\n' >&2; exit 1; }
      ACTIVE_TLS13_CIPHERS="$2"
      USER_CUSTOM_CRYPTO=1
      append_modifier "--tls13-ciphers=${2}"; shift 2 ;;
    --tls12-ciphers)
      [ "$#" -ge 2 ] || { printf 'ERROR: --tls12-ciphers requires a cipher suite list.\n' >&2; exit 1; }
      ACTIVE_TLS12_CIPHERS="$2"
      USER_CUSTOM_CRYPTO=1
      append_modifier "--tls12-ciphers=${2}"; shift 2 ;;
    --tls13-only)
      TLS_PROTO_MODE="tls13-only"
      append_modifier "--tls13-only"; shift ;;
    --tls12-only)
      TLS_PROTO_MODE="tls12-only"
      append_modifier "--tls12-only"; shift ;;
    --http3)
      HTTP_ALPN_MODE="http3"
      append_modifier "--http3"; shift ;;
    --http1.1)
      HTTP_ALPN_MODE="http1.1"
      append_modifier "--http1.1"; shift ;;
    --timeout)
      [ "$#" -ge 2 ] || { printf 'ERROR: --timeout requires a numeric value.\n' >&2; exit 1; }
      TIMEOUT_SEC="$2"; shift 2 ;;
    --json)
      OUTPUT_JSON=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    -*)
      printf 'ERROR: Unknown option: %s\n\n' "$1" >&2
      usage >&2; exit 1 ;;
    *)
      if [ -n "$RAW_INPUT_URL" ]; then
        printf 'ERROR: Multiple URLs provided (%s and %s). Provide one URL per invocation.\n' "$RAW_INPUT_URL" "$1" >&2
        exit 1
      fi
      RAW_INPUT_URL="$1"; shift ;;
  esac
done

if [ -z "$RAW_INPUT_URL" ]; then
  usage >&2
  exit 1
fi

# 1. Enforce PQC-ready curl & openssl preflight BEFORE any grading or network call
resolve_pqc_curl "$EXPLICIT_CURL"
resolve_openssl_bin "$EXPLICIT_OPENSSL"

# Normalize bare hostname (e.g., "pq.cloudflareresearch.com") to "https://..."
TARGET_URL="$RAW_INPUT_URL"
if ! printf '%s' "$TARGET_URL" | grep -Eq '^[a-zA-Z][a-zA-Z0-9+.-]*:'; then
  TARGET_URL="https://${TARGET_URL}"
fi

parse_url "$TARGET_URL" || true

CLIENT_PROFILE_SUMMARY="Stock Chrome Default (connection graded as negotiated)"
if [ -n "$CLIENT_MODIFIERS" ]; then
  CLIENT_PROFILE_SUMMARY="Custom (${CLIENT_MODIFIERS} -- connection graded as negotiated)"
fi

# 2. Handle Non-HTTP(S) schemes or Browser-Protected Store URLs (Spec Section 4.1)
IS_PROT_STORE=0
if is_browser_protected_url; then
  IS_PROT_STORE=1
fi

if [ -z "$URL_SCHEME" ] || { [ "$URL_SCHEME" != "https" ] && [ "$URL_SCHEME" != "http" ]; } || [ "$IS_PROT_STORE" -eq 1 ]; then
  compute_final_grade 0 0 1 "$IS_PROT_STORE" 0 0 0 0 0
  if [ "$OUTPUT_JSON" -eq 1 ]; then
    printf '{"specVersion":"%s","url":"%s","origin":"%s","scheme":"%s","notApplicable":true,"browserProtected":%s,"grade":"%s","verdict":"%s","quantumReady":false,"baseScore":0,"extraCreditPoints":0,"totalScore":0}\n' \
      "$SPEC_VERSION" "$(json_escape "$TARGET_URL")" "$(json_escape "$URL_ORIGIN")" "$(json_escape "$URL_SCHEME")" \
      "$([ "$IS_PROT_STORE" -eq 1 ] && printf 'true' || printf 'false')" \
      "$FINAL_GRADE" "$(json_escape "$FINAL_VERDICT")"
    exit 0
  fi

  printf 'Quantum Readiness Report: %s\n' "$TARGET_URL"
  printf '========================================================================\n'
  printf 'Grade:             %s\n' "$FINAL_GRADE"
  printf 'Verdict:           %s\n' "$FINAL_VERDICT"
  printf '\nGrading Rubric:    %s\n' "$REF_GRADING_SPEC"
  exit 0
fi

# 3. Handle Cleartext HTTP (Spec Section 2.2 & 4.1)
if [ "$URL_SCHEME" = "http" ]; then
  grade_key_exchange "" "" ""
  grade_protocol "HTTP (Unencrypted)"
  grade_cipher "" ""
  compute_final_grade 0 0 0 0 1 0 0 0 0

  if [ "$OUTPUT_JSON" -eq 1 ]; then
    printf '{"specVersion":"%s","url":"%s","origin":"%s","scheme":"http","notApplicable":false,"grade":"F","verdict":"%s","quantumReady":false,"baseScore":0,"extraCreditPoints":0,"totalScore":0,"components":{"keyExchange":{"points":0,"maxPoints":55},"protocol":{"points":0,"maxPoints":20},"cipher":{"points":0,"maxPoints":15},"certificate":{"points":0,"maxPoints":10}}}\n' \
      "$SPEC_VERSION" "$(json_escape "$TARGET_URL")" "$(json_escape "$URL_ORIGIN")" "$(json_escape "$FINAL_VERDICT")"
    exit 0
  fi

  printf 'Quantum Readiness Report: %s\n' "$TARGET_URL"
  printf '========================================================================\n'
  printf 'Grade:             F (0/100 -- Base 0/100, Extra Credit +0)\n'
  printf 'Verdict:           %s\n' "$FINAL_VERDICT"
  printf 'Effective Origin:  %s\n' "$URL_ORIGIN"
  printf '\nScore Breakdown\n'
  printf -- '------------------------------------------------------------------------\n'
  printf 'Key Exchange:       0/55  None\n'
  printf 'Protocol:           0/20  HTTP (Unencrypted)\n'
  printf 'Symmetric Cipher:   0/15  None\n'
  printf 'Certificate Chain:  0/10  No TLS certificate\n'
  printf 'Extra Credit:        +0   None earned\n'
  printf '\nNext Steps\n'
  printf -- '------------------------------------------------------------------------\n'
  printf -- '- Enable HTTPS + PQC -- Serve over TLS 1.3 with X25519MLKEM768 hybrid key exchange.\n'
  printf '  %s\n' "$REF_PQC_SERVER_GUIDE"
  printf '\nGrading Rubric:    %s\n' "$REF_GRADING_SPEC"
  exit 0
fi

# 4. Perform Live HTTPS / QUIC Handshake via PQC-Ready curl
TMPDIR_WORK=$(mktemp -d "${TMPDIR:-/tmp}/quantum_grade.XXXXXX")
cleanup() {
  rm -rf "$TMPDIR_WORK"
}
trap cleanup EXIT INT TERM
trap 'cleanup; exit 0' PIPE

STDOUT_FILE="${TMPDIR_WORK}/curl_out.txt"
STDERR_FILE="${TMPDIR_WORK}/curl_err.txt"
CERT_DIR="${TMPDIR_WORK}/certs"
mkdir -p "$CERT_DIR"

EXTRA_CURL_ARGS=()
case "$TLS_PROTO_MODE" in
  tls13-only) EXTRA_CURL_ARGS+=(--tlsv1.3) ;;
  tls12-only) EXTRA_CURL_ARGS+=(--tlsv1.2 --tls-max 1.2) ;;
  *)          EXTRA_CURL_ARGS+=(--tlsv1.2) ;;
esac

case "$HTTP_ALPN_MODE" in
  http3)   EXTRA_CURL_ARGS+=(--http3) ;;
  http1.1) EXTRA_CURL_ARGS+=(--http1.1) ;;
esac

WRITE_FMT='%{certs}
__QRC_META_START__
url_effective=%{url_effective}
scheme=%{scheme}
http_version=%{http_version}
ssl_verify_result=%{ssl_verify_result}
'

VERIFY_FAILED=0
VERIFY_ERR_MSG=""
CURL_RC=0

"$RESOLVED_CURL" -sS -v -L --max-redirs 5 \
  --connect-timeout "$TIMEOUT_SEC" \
  --max-time "$((TIMEOUT_SEC * 2))" \
  --curves "$ACTIVE_CURVES" \
  --tls13-ciphers "$ACTIVE_TLS13_CIPHERS" \
  --ciphers "$ACTIVE_TLS12_CIPHERS" \
  "${EXTRA_CURL_ARGS[@]}" \
  -o /dev/null \
  -w "$WRITE_FMT" \
  "$TARGET_URL" >"$STDOUT_FILE" 2>"$STDERR_FILE" || CURL_RC=$?

# Runtime guard: exit code 59 means curl rejected --curves or --ciphers
if [ "$CURL_RC" -eq 59 ] || grep -Eqi 'failed setting (curves|cipher)' "$STDERR_FILE"; then
  if [ "$USER_CUSTOM_CRYPTO" -eq 1 ]; then
    ERR_SUMMARY=$(tail -n 3 "$STDERR_FILE" | tr '\r' ' ' | sed 's/^[[:space:]]*//')
    printf 'ERROR: curl rejected the requested cipher or curve configuration (exit code %d).\n' "$CURL_RC" >&2
    if [ -n "$ERR_SUMMARY" ]; then printf 'Details: %s\n' "$ERR_SUMMARY" >&2; fi
    exit 1
  fi
  fail_non_pqc_curl "$RESOLVED_CURL" "$RESOLVED_CURL_VERSION" \
    "curl rejected PQC curves list (--curves ${ACTIVE_CURVES}) with exit code ${CURL_RC}."
fi

# Exit code 60 means peer X.509 certificate verification failed (expired, self-signed, untrusted root, mismatch).
# Re-fetch metadata with -k solely to inspect the handshake & broken certificate while forcing Pillar 4 = 0/10 (Hard F).
if [ "$CURL_RC" -eq 60 ]; then
  VERIFY_FAILED=1
  VERIFY_ERR_MSG=$(grep -Ei 'SSL certificate problem:|certificate verify failed' "$STDERR_FILE" | tail -n 1 | sed 's/^\*[[:space:]]*//;s/^curl: (60)[[:space:]]*//')
  CURL_RC=0
  "$RESOLVED_CURL" -sS -v -k -L --max-redirs 5 \
    --connect-timeout "$TIMEOUT_SEC" \
    --max-time "$((TIMEOUT_SEC * 2))" \
    --curves "$ACTIVE_CURVES" \
    --tls13-ciphers "$ACTIVE_TLS13_CIPHERS" \
    --ciphers "$ACTIVE_TLS12_CIPHERS" \
    "${EXTRA_CURL_ARGS[@]}" \
    -o /dev/null \
    -w "$WRITE_FMT" \
    "$TARGET_URL" >"$STDOUT_FILE" 2>"$STDERR_FILE" || CURL_RC=$?
fi

if [ "$CURL_RC" -ne 0 ]; then
  ERR_SUMMARY=$(tail -n 3 "$STDERR_FILE" | tr '\r' ' ' | sed 's/^[[:space:]]*//')
  printf 'ERROR: curl failed to connect to %s (curl exit code %d).\n' "$TARGET_URL" "$CURL_RC" >&2
  if [ -n "$ERR_SUMMARY" ]; then
    printf 'Details: %s\n' "$ERR_SUMMARY" >&2
  fi
  exit 1
fi

# Extract write-out metadata
META_BLOCK=$(awk '/^__QRC_META_START__$/{flag=1; next} flag{print}' "$STDOUT_FILE")
EFFECTIVE_URL=$(printf '%s\n' "$META_BLOCK" | sed -n 's/^url_effective=//p' | head -n 1)
EFFECTIVE_SCHEME=$(printf '%s\n' "$META_BLOCK" | sed -n 's/^scheme=//p' | head -n 1 | tr '[:upper:]' '[:lower:]')
HTTP_VER=$(printf '%s\n' "$META_BLOCK" | sed -n 's/^http_version=//p' | head -n 1)
SSL_VERIFY_RES=$(printf '%s\n' "$META_BLOCK" | sed -n 's/^ssl_verify_result=//p' | head -n 1)

EFFECTIVE_URL="${EFFECTIVE_URL:-$TARGET_URL}"
parse_url "$EFFECTIVE_URL" || true

if [ -n "$SSL_VERIFY_RES" ] && [ "$SSL_VERIFY_RES" != "0" ] && [ "$VERIFY_FAILED" -eq 0 ]; then
  VERIFY_FAILED=1
  VERIFY_ERR_MSG="ssl_verify_result=${SSL_VERIFY_RES}"
fi

# If an HTTPS URL redirected to cleartext HTTP, grade final effective URL as unencrypted HTTP (Hard F)
if [ "$EFFECTIVE_SCHEME" = "http" ] || [ "$URL_SCHEME" = "http" ]; then
  compute_final_grade 0 0 0 0 1 0 0 0 0
  if [ "$OUTPUT_JSON" -eq 1 ]; then
    printf '{"specVersion":"%s","url":"%s","origin":"%s","scheme":"http","notApplicable":false,"grade":"F","verdict":"%s","quantumReady":false,"baseScore":0,"extraCreditPoints":0,"totalScore":0}\n' \
      "$SPEC_VERSION" "$(json_escape "$EFFECTIVE_URL")" "$(json_escape "$URL_ORIGIN")" "$(json_escape "$FINAL_VERDICT")"
    exit 0
  fi
  printf 'Quantum Readiness Report: %s\n' "$TARGET_URL"
  printf '========================================================================\n'
  printf 'Grade:             F (0/100 -- Base 0/100, Extra Credit +0)\n'
  printf 'Verdict:           %s (redirected to %s)\n' "$FINAL_VERDICT" "$EFFECTIVE_URL"
  printf '\nGrading Rubric:    %s\n' "$REF_GRADING_SPEC"
  exit 0
fi

# Extract last "* SSL connection using ..." handshake line from curl -v stderr
# Format in OpenSSL/BoringSSL/AWS-LC libcurl:
#   * SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / id-ecPublicKey
SSL_LINE=$(grep -E '^\* SSL connection using ' "$STDERR_FILE" | tail -n 1 | tr -d '\r' || true)
FALLBACK_ISSUER=$(grep -E '^\*[[:space:]]+issuer:' "$STDERR_FILE" | tail -n 1 | sed 's/^\*[[:space:]]*issuer:[[:space:]]*//' | tr -d '\r' || true)

RAW_PROTO=""
RAW_CIPHER=""
RAW_MAC=""
RAW_GROUP=""
RAW_KEX=""

if [ -n "$SSL_LINE" ]; then
  AFTER_USING="${SSL_LINE#*SSL connection using }"
  RAW_PROTO=$(printf '%s' "$AFTER_USING" | awk -F' / ' '{print $1}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  RAW_CIPHER=$(printf '%s' "$AFTER_USING" | awk -F' / ' '{print $2}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
  RAW_GROUP=$(printf '%s' "$AFTER_USING" | awk -F' / ' '{print $3}' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
fi

if [ "$RAW_GROUP" = "[blank]" ] || [ "$RAW_GROUP" = "UNDEF" ] || [ "$RAW_GROUP" = "(nil)" ]; then
  RAW_GROUP=""
fi

if [ "$HTTP_VER" = "3" ]; then
  RAW_PROTO="QUIC"
fi

# Derive TLS 1.2 key-exchange family from cipher suite name when needed (e.g., ECDHE-RSA-AES128-GCM-SHA256 vs AES128-SHA)
UPPER_CIPH=$(to_upper "$RAW_CIPHER")
if printf '%s' "$UPPER_CIPH" | grep -q '^ECDHE[-_]ECDSA'; then
  RAW_KEX="ECDHE_ECDSA"
elif printf '%s' "$UPPER_CIPH" | grep -q '^ECDHE[-_]RSA'; then
  RAW_KEX="ECDHE_RSA"
elif printf '%s' "$UPPER_CIPH" | grep -q '^ECDHE'; then
  RAW_KEX="ECDHE"
elif printf '%s' "$UPPER_CIPH" | grep -Eq '^(DHE|EDH)[-_]RSA'; then
  RAW_KEX="DHE_RSA"
elif [ -z "$RAW_GROUP" ] && ! printf '%s' "$UPPER_CIPH" | grep -q '^TLS_'; then
  # TLS 1.2 cipher without ECDHE/DHE prefix and without ephemeral group = Static RSA
  RAW_KEX="RSA"
fi

# Split PEM certificates from %{certs} into $CERT_DIR/cert_0.pem .. cert_{N-1}.pem
CERT_COUNT=$(awk -v dir="$CERT_DIR" '
  /^__QRC_META_START__$/ { exit }
  /-----BEGIN CERTIFICATE-----/ {
    in_cert = 1
    file = sprintf("%s/cert_%d.pem", dir, idx)
  }
  in_cert {
    print > file
  }
  /-----END CERTIFICATE-----/ {
    if (in_cert) {
      close(file)
      in_cert = 0
      idx++
    }
  }
  END { printf "%d", idx + 0 }
' "$STDOUT_FILE")

# 5. Evaluate All Four Pillars (GRADING_SPEC.md Section 2)
grade_key_exchange "$RAW_GROUP" "$RAW_KEX" "$RAW_PROTO"
grade_protocol "$RAW_PROTO"
grade_cipher "$RAW_CIPHER" "$RAW_MAC"
grade_certificate_chain "$CERT_DIR" "$CERT_COUNT" "$VERIFY_FAILED" "$VERIFY_ERR_MSG" "$FALLBACK_ISSUER"

# 6. Base Score, Classical Cap, Extra Credit Gate, and Final Letter Grade (GRADING_SPEC.md Sections 1, 3, 4)
RAW_BASE_SUM=$((KEX_POINTS + PROTO_POINTS + CIPHER_POINTS + CERT_POINTS))
BASE_SCORE="$RAW_BASE_SUM"
CLASSICAL_CAP_APPLIED=0
if [ "$KEX_QUANTUM_READY" -eq 0 ] && [ "$BASE_SCORE" -gt 63 ]; then
  BASE_SCORE=63
  CLASSICAL_CAP_APPLIED=1
fi

EC_ELIGIBLE=0
if [ "$KEX_QUANTUM_READY" -eq 1 ] && [ "$PROTO_IS_OBSOLETE" -eq 0 ] && [ "$CIPHER_POINTS" -gt 0 ] && [ "$CERT_IS_BROKEN" -eq 0 ]; then
  EC_ELIGIBLE=1
fi

EC_CAT5_AWARDED=0
EC_CIPH256_AWARDED=0
EC_PQCERT_AWARDED=0
EC_POINTS=0

if [ "$EC_ELIGIBLE" -eq 1 ]; then
  if [ "$KEX_IS_CAT5" -eq 1 ]; then EC_CAT5_AWARDED=10; EC_POINTS=$((EC_POINTS + 10)); fi
  if [ "$CIPHER_IS_256_STRONG" -eq 1 ]; then EC_CIPH256_AWARDED=5; EC_POINTS=$((EC_POINTS + 5)); fi
  if [ "$CERT_IS_PQ" -eq 1 ]; then EC_PQCERT_AWARDED=10; EC_POINTS=$((EC_POINTS + 10)); fi
fi

TOTAL_SCORE=$((BASE_SCORE + EC_POINTS))

compute_final_grade "$BASE_SCORE" "$EC_POINTS" 0 0 0 "$PROTO_IS_OBSOLETE" "$CERT_IS_BROKEN" "$KEX_QUANTUM_READY" "$CERT_HAS_P256_CA"

# 7. Machine-Readable JSON Mode (--json)
if [ "$OUTPUT_JSON" -eq 1 ]; then
  printf '{"specVersion":"%s","clientProfile":"%s","url":"%s","origin":"%s","hostname":"%s","scheme":"%s","notApplicable":false,"grade":"%s","verdict":"%s","quantumReady":%s,"baseScore":%d,"extraCreditPoints":%d,"totalScore":%d,"maxBaseScore":100,"maxExtraCredit":25,"components":{"keyExchange":{"displayName":"%s","points":%d,"maxPoints":55,"quantumReady":%s,"isCategory5Kem":%s},"protocol":{"displayName":"%s","points":%d,"maxPoints":20,"isModernTls13":%s,"isObsolete":%s},"cipher":{"displayName":"%s","points":%d,"maxPoints":15,"keyBits":%d,"isAead":%s,"is256BitStrong":%s},"certificate":{"statusLabel":"%s","keySummary":"%s","points":%d,"maxPoints":10,"isPostQuantumCert":%s,"hasP256CaInChain":%s,"hasRsa2048CaInChain":%s,"hasTransitionalKeySize":%s,"isBrokenSecurity":%s}}}\n' \
    "$SPEC_VERSION" \
    "$(json_escape "$CLIENT_PROFILE_SUMMARY")" \
    "$(json_escape "$EFFECTIVE_URL")" \
    "$(json_escape "$URL_ORIGIN")" \
    "$(json_escape "$URL_HOSTNAME")" \
    "$(json_escape "$URL_SCHEME")" \
    "$FINAL_GRADE" \
    "$(json_escape "$FINAL_VERDICT")" \
    "$([ "$FINAL_QUANTUM_READY" -eq 1 ] && printf 'true' || printf 'false')" \
    "$BASE_SCORE" "$EC_POINTS" "$TOTAL_SCORE" \
    "$(json_escape "$KEX_DISPLAY")" "$KEX_POINTS" \
    "$([ "$KEX_QUANTUM_READY" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$KEX_IS_CAT5" -eq 1 ] && printf 'true' || printf 'false')" \
    "$(json_escape "$PROTO_DISPLAY")" "$PROTO_POINTS" \
    "$([ "$PROTO_IS_TLS13" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$PROTO_IS_OBSOLETE" -eq 1 ] && printf 'true' || printf 'false')" \
    "$(json_escape "$CIPHER_DISPLAY")" "$CIPHER_POINTS" "$CIPHER_BITS" \
    "$([ "$CIPHER_IS_AEAD" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$CIPHER_IS_256_STRONG" -eq 1 ] && printf 'true' || printf 'false')" \
    "$(json_escape "$CERT_STATUS_LABEL")" "$(json_escape "$CERT_LEAF_SUMMARY")" "$CERT_POINTS" \
    "$([ "$CERT_IS_PQ" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$CERT_HAS_P256_CA" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$CERT_HAS_RSA2048_CA" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$CERT_TRANSITIONAL_LEAF" -eq 1 ] && printf 'true' || printf 'false')" \
    "$([ "$CERT_IS_BROKEN" -eq 1 ] && printf 'true' || printf 'false')"
  exit 0
fi

# 8. Concise Plain-Text Grading Report (Strictly ASCII -- No ANSI, No Emoji)
HTTP_LABEL=""
case "$HTTP_VER" in
  3) HTTP_LABEL=" (HTTP/3)" ;;
  2) HTTP_LABEL=" (HTTP/2)" ;;
  1.1|1.0) HTTP_LABEL=" (HTTP/${HTTP_VER})" ;;
esac

CIPHER_MODE_LABEL="AEAD"
if [ "$CIPHER_IS_AEAD" -eq 0 ]; then
  CIPHER_MODE_LABEL="non-AEAD"
fi

CERT_HEADLINE="${CERT_STATUS_LABEL}"
if [ -n "$CERT_LEAF_SUBJ" ]; then
  CERT_HEADLINE="${CERT_LEAF_SUBJ} (${CERT_LEAF_SUMMARY})"
fi

printf 'Quantum Readiness Report: %s\n' "$RAW_INPUT_URL"
printf '========================================================================\n'
printf 'Grade:             %s (%d/100 -- Base %d/100, Extra Credit +%d)\n' "$FINAL_GRADE" "$TOTAL_SCORE" "$BASE_SCORE" "$EC_POINTS"
printf 'Verdict:           %s\n' "$FINAL_VERDICT"
printf 'Client Profile:    %s\n' "$CLIENT_PROFILE_SUMMARY"
if [ "$EFFECTIVE_URL" != "$RAW_INPUT_URL" ]; then
  printf 'Effective URL:     %s\n' "$EFFECTIVE_URL"
else
  printf 'Effective Origin:  %s\n' "$URL_ORIGIN"
fi

printf '\nScore Breakdown\n'
printf -- '------------------------------------------------------------------------\n'
printf 'Key Exchange:      %2d/55  %s (%s)\n' "$KEX_POINTS" "$KEX_DISPLAY" "$KEX_SUMMARY"
printf 'Protocol:          %2d/20  %s%s\n' "$PROTO_POINTS" "$PROTO_DISPLAY" "$HTTP_LABEL"
printf 'Symmetric Cipher:  %2d/15  %s (%d-bit %s)\n' "$CIPHER_POINTS" "$CIPHER_DISPLAY" "$CIPHER_BITS" "$CIPHER_MODE_LABEL"
printf 'Certificate Chain: %2d/10  %s\n' "$CERT_POINTS" "$CERT_HEADLINE"
if [ -n "$CERT_DEDUCTION_LINES" ]; then
  printf '%s\n' "$CERT_DEDUCTION_LINES"
fi
if [ "$CLASSICAL_CAP_APPLIED" -eq 1 ]; then
  printf 'Base Cap:                 Capped at 63/100 (non-PQC key exchange)\n'
fi

if [ "$EC_POINTS" -eq 0 ]; then
  printf 'Extra Credit:        +0   None earned\n'
else
  EC_FIRST=1
  emit_ec_line() {
    local pts_str="+${1}"
    if [ "$EC_FIRST" -eq 1 ]; then
      printf 'Extra Credit:      %4s   %s\n' "$pts_str" "$2"
      EC_FIRST=0
    else
      printf '                   %4s   %s\n' "$pts_str" "$2"
    fi
  }
  if [ "$EC_CAT5_AWARDED" -gt 0 ]; then
    emit_ec_line 10 "Category 5 KEM (${KEX_DISPLAY})"
  fi
  if [ "$EC_CIPH256_AWARDED" -gt 0 ]; then
    emit_ec_line 5 "AES-256 Grover-Resistant Cipher (${CIPHER_DISPLAY})"
  fi
  if [ "$EC_PQCERT_AWARDED" -gt 0 ]; then
    emit_ec_line 10 "Post-Quantum Server Certificate (${CERT_LEAF_SIG:-$CERT_LEAF_SUMMARY})"
  fi
fi

if [ -n "$CERT_CHAIN_LINES" ]; then
  printf '\nCertificate Chain\n'
  printf -- '------------------------------------------------------------------------\n'
  printf '%s\n' "$CERT_CHAIN_LINES"
fi

printf '\nNext Steps\n'
printf -- '------------------------------------------------------------------------\n'
REC_NUM=0
emit_rec() {
  REC_NUM=$((REC_NUM + 1))
  printf -- '- %s -- %s\n  %s\n' "$1" "$2" "$3"
}

if [ "$CERT_IS_BROKEN" -eq 1 ]; then
  emit_rec "Fix TLS Trust" "Resolve certificate validation, expiration, or weak-signature errors immediately." "$REF_RFC_8446"
fi
if [ "$PROTO_IS_TLS13" -eq 0 ]; then
  emit_rec "Enable TLS 1.3" "Upgrade server transport to TLS 1.3 (required for browser ML-KEM)." "$REF_RFC_8446"
fi
if [ "$KEX_QUANTUM_READY" -eq 0 ]; then
  if [ "$KEX_NARROW_MARGIN" -eq 1 ]; then
    emit_rec "Deploy ML-KEM" "Enable X25519MLKEM768 on your server/CDN to replace 256-bit or legacy classical key exchange." "$REF_PQC_SERVER_GUIDE"
  else
    emit_rec "Deploy ML-KEM" "Enable X25519MLKEM768 hybrid key exchange to stop HNDL recording." "$REF_PQC_SERVER_GUIDE"
  fi
elif [ "$KEX_IS_DRAFT" -eq 1 ]; then
  emit_rec "Finalize ML-KEM" "Update TLS stack from draft Kyber to standardized RFC 10024 X25519MLKEM768." "$REF_RFC_10024"
elif [ "$KEX_TIER" = "pqc-cat1" ]; then
  emit_rec "Raise KEM Tier" "Move from ML-KEM-512 (Cat 1) to X25519MLKEM768 (Cat 3) or ML-KEM-1024." "$REF_FIPS_203"
fi

if [ "$CERT_HAS_P256_CA" -eq 1 ] && [ "$CERT_IS_BROKEN" -eq 0 ]; then
  emit_rec "Urgent: Replace P-256 CA" "Re-issue under a P-384+ or RSA-3072+ CA before Chrome's Mar 15, 2027 distrust." "$REF_CHROME_P256_CA"
elif [ "$CERT_HAS_RSA2048_CA" -eq 1 ] && [ "$CERT_IS_BROKEN" -eq 0 ]; then
  emit_rec "Migrate RSA-2048 CA" "Move to an issuing CA hierarchy using ECDSA P-384+ or RSA-3072+ keys." "$REF_NIST_IR_8547"
fi

if [ "$CERT_TRANSITIONAL_LEAF" -eq 1 ] && [ "$CERT_IS_BROKEN" -eq 0 ]; then
  emit_rec "Upgrade Leaf Key" "Move leaf key (${CERT_LEAF_SUMMARY}) to ECDSA P-384+ or RSA-3072+ on next renewal." "$REF_NIST_SP_800_57"
fi

if [ "$CIPHER_IS_AEAD" -eq 0 ]; then
  emit_rec "Use AEAD Ciphers" "Replace legacy CBC suites with AES-256-GCM or ChaCha20-Poly1305." "$REF_NIST_SP_800_38D"
elif [ "$KEX_QUANTUM_READY" -eq 1 ] && [ "$CIPHER_IS_256_STRONG" -eq 0 ]; then
  emit_rec "Negotiated Cipher" "Session used ${CIPHER_DISPLAY} (client preference); AES-256-GCM requires client (--prefer-aes256) or server override." "$REF_NIST_SP_800_38D"
fi

if [ "$REC_NUM" -eq 0 ]; then
  if [ "$CERT_IS_PQ" -eq 1 ] && [ "$KEX_IS_CAT5" -eq 1 ]; then
    emit_rec "Posture Verified" "Meets Category 5 KEM and post-quantum authentication benchmarks." "$REF_FIPS_204"
  else
    emit_rec "Posture Verified" "ML-KEM protects traffic today; track Merkle Tree Certs for PQC auth next." "$REF_IETF_MTC"
  fi
fi

printf '\nGrading Rubric:    %s\n' "$REF_GRADING_SPEC"
