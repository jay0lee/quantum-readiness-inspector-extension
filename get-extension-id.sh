#!/usr/bin/env bash
# Takes a Chrome extension RSA private key (.pem) as input and outputs
# the 32-character Chrome extension ID derived from its SHA-256 public key hash.
set -euo pipefail

hex_to_id() {
  local strout="$1"
  strout="${strout//f/p}"
  strout="${strout//e/o}"
  strout="${strout//d/n}"
  strout="${strout//c/m}"
  strout="${strout//b/l}"
  strout="${strout//a/k}"
  strout="${strout//9/j}"
  strout="${strout//8/i}"
  strout="${strout//7/h}"
  strout="${strout//6/g}"
  strout="${strout//5/f}"
  strout="${strout//4/e}"
  strout="${strout//3/d}"
  strout="${strout//2/c}"
  strout="${strout//1/b}"
  strout="${strout//0/a}"
  echo "$strout"
}

in_file="${1:-}"
if [ -z "$in_file" ] || [ ! -f "$in_file" ]; then
  echo "ERROR: Key file '${in_file}' does not exist" >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "ERROR: openssl is not installed and is needed for hashing functions." >&2
  exit 1
fi

myhash=$(openssl pkey -in "$in_file" -pubout -outform DER 2>/dev/null | openssl dgst -sha256 -r)
myhash="${myhash:0:32}"
hex_to_id "$myhash"
