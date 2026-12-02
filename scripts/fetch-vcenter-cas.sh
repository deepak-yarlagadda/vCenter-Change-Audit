#!/usr/bin/env bash
# Download the root CA certificate(s) of every vCenter listed in config/config.yaml into ./certs
# so the container can verify vCenter TLS certificates (fixes CERTIFICATE_VERIFY_FAILED).
#
# Usage (from the project folder):   bash scripts/fetch-vcenter-cas.sh [path/to/config.yaml]
# Then rebuild:                             docker compose build --no-cache vcenter-change-audit && docker compose up -d
set -uo pipefail
cd "$(dirname "$0")/.."
CFG="${1:-config/config.yaml}"

for tool in curl unzip openssl; do
  command -v "$tool" >/dev/null || { echo "Missing '$tool'. Install it first (RHEL/Rocky: sudo dnf install -y $tool | Ubuntu: sudo apt-get install -y $tool)"; exit 1; }
done
[ -f "$CFG" ] || { echo "Config not found: $CFG"; exit 1; }

# host: values inside the top-level 'vcenters:' section only (ignores smtp host, comments)
HOSTS=$(awk '/^vcenters:/{f=1;next} /^[A-Za-z_]+:/{f=0} f' "$CFG" \
        | grep -v '^[[:space:]]*#' \
        | grep -oE 'host:[[:space:]]*[^,}[:space:]#]+' \
        | awk '{print $2}' | tr -d "\"'" | sort -u)
[ -n "$HOSTS" ] || { echo "No 'host:' entries found under 'vcenters:' in $CFG"; exit 1; }

mkdir -p certs
total=0
for vc in $HOSTS; do
  echo "== $vc"
  tmp=$(mktemp -d)
  if ! curl -skf --max-time 20 -o "$tmp/ca.zip" "https://$vc/certs/download.zip"; then
    echo "   !! could not download https://$vc/certs/download.zip (check DNS / firewall port 443)"
    rm -rf "$tmp"; continue
  fi
  unzip -q -o "$tmp/ca.zip" -d "$tmp" || { echo "   !! not a valid zip"; rm -rf "$tmp"; continue; }
  n=0
  for f in "$tmp"/certs/lin/*.0; do
    [ -e "$f" ] || continue
    # skip code-signing CAs that VCF also ships in the bundle; only TLS trust anchors are needed
    if openssl x509 -in "$f" -noout -text 2>/dev/null | grep -qE "Code Signing"; then continue; fi
    out="certs/${vc}-$(basename "$f" .0).crt"
    if openssl x509 -in "$f" -out "$out" 2>/dev/null; then
      echo "   saved $out  ($(openssl x509 -in "$out" -noout -subject))"
      n=$((n+1))
    fi
  done
  [ "$n" -eq 0 ] && echo "   !! no CA certificates in the zip - this vCenter may use a certificate from a public or corporate CA (see README)"
  total=$((total+n)); rm -rf "$tmp"
done

echo
echo "Saved $total certificate(s) in ./certs"
[ "$total" -gt 0 ] && echo "Next: docker compose build --no-cache vcenter-change-audit && docker compose up -d"
