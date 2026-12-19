#!/usr/bin/env bash
set -u

DAYS="${1:-30}"
SECONDS_LIMIT=$((DAYS * 86400))

CERT_DIRS=(
    root-ca/certs root-ca/newcerts
    issuing-ca/certs issuing-ca/newcerts
    server/certs client/certs client02/certs
    report-signer/certs
    lab/ex4-test-ca/certs
    lab/ex4-mainca-integration-test/certs
)

WARNING=0
CRITICAL=0
CHECKED=0

echo "Certificate Expiry Audit"
echo "Warning threshold: $DAYS days"
echo "================================"

for dir in "${CERT_DIRS[@]}"; do
    [ -d "$dir" ] || continue

    while IFS= read -r -d '' cert; do
        if ! openssl x509 -in "$cert" -noout >/dev/null 2>&1; then
            continue
        fi

        CHECKED=$((CHECKED + 1))
        SUBJECT=$(openssl x509 -in "$cert" -noout -subject -nameopt RFC2253)
        EXPIRY=$(openssl x509 -in "$cert" -noout -enddate | cut -d= -f2)

        if ! openssl x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1; then
            echo "[CRITICAL] EXPIRED: $cert"
            echo "           $EXPIRY"
            CRITICAL=$((CRITICAL + 1))
        elif ! openssl x509 -in "$cert" -noout -checkend "$SECONDS_LIMIT" >/dev/null 2>&1; then
            echo "[WARNING] Expires within $DAYS days: $cert"
            echo "          $EXPIRY"
            WARNING=$((WARNING + 1))
        else
            echo "[OK] $cert"
        fi
    done < <(find "$dir" -maxdepth 1 -type f -name '*.pem' -print0)
done

echo "================================"
echo "Certificates checked: $CHECKED"
echo "Warnings: $WARNING"
echo "Expired: $CRITICAL"

if [ "$CRITICAL" -gt 0 ]; then
    exit 2
elif [ "$WARNING" -gt 0 ]; then
    exit 1
else
    echo "All checked certificates are valid beyond the warning threshold."
    exit 0
fi
