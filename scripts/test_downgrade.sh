#!/usr/bin/env bash

set -u

HOST="${1:-127.0.0.1}"
PORT="${2:-8443}"

PASS=0
FAIL=0
INCONCLUSIVE=0

probe() {
    NAME="$1"
    shift

    echo
    echo "===== $NAME ====="

    OUTPUT=$(timeout 7 openssl s_client \
        -connect "$HOST:$PORT" \
        -brief "$@" </dev/null 2>&1 || true)

    if echo "$OUTPUT" | grep -qiE \
        'CONNECTION ESTABLISHED|Protocol version: TLS|Ciphersuite: [^\(]'; then
        echo "[FAIL] Connection negotiated."
        echo "$OUTPUT" | grep -iE \
            'CONNECTION ESTABLISHED|Protocol version:|Ciphersuite:'
        FAIL=$((FAIL + 1))

    elif echo "$OUTPUT" | grep -qiE \
        'alert protocol version|alert handshake failure|no shared cipher|unsupported protocol'; then
        echo "[REJECTED] TLS negotiation rejected."
        echo "$OUTPUT" | grep -iE 'alert|no shared cipher|unsupported protocol' | tail -n 2
        PASS=$((PASS + 1))

    else
        echo "[INCONCLUSIVE] Could not establish rejection reason."
        echo "$OUTPUT" | tail -n 3
        INCONCLUSIVE=$((INCONCLUSIVE + 1))
    fi
}

probe "TLS 1.0" -tls1 -cipher 'DEFAULT:@SECLEVEL=0'
probe "TLS 1.1" -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0'
probe "Weak cipher AES128-SHA" -tls1_2 -cipher 'AES128-SHA:@SECLEVEL=0'

echo
echo "========== SUMMARY =========="
echo "Rejected: $PASS"
echo "Negotiated: $FAIL"
echo "Inconclusive: $INCONCLUSIVE"

if [ "$FAIL" -gt 0 ]; then
    exit 1
elif [ "$INCONCLUSIVE" -gt 0 ]; then
    exit 2
else
    exit 0
fi
