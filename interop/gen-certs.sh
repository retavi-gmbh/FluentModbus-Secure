#!/usr/bin/env bash
# Generates a shared test PKI for the interop harness:
#   - a root CA
#   - a server certificate (SAN covers both docker service names + localhost)
#   - two client certificates carrying a Modbus role (OID 1.3.6.1.4.1.50316.802.1)
# The same CA/certs are used by both the Go (simonvetter/modbus) and the C# (FluentModbus) side.
set -euo pipefail
cd "$(dirname "$0")"

ROLE_OID="1.3.6.1.4.1.50316.802.1"
DIR="certs"
DAYS=3650

if [ -f "$DIR/ca.cert.pem" ] && [ "${FORCE:-0}" != "1" ]; then
    echo "certs already exist (set FORCE=1 to regenerate)"; exit 0
fi

rm -rf "$DIR"; mkdir -p "$DIR"; cd "$DIR"

# --- root CA ---
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key.pem -out ca.cert.pem \
    -days $DAYS -subj "/CN=FluentModbus Interop Test CA"

# --- server certificate ---
openssl req -newkey rsa:2048 -nodes -keyout server.key.pem -out server.csr -subj "/CN=localhost"
cat > server-ext.cnf <<EOF
[v3]
subjectAltName = DNS:localhost, DNS:go-server, DNS:dotnet-server, DNS:py-server, IP:127.0.0.1
extendedKeyUsage = serverAuth
basicConstraints = CA:FALSE
EOF
openssl x509 -req -in server.csr -CA ca.cert.pem -CAkey ca.key.pem -CAcreateserial \
    -out server.cert.pem -days $DAYS -extfile server-ext.cnf -extensions v3

# --- client certificates with a Modbus role ---
gen_client() {
    local name="$1" role="$2"
    openssl req -newkey rsa:2048 -nodes -keyout "${name}.key.pem" -out "${name}.csr" -subj "/CN=${name}"
    cat > "${name}-ext.cnf" <<EOF
[v3]
extendedKeyUsage = clientAuth
basicConstraints = CA:FALSE
${ROLE_OID} = ASN1:UTF8String:${role}
EOF
    openssl x509 -req -in "${name}.csr" -CA ca.cert.pem -CAkey ca.key.pem -CAcreateserial \
        -out "${name}.cert.pem" -days $DAYS -extfile "${name}-ext.cnf" -extensions v3
}

gen_client client-operator operator
gen_client client-reader   reader

rm -f ./*.csr ./*-ext.cnf ./*.srl
echo "generated certs in $(pwd):"
ls -1 *.pem