#!/bin/sh
set -eu

umask 077
mkdir -p /indexer-certs /manager-certs /dashboard-certs

set_volume_permissions() {
    cp /indexer-certs/root-ca.pem /manager-certs/root-ca.pem
    cp /indexer-certs/root-ca.pem /dashboard-certs/root-ca.pem
    chown 1000:1000 /indexer-certs/* /dashboard-certs/*
    chown root:root /manager-certs/*
    chmod 600 \
        /indexer-certs/wazuh.indexer-key.pem /indexer-certs/admin-key.pem \
        /dashboard-certs/wazuh.dashboard-key.pem /manager-certs/filebeat.key
    chmod 644 \
        /indexer-certs/root-ca.pem /indexer-certs/wazuh.indexer.pem \
        /indexer-certs/admin.pem /dashboard-certs/root-ca.pem \
        /dashboard-certs/wazuh.dashboard.pem /manager-certs/root-ca.pem \
        /manager-certs/filebeat.pem
}

if [ "${FORCE_CERTIFICATE_REGENERATION:-0}" != "1" ] \
    && [ -s /indexer-certs/root-ca.pem ] \
    && [ -s /indexer-certs/wazuh.indexer.pem ] \
    && [ -s /manager-certs/filebeat.pem ] \
    && [ -s /dashboard-certs/wazuh.dashboard.pem ]; then
    set_volume_permissions
    printf '%s\n' 'Certificates already exist; service permissions and CA files are synchronized.'
    exit 0
fi

work=$(mktemp -d)
cleanup() {
    rm -f \
        "$work/root-ca-key.pem" "$work/root-ca.srl" "$work/root-ca.pem" \
        "$work/wazuh.indexer-key.pem" "$work/wazuh.indexer.csr" "$work/wazuh.indexer.cnf" "$work/wazuh.indexer.pem" \
        "$work/wazuh.manager-key.pem" "$work/wazuh.manager.csr" "$work/wazuh.manager.cnf" "$work/wazuh.manager.pem" \
        "$work/wazuh.dashboard-key.pem" "$work/wazuh.dashboard.csr" "$work/wazuh.dashboard.cnf" "$work/wazuh.dashboard.pem" \
        "$work/admin-key.pem" "$work/admin.csr" "$work/admin.cnf" "$work/admin.pem"
    rmdir "$work"
}
trap cleanup EXIT
cd "$work"

openssl req -x509 -newkey rsa:4096 -sha256 -nodes -days 3650 \
    -keyout root-ca-key.pem -out root-ca.pem -subj '/CN=Vigil SOC Lab CA'

for node in wazuh.indexer wazuh.manager wazuh.dashboard; do
    extended_key_usage=serverAuth
    if [ "$node" = "wazuh.indexer" ] || [ "$node" = "wazuh.manager" ]; then
        extended_key_usage=serverAuth,clientAuth
    fi
    cat >"${node}.cnf" <<EOF
subjectAltName=DNS:${node},DNS:localhost,IP:127.0.0.1
extendedKeyUsage=${extended_key_usage}
keyUsage=digitalSignature,keyEncipherment
EOF
    openssl req -new -newkey rsa:4096 -sha256 -nodes \
        -keyout "${node}-key.pem" -out "${node}.csr" -subj "/CN=${node}"
    openssl x509 -req -sha256 -days 825 -in "${node}.csr" \
        -CA root-ca.pem -CAkey root-ca-key.pem -CAcreateserial \
        -out "${node}.pem" -extfile "${node}.cnf"
done

cat >admin.cnf <<'EOF'
extendedKeyUsage=clientAuth
keyUsage=digitalSignature,keyEncipherment
EOF
openssl req -new -newkey rsa:4096 -sha256 -nodes \
    -keyout admin-key.pem -out admin.csr -subj '/CN=admin'
openssl x509 -req -sha256 -days 825 -in admin.csr \
    -CA root-ca.pem -CAkey root-ca-key.pem -CAcreateserial \
    -out admin.pem -extfile admin.cnf

cp root-ca.pem /indexer-certs/root-ca.pem
cp wazuh.indexer.pem /indexer-certs/wazuh.indexer.pem
cp wazuh.indexer-key.pem /indexer-certs/wazuh.indexer-key.pem
cp admin.pem /indexer-certs/admin.pem
cp admin-key.pem /indexer-certs/admin-key.pem
cp root-ca.pem /manager-certs/root-ca-manager.pem
cp wazuh.manager.pem /manager-certs/filebeat.pem
cp wazuh.manager-key.pem /manager-certs/filebeat.key
cp root-ca.pem /dashboard-certs/root-ca.pem
cp wazuh.dashboard.pem /dashboard-certs/wazuh.dashboard.pem
cp wazuh.dashboard-key.pem /dashboard-certs/wazuh.dashboard-key.pem
set_volume_permissions

printf '%s\n' 'Generated service-scoped certificates in named Docker volumes. No CA key was persisted.'
