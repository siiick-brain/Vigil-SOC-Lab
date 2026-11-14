#!/bin/bash
set -euo pipefail

: "${WAZUH_MANAGER:?WAZUH_MANAGER is required}"
: "${WAZUH_AGENT_NAME:?WAZUH_AGENT_NAME is required}"
: "${WAZUH_AUTH_LOG:?WAZUH_AUTH_LOG is required}"
: "${WAZUH_AGENT_PASSWORD:?WAZUH_AGENT_PASSWORD is required}"
: "${LAB_SSH_PASSWORD:?Set the endpoint SSH password in .env}"

case "$WAZUH_MANAGER" in
    wazuh.manager) ;;
    *)
        printf '%s\n' 'WAZUH_MANAGER must use the internal lab alias wazuh.manager.' >&2
        exit 1
        ;;
esac

if [ "${#LAB_SSH_PASSWORD}" -lt 16 ]; then
    printf '%s\n' 'Endpoint SSH passwords must contain at least 16 characters.' >&2
    exit 1
fi

sed -i 's/MANAGER_IP/wazuh.manager/g' /var/ossec/etc/ossec.conf
if ! grep -Fq '<address>wazuh.manager</address>' /var/ossec/etc/ossec.conf; then
    printf '%s\n' 'Could not configure the internal Wazuh manager address.' >&2
    exit 1
fi

if ! id labuser >/dev/null 2>&1; then
    useradd --create-home --shell /bin/bash labuser
fi
printf 'labuser:%s\n' "$LAB_SSH_PASSWORD" | chpasswd
unset LAB_SSH_PASSWORD
mkdir -p "$(dirname "$WAZUH_AUTH_LOG")"
touch "$WAZUH_AUTH_LOG"
if id syslog >/dev/null 2>&1; then
    chown syslog "$WAZUH_AUTH_LOG"
fi
chmod 0640 "$WAZUH_AUTH_LOG"

if ! grep -Fq "<location>${WAZUH_AUTH_LOG}</location>" /var/ossec/etc/ossec.conf; then
    cat >> /var/ossec/etc/ossec.conf <<EOF
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>${WAZUH_AUTH_LOG}</location>
  </localfile>
</ossec_config>
EOF
fi

sed -i '/module(load="imklog"/d' /etc/rsyslog.conf
sed -i 's/SysSock.Use="off"/SysSock.Use="on"/' /etc/rsyslog.conf
/usr/sbin/rsyslogd -n &
rsyslog_pid=$!
ssh-keygen -A
/usr/sbin/sshd

if [ ! -s /var/ossec/etc/client.keys ]; then
    /var/ossec/bin/agent-auth -m "$WAZUH_MANAGER" \
        -A "$WAZUH_AGENT_NAME" -P "$WAZUH_AGENT_PASSWORD"
fi
unset WAZUH_AGENT_PASSWORD

/var/ossec/bin/wazuh-control start
wait "$rsyslog_pid"
