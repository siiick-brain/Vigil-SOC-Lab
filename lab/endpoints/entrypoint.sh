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

# Append a config block once, keyed by a marker inside it. Copy, append, then rename,
# so a kill mid-write cannot leave a marker without its closing tags.
append_ossec_block() {
    conf=/var/ossec/etc/ossec.conf
    grep -Fq "$1" "$conf" && return 0
    cp -p "$conf" "$conf.vigil.tmp"
    cat >> "$conf.vigil.tmp"
    mv "$conf.vigil.tmp" "$conf"
}

append_ossec_block 'vigil-fim-ssh' <<'EOF'
<!-- vigil-fim-ssh: realtime file integrity monitoring for SSH keys (T1098.004) -->
<ossec_config>
  <syscheck>
    <directories realtime="yes" check_all="yes">/home/labuser/.ssh</directories>
  </syscheck>
</ossec_config>
EOF

# Cron messages go to their own file so the agent reads crontab changes on both distros.
mkdir -p /etc/rsyslog.d
printf '%s\n' 'cron.* /var/log/vigil-cron.log' > /etc/rsyslog.d/40-vigil-cron.conf
touch /var/log/vigil-cron.log
if id syslog >/dev/null 2>&1; then
    chown syslog /var/log/vigil-cron.log
fi
chmod 0640 /var/log/vigil-cron.log
append_ossec_block 'vigil-cron-log' <<'EOF'
<!-- vigil-cron-log: crontab activity (T1053.003) -->
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/vigil-cron.log</location>
  </localfile>
</ossec_config>
EOF

sed -i '/module(load="imklog"/d' /etc/rsyslog.conf
sed -i 's/SysSock.Use="off"/SysSock.Use="on"/' /etc/rsyslog.conf
/usr/sbin/rsyslogd -n &
rsyslog_pid=$!
# Cron daemon for the cron simulation: cron on Ubuntu, crond on Rocky.
if command -v cron >/dev/null 2>&1; then cron; elif command -v crond >/dev/null 2>&1; then crond; fi
ssh-keygen -A
/usr/sbin/sshd

if [ ! -s /var/ossec/etc/client.keys ]; then
    /var/ossec/bin/agent-auth -m "$WAZUH_MANAGER" \
        -A "$WAZUH_AGENT_NAME" -P "$WAZUH_AGENT_PASSWORD"
fi
unset WAZUH_AGENT_PASSWORD

/var/ossec/bin/wazuh-control start
wait "$rsyslog_pid"
