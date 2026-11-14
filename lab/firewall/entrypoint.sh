#!/bin/bash
set -euo pipefail

iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
    -m limit --limit 6/min --limit-burst 5 \
    -j NFLOG --nflog-prefix "action=ALLOW" --nflog-group 0
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -m limit --limit 30/min --limit-burst 30 \
    -j NFLOG --nflog-prefix "action=DROP" --nflog-group 0

touch /var/log/vigil-firewall.log
/usr/sbin/ulogd -c /etc/ulogd.conf &
exec /usr/sbin/rsyslogd -n
