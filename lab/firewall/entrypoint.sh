#!/bin/bash
set -euo pipefail

iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# SSH rate limit, the same rule as "ufw limit 22/tcp": a source that opens 6 or more
# connections within 30 seconds is dropped and logged; earlier connections are accepted.
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --name ssh --set
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
    -m recent --name ssh --update --seconds 30 --hitcount 6 \
    -m limit --limit 30/min --limit-burst 30 \
    -j NFLOG --nflog-prefix "action=DROP" --nflog-group 0
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
    -m recent --name ssh --update --seconds 30 --hitcount 6 -j DROP
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW \
    -m limit --limit 6/min --limit-burst 5 \
    -j NFLOG --nflog-prefix "action=ALLOW" --nflog-group 0
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -j ACCEPT
iptables -A INPUT -m limit --limit 30/min --limit-burst 30 \
    -j NFLOG --nflog-prefix "action=DROP" --nflog-group 0

touch /var/log/vigil-firewall.log
/usr/sbin/ulogd -c /etc/ulogd.conf &
exec /usr/sbin/rsyslogd -n
