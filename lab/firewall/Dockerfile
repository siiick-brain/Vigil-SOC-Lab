FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install --yes --no-install-recommends iptables procps rsyslog ulogd2 \
    && sed -i '/module(load="imklog"/d' /etc/rsyslog.conf \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY ulogd.conf /etc/ulogd.conf
COPY rsyslog.conf /etc/rsyslog.d/20-vigil-firewall.conf
COPY entrypoint.sh /entrypoint.sh

RUN chmod 0755 /entrypoint.sh \
    && mkdir -p /var/log

HEALTHCHECK --interval=30s --timeout=10s --retries=5 --start-period=30s \
    CMD pgrep -x rsyslogd >/dev/null && pgrep -x ulogd >/dev/null && iptables -S INPUT >/dev/null

ENTRYPOINT ["/entrypoint.sh"]
