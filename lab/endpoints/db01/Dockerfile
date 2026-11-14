FROM rockylinux/rockylinux:9.6@sha256:91bbb8eb52ca462611c1f9ce5c4cede4172a31bfe64f336e82f29648694a3cfe

ARG WAZUH_VERSION=4.14.9

RUN rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH \
    && printf '[wazuh]\nname=Wazuh repository\nbaseurl=https://packages.wazuh.com/4.x/yum/\ngpgcheck=1\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\nenabled=1\n' \
        > /etc/yum.repos.d/wazuh.repo \
    && dnf install --assumeyes ca-certificates openssh-server procps-ng rsyslog "wazuh-agent-${WAZUH_VERSION}-1" \
    && dnf clean all \
    && useradd --create-home --shell /bin/bash labuser \
    && mkdir -p /run/sshd \
    && sed -i 's/^#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config

COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

HEALTHCHECK --interval=30s --timeout=10s --retries=5 --start-period=90s \
    CMD pgrep sshd >/dev/null && /var/ossec/bin/wazuh-control status | grep -q 'is running'

ENTRYPOINT ["/entrypoint.sh"]
