FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852

ARG WAZUH_VERSION=4.14.9

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates cron curl gnupg openssh-server rsyslog sudo \
    && curl --fail --silent --show-error https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --dearmor --output /usr/share/keyrings/wazuh.gpg \
    && printf 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main\n' \
        > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && apt-get install --yes --no-install-recommends "wazuh-agent=${WAZUH_VERSION}-1" \
    && apt-mark hold wazuh-agent \
    && useradd --create-home --shell /bin/bash labuser \
    && install -d -m 0700 -o labuser -g labuser /home/labuser/.ssh \
    && mkdir -p /run/sshd \
    && sed -i 's/^#PasswordAuthentication yes/PasswordAuthentication yes/' /etc/ssh/sshd_config \
    && sed -i 's/^#PermitRootLogin prohibit-password/PermitRootLogin no/' /etc/ssh/sshd_config \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY sudoers-labuser /etc/sudoers.d/labuser
RUN chmod 0440 /etc/sudoers.d/labuser && visudo -cf /etc/sudoers.d/labuser
COPY entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh

HEALTHCHECK --interval=30s --timeout=10s --retries=5 --start-period=90s \
    CMD pgrep sshd >/dev/null && /var/ossec/bin/wazuh-control status | grep -q 'is running'

ENTRYPOINT ["/entrypoint.sh"]
