# Runs simulate/ from a container on the internal lab network. The repository is mounted read-only at /repo.
FROM python:3.12.15-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70

RUN pip install --no-cache-dir paramiko==5.0.1 \
    && useradd --create-home --shell /usr/sbin/nologin sim

USER sim
WORKDIR /repo
ENV PYTHONPATH=/repo PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "-m"]
