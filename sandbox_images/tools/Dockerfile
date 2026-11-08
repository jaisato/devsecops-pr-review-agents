# Static analysis tools image. Runs with --network none, read-only rootfs, non-root, gVisor.
FROM python:3.12-slim-bookworm

ARG OPENGREP_VERSION=v1.33.1
ARG OPENGREP_SHA256=46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OPENGREP_RULES_REF=main

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir "bandit==1.9.4"

RUN curl -fsSL -o /usr/local/bin/opengrep \
      "https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/opengrep_manylinux_x86" \
 && echo "${OPENGREP_SHA256}  /usr/local/bin/opengrep" | sha256sum -c - \
 && chmod 0755 /usr/local/bin/opengrep

RUN curl -fsSL -o /tmp/gitleaks.tgz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
 && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks \
 && rm /tmp/gitleaks.tgz

# Community rules (LGPL-2.1 + Commons Clause, pre-license-change Semgrep rules) - rule files only.
RUN git clone --depth 1 --branch "${OPENGREP_RULES_REF}" https://github.com/opengrep/opengrep-rules /tmp/rules \
 && mkdir -p /opt/prreview/rules/opengrep \
 && cd /tmp/rules \
 && find python javascript typescript -type f \( -name '*.yaml' -o -name '*.yml' \) ! -name '*.test.*' \
      -exec cp --parents {} /opt/prreview/rules/opengrep/ \; \
 && cp LICENSE /opt/prreview/rules/opengrep/LICENSE \
 && rm -rf /tmp/rules

COPY rules/ /opt/prreview/rules/custom/
COPY static_scan.py gitleaks.toml /opt/prreview/
RUN chmod 0644 /opt/prreview/static_scan.py /opt/prreview/gitleaks.toml \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin sandbox \
 && mkdir -p /work && chown 10001:10001 /work

USER 10001
WORKDIR /work/src
