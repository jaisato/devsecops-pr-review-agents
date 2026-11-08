# Node.js test image (Vitest / Jest from the repository, node:test fallback); c8 for coverage.
FROM node:22-bookworm-slim

RUN npm install -g "c8@12.0.0" && npm cache clean --force \
 && corepack enable \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin sandbox \
 && mkdir -p /work && chown 10001:10001 /work

COPY install.sh run_tests.sh /opt/prreview/
RUN chmod 0755 /opt/prreview/*.sh

ENV npm_config_cache=/work/.cache/npm \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false \
    COREPACK_HOME=/work/.cache/corepack \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0
USER 10001
WORKDIR /work/src
