# Python test image: pytest + coverage preinstalled; project deps installed per job into /work/venv.
FROM python:3.15-slim-bookworm

RUN pip install --no-cache-dir "uv==0.13.6" "pytest==9.2.0" "pytest-timeout==2.4.0" "coverage==7.17.2" \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin sandbox \
 && mkdir -p /work && chown 10001:10001 /work

COPY install.sh run_tests.sh pytest.ini /opt/prreview/
RUN chmod 0755 /opt/prreview/*.sh

# The base image exports the (public) CPython release key fingerprint; keep the sandbox env minimal.
ENV GPG_KEY="" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_CACHE_DIR=/work/.cache/uv \
    PIP_CACHE_DIR=/work/.cache/pip \
    PIP_DISABLE_PIP_VERSION_CHECK=1
USER 10001
WORKDIR /work/src
