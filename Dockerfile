# Pin the multi-platform official Python image by immutable manifest-list digest.
ARG PYTHON_IMAGE=python:3.11.18-slim-trixie@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf

# Build dependencies and packaging tools stay out of the runtime image.
FROM ${PYTHON_IMAGE} AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY cli.py ./
COPY omni_vapt ./omni_vapt

RUN python -m pip install --upgrade pip "setuptools>=84.1.0" "wheel>=0.46.2" "jaraco.context>=6.1.0" \
    && python -m pip wheel --no-deps --no-build-isolation --wheel-dir /wheels .

# Runtime image contains only application/runtime dependencies, not packaging
# tools, compilers, test tooling, or editable-install metadata.
FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/home/omniscan

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends nmap \
    && if dpkg-query -W -f='${db:Status-Status}' python3-setuptools 2>/dev/null | grep -qx installed; then apt-get purge -y python3-setuptools; fi \
    && rm -rf /var/lib/apt/lists/* \
    && find /usr/local/lib/python3.11/site-packages -type d \
       \( -name setuptools -o -name 'setuptools-*.dist-info' -o -name 'setuptools-*.egg-info' \) -prune -exec rm -rf {} + \
    && groupadd --gid 10001 omniscan \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/omniscan --shell /usr/sbin/nologin omniscan \
    && mkdir -p /app \
    && chown -R 10001:10001 /app /home/omniscan

WORKDIR /app
COPY requirements.txt ./
COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir -r requirements.txt /wheels/*.whl \
    && rm -rf /wheels \
    && python -c 'import importlib.util; assert importlib.util.find_spec("setuptools") is None' \
    && chown -R 10001:10001 /app

USER 10001:10001
ENTRYPOINT ["omni-vapt"]
CMD ["--help"]

# Experimental smaller variant: remove documentation payloads only. Keep the
# Debian runtime, Python ABI, Nmap, shared libraries, and non-root user intact.
# CI verifies CLI and Nmap compatibility before this target is considered.
FROM runtime AS runtime-minimal
USER root
RUN rm -rf /usr/share/doc /usr/share/man /usr/share/info
USER 10001:10001
