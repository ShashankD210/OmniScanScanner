# Build dependencies and packaging tools stay out of the runtime image.
FROM python:3.11-slim-bookworm AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY cli.py ./
COPY omni_vapt ./omni_vapt

RUN python -m pip install --upgrade pip "setuptools>=84.1.0" "wheel>=0.46.2" "jaraco.context>=6.1.0" \
    && python -m pip wheel --no-deps --no-build-isolation --wheel-dir /wheels .

# Runtime image contains only application/runtime dependencies, not setuptools,
# compilers, test tooling, or editable-install metadata.
FROM python:3.11-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap \
    && if dpkg-query -W -f='${db:Status-Status}' python3-setuptools 2>/dev/null | grep -qx installed; then apt-get purge -y python3-setuptools; fi \
    && rm -rf /var/lib/apt/lists/* \
    && find /usr/local/lib/python3.11/site-packages -type d \
       \( -name setuptools -o -name 'setuptools-*.dist-info' -o -name 'setuptools-*.egg-info' \) -prune -exec rm -rf {} +

WORKDIR /app
COPY requirements.txt ./
COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir -r requirements.txt /wheels/*.whl \
    && rm -rf /wheels \
    && python -c 'import importlib.util; assert importlib.util.find_spec("setuptools") is None'

ENTRYPOINT ["omni-vapt"]
CMD ["--help"]
