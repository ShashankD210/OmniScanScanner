FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap gcc \
    && if dpkg-query -W -f='${db:Status-Status}' python3-setuptools 2>/dev/null | grep -qx installed; then apt-get purge -y python3-setuptools; fi \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY cli.py ./
COPY omni_vapt ./omni_vapt
RUN find /usr/local/lib/python3.11/site-packages -maxdepth 1 -type d \
      \( -name setuptools -o -name 'setuptools-*.dist-info' \) -exec rm -rf {} + \
    && python -m pip install --upgrade pip "setuptools>=84.1.0" "wheel>=0.46.2" "jaraco.context>=6.1.0" \
    && python -m pip install -e ".[dev]" \
    && python -c 'import setuptools; assert tuple(map(int, setuptools.__version__.split(".")[:2])) >= (84, 1)'

COPY tests ./tests
ENTRYPOINT ["omni-vapt"]
CMD ["--help"]
