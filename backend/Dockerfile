FROM python:3.12-slim
WORKDIR /srv
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# ---------------------------------------------------------------------------
# Build-time network options — for TLS-inspected, proxied, or air-gapped nets
# (the normal condition in customer OT environments). Pick ONE of three modes:
#
#  A) Trust a corporate TLS-inspection CA (cleanest for intercepting proxies):
#       drop the proxy's root CA (PEM) at  backend/certs/corp-ca.crt  and build.
#  B) Use an internal PyPI mirror / skip TLS verify for named hosts:
#       --build-arg PIP_INDEX_URL=https://nexus.corp/repository/pypi/simple
#       --build-arg PIP_TRUSTED_HOST="pypi.org files.pythonhosted.org"
#  C) Fully offline wheelhouse (no internet at build at all):
#       run  scripts/build_wheelhouse.sh  first; wheels go to backend/vendor/wheels
#       and the build auto-detects and installs with --no-index.
# ---------------------------------------------------------------------------
ARG PIP_INDEX_URL=""
ARG PIP_TRUSTED_HOST=""

# (A) Optional corporate root CA. The directory always exists (holds a README);
# a *.crt placed there is installed into the system trust store, else this no-ops.
COPY backend/certs/ /usr/local/share/ca-certificates/corp/
RUN if ls /usr/local/share/ca-certificates/corp/*.crt >/dev/null 2>&1; then \
      apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
      update-ca-certificates && rm -rf /var/lib/apt/lists/*; \
      echo "Installed corporate CA(s) into trust store"; \
    fi
ENV REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

COPY backend/requirements.txt .
# (C) Optional offline wheelhouse (directory always exists; empty by default).
COPY backend/vendor/ ./vendor/
RUN set -eux; \
    if [ -d vendor/wheels ] && [ -n "$(ls -A vendor/wheels 2>/dev/null)" ]; then \
      echo "Installing from offline wheelhouse — no network used"; \
      pip install --no-cache-dir --no-index --find-links=vendor/wheels -r requirements.txt; \
    else \
      pip install --no-cache-dir \
        ${PIP_INDEX_URL:+--index-url "$PIP_INDEX_URL"} \
        $(for h in $PIP_TRUSTED_HOST; do printf -- '--trusted-host %s ' "$h"; done) \
        -r requirements.txt; \
    fi

COPY backend/app ./app
COPY backend/nervectl ./nervectl
COPY config /srv/config
COPY frontend /srv/frontend
ENV NERVE_CONFIG_DIR=/srv/config
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
