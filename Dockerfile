# vCenter Change Audit
# Build:  docker build -t vcenter-change-audit:1.0.0 .
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    CONFIG_FILE=/config/config.yaml \
    DATA_DIR=/data \
    BRANDING_DIR=/branding \
    TZ=America/Los_Angeles

# Optional: your corporate / internal CA so vCenter + SMTP TLS verify.
# Drop *.crt files into ./certs before building (folder may be empty).
COPY certs/ /usr/local/share/ca-certificates/
RUN export DEBIAN_FRONTEND=noninteractive \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl tzdata fonts-dejavu-core libxml2 libxmlsec1 libxmlsec1-openssl \
 && update-ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
# SAML (python3-saml) needs lxml and xmlsec built against the same libxml2. Prebuilt wheels are tried first;
# if they don't match, both are rebuilt from source against the system libraries.
RUN pip install -r requirements.txt \
 && (python -c "import lxml.etree, xmlsec" 2>/dev/null || ( \
      apt-get update && apt-get install -y --no-install-recommends gcc pkg-config libxml2-dev libxmlsec1-dev libxslt1-dev \
      && pip install --force-reinstall --no-binary lxml,xmlsec "lxml==6.1.3" "xmlsec==1.3.18" \
      && apt-get purge -y gcc pkg-config libxml2-dev libxmlsec1-dev libxslt1-dev && apt-get autoremove -y \
      && rm -rf /var/lib/apt/lists/* )) \
 && python -c "import lxml.etree, xmlsec; from onelogin.saml2.utils import OneLogin_Saml2_Utils; print('SAML libraries OK')"

COPY app/ ./app/
# config.yaml is optional: everything can be configured in the app (Settings). An example is kept for reference.
COPY config/config.example.yaml /config/config.example.yaml

RUN useradd --system --uid 10001 --home /app vcaudit \
 && mkdir -p /data /branding \
 && chown -R vcaudit:vcaudit /data /branding
USER vcaudit

# Python's ssl module uses the OpenSSL bundle; point it at the system store (includes ./certs)
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt

EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

# Single worker on purpose: the scheduler runs inside the web process.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "*"]
