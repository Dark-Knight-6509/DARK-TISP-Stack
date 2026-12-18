# DARK-TISP TAXII 2.1 image
#  - "taxii"      : OASIS medallion TAXII 2.1 server served by gunicorn
#  - "taxii-sync" : DARK-TISP MISP -> TAXII publisher (darktisp.taxii_sync, mounted read-only)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN pip install "medallion==3.0.0" "gunicorn==22.0.0" "requests>=2.31,<3" \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin taxii

COPY taxii-healthcheck.py /usr/local/bin/taxii-healthcheck.py

USER taxii
WORKDIR /tmp
EXPOSE 5000
