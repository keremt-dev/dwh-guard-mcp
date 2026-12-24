# Üretim ve demo imajı. Kurulum örneği: docs/kurulum.md "Container ile kurulum".
FROM python:3.12-slim

# Kurulacak veritabanı sürücüleri (pyproject.toml ek paketleri). Yalnızca gerekeni kurmak için:
#   docker build --build-arg EXTRAS=postgres -t dwh-guard-mcp .
# mssql bu imajda çalışmaz: Microsoft ODBC sürücüsü ayrıca kurulmalı ve lisansı kabul edilmelidir (docs/kurulum.md).
ARG EXTRAS=postgres,trino,oracle

# Göreli denetim kaydı / bulgu defteri yolları config klasörüne (/etc, salt okunur) değil buraya çözülür.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DWH_GUARD_LOG_DIR=/var/log/dwh-guard

COPY pyproject.toml README.md /src/
COPY dwh_guard /src/dwh_guard
RUN pip install --no-cache-dir "/src${EXTRAS:+[$EXTRAS]}" && rm -rf /src

# Sabit uid: bağlanan denetim klasörüne ve sertifika anahtarına yetki verilebilsin.
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin dwhguard \
    && mkdir -p /app /var/log/dwh-guard \
    && chown dwhguard:dwhguard /app /var/log/dwh-guard

WORKDIR /app
USER dwhguard

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-m", "dwh_guard.healthcheck"]

ENTRYPOINT ["python", "-m", "dwh_guard.server"]
CMD ["--config", "/etc/dwh-guard/config.yaml", "--transport", "http", "--host", "0.0.0.0", "--port", "8765"]
