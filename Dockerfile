FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY dwh_guard ./dwh_guard

RUN useradd --create-home --shell /usr/sbin/nologin dwhguard \
    && mkdir -p /app/logs \
    && chown -R dwhguard:dwhguard /app

USER dwhguard

EXPOSE 8765

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health', timeout=3)" || exit 1

ENTRYPOINT ["python", "-m", "dwh_guard.server"]
CMD ["--config", "/etc/dwh-guard/config.yaml", "--transport", "http", "--host", "0.0.0.0", "--port", "8765"]
