FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SECURELAB_LOCAL_MODE=1 \
    SECURELAB_DB_PATH=/data/securelab.db

RUN groupadd --gid 10001 securelab \
    && useradd --uid 10001 --gid securelab --create-home --shell /usr/sbin/nologin securelab

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=securelab:securelab securelab ./securelab
COPY --chown=securelab:securelab tests ./tests
COPY --chown=securelab:securelab wsgi.py pytest.ini ./

RUN mkdir -p /data && chown securelab:securelab /data

USER securelab

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3)" || exit 1

CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "--timeout", "60", "wsgi:app"]
