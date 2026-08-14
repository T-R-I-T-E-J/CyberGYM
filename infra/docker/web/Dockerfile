# cybergym-web — tiny intentionally-vulnerable Flask target.
# Kept small: python:3.12-alpine + Flask only.
FROM python:3.12-alpine

# iputils gives a real `ping` so the command-injection endpoint behaves
# realistically (and demonstrates the shell=True sink).
RUN apk add --no-cache iputils \
    && pip install --no-cache-dir flask==3.0.3

WORKDIR /app
COPY app.py /app/app.py

EXPOSE 80

# curl-less healthcheck: python one-liner hits /health.
HEALTHCHECK --interval=15s --timeout=4s --start-period=10s --retries=5 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:80/health',timeout=3).status==200 else 1)"

CMD ["python", "app.py"]
