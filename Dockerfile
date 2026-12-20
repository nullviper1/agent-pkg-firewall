FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
WORKDIR /build
COPY requirements.txt .
RUN python -m pip wheel --wheel-dir=/wheels --only-binary=:all: --require-hashes -r requirements.txt
COPY pyproject.toml README.md LICENSE ./
COPY pkgwall/ ./pkgwall/
RUN python -m pip wheel --no-deps --wheel-dir=/wheels .

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_DB=/state/app.db
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels python -m pip install --no-index --no-cache-dir --find-links=/wheels "agent-pkg-firewall==0.1.0" && mkdir /state && chown 10001:10001 /state && chmod 700 /state
WORKDIR /srv
USER 10001:10001
HEALTHCHECK --interval=6s --timeout=5s --start-period=8s --retries=6 CMD ["python","-c","import http.client;c=http.client.HTTPConnection('127.0.0.1',8789,timeout=4);c.request('GET','/healthz');exit(c.getresponse().status!=200)"]
CMD ["uvicorn","pkgwall.service:factory","--factory","--host","0.0.0.0","--port","8789","--limit-concurrency","12","--no-access-log","--no-proxy-headers"]
