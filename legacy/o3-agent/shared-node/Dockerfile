ARG XRAY_IMAGE=ghcr.io/xtls/xray-core:26.10.21
FROM ${XRAY_IMAGE} AS xray
FROM alpine:3.23
RUN apk add --no-cache python3 ca-certificates
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=xray /usr/local/share/xray/ /usr/local/share/xray/
WORKDIR /app
COPY legacy/o3-agent/shared-node/core.py ./
COPY legacy/o3-agent/shared-node/server.py ./
COPY legacy/o3-agent/shared-node/state.py ./
ENV PYTHONDONTWRITEBYTECODE=1
ENV XRAY_LOCATION_ASSET=/usr/local/share/xray
ENTRYPOINT ["python3", "/app/server.py"]
