FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY o3-xui-client-sync /usr/local/bin/o3-xui-client-sync
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/o3-xui-client-sync"]
