# Build context must be prepared from the matching shared-node and panel proto sources.
FROM ghcr.io/mehrnet/o3-shared-node@sha256:41e301faff3dad1fee82d6a1257e45984607c43bb4d36ef5a7c397bfc4be6663
RUN apk add --no-cache py3-grpcio py3-protobuf
COPY server.py /app/server.py
COPY sync.py identity.py writer_fence.py projection_digest.py native_usage.py native_usage_replay.py native_reset_audit.py marzyar_backend.py marzyar_http.py marzyar_rest.py marzyar_grpc.py pasarguard_backend.py pasarguard_rest.py pasarguard_http.py pasarguard_grpc.py canary_launch.py pasar_service_pb2.py /native/
COPY xray_api/proto /native/xray_api/proto
ENV PYTHONPATH=/native
RUN python3 -c "import sys; sys.path.insert(0, '/app'); import canary_launch, marzyar_grpc, pasarguard_grpc, pasar_service_pb2"
ENTRYPOINT ["python3", "/native/canary_launch.py"]
