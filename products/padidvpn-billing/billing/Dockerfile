FROM python:3.12-slim
RUN pip install --no-cache-dir "psycopg[binary]>=3.2" "psycopg-pool>=3.2" "PyYAML>=6.0" "cryptography>=44.0" "PySocks>=1.7.1"
WORKDIR /app
COPY padidvpn_billing /app/padidvpn_billing
ENV PYTHONPATH=/app
ENTRYPOINT ["python"]
