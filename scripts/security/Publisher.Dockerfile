FROM python:3.11-slim
WORKDIR /app
COPY src/connectors/requirements.txt /tmp/requirements.txt
RUN grep -E '^(cryptography|pydantic)==' /tmp/requirements.txt > /tmp/publisher.txt && \
    pip install --no-cache-dir -r /tmp/publisher.txt && \
    install -d -m 0700 -o 10001 -g 10001 /app/live/publisher
COPY src/common/wire/connector.py src/common/wire/provider_control.py /app/src/common/wire/
COPY scripts/security/provider_publisher.py scripts/security/build_provider_catalog.py scripts/security/sign_connector_catalog.py /app/scripts/security/
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
RUN python -c "import scripts.security.provider_publisher"
CMD ["python", "-m", "scripts.security.provider_publisher"]
