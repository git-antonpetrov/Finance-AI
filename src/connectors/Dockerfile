FROM python:3.11-slim
WORKDIR /app
RUN mkdir -p /app/run /app/drivers /app/rag /app/tavily /app/catalog && \
    chmod 700 /app/run /app/drivers /app/rag /app/tavily && chown 10001:10001 /app/run /app/drivers /app/rag /app/tavily
COPY src/connectors/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN install -d -m 700 -o 10001 -g 10001 /app/tbank_web /app/sber_web /app/alfa_web /app/vtb_web
RUN install -d -m 700 -o 10001 -g 10001 /app/user-check
COPY src/common/__init__.py /app/src/common/
COPY src/common/wire/__init__.py src/common/wire/connector.py src/common/wire/provider_control.py src/common/wire/user_issuer.py src/common/wire/rag.py /app/src/common/wire/
COPY src/connectors/__init__.py src/connectors/service.py src/connectors/drivers.py src/connectors/probe.py /app/src/connectors/
COPY src/connectors/api/__init__.py src/connectors/api/knowledge.py src/connectors/api/rag_driver.py src/connectors/api/web_driver.py /app/src/connectors/api/
COPY src/connectors/mcp/__init__.py src/connectors/mcp/client.py src/connectors/mcp/discovery.py src/connectors/mcp/tinvest_driver.py src/connectors/mcp/token_store.py /app/src/connectors/mcp/
COPY src/connectors/sandbox/__init__.py src/connectors/sandbox/driver.py src/connectors/sandbox/interpreter.py src/connectors/sandbox/simulation.py /app/src/connectors/sandbox/
COPY src/connectors/browser/__init__.py /app/src/connectors/browser/
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN install -d -m 0700 -o 10001 -g 10001 /app/live/tinvest_mcp \
    /app/live/tinvest_mcp/writer \
    /app/live/tinvest_mcp/check \
    /app/live/tinvest_mcp/probe
USER 10001:10001
CMD ["python", "-m", "src.connectors.service"]
