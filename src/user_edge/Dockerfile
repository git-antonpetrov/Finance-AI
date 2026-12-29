FROM python:3.11-slim
WORKDIR /app
RUN groupadd -g 10001 appuser && useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    install -d -o 10001 -g 10001 -m 0700 /app/src /app/user-mobile
COPY src/user_edge/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/user_edge /app/src/user_edge
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["sh", "-ec", "if [ \"${USER_API_ENABLED:-false}\" = true ] && [ -z \"${PROXY_USER_SECRET:-}\" ]; then echo 'PROXY_USER_SECRET is required when USER_API_ENABLED=true' >&2; exit 1; fi; exec uvicorn src.user_edge.app:app --host 0.0.0.0 --port 8080"]
