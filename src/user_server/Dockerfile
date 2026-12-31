FROM python:3.11-slim
WORKDIR /app
RUN groupadd -g 10001 appuser && useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    install -d -o 10001 -g 10001 -m 0700 /app/src /app/certs /app/state /app/keys /app/user-mobile \
        /app/user-issue /app/user-check
COPY src/user_server/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN install -d -o 10001 -g 10001 -m 0700 /app/user-enroll
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/user_server /app/src/user_server
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python", "-c", "from src.user_server.app import main; main()"]
