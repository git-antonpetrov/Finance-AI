FROM python:3.11-slim
WORKDIR /app
RUN groupadd -g 10001 appuser && useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    install -d -o 10001 -g 10001 -m 0700 /app/src /app/certs /app/state /app/keys /app/user-mobile \
        /app/user-issue /app/user-check
COPY src/user/server/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN install -d -o 10001 -g 10001 -m 0700 /app/user-enroll
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/user/__init__.py /app/src/user/__init__.py
COPY --chown=10001:10001 src/user/server /app/src/user/server
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN install -d -m 0700 -o 10001 -g 10001 /app/live/tbank_web/control \
    /app/live/tbank_web/check \
    /app/live/sber_web/control \
    /app/live/sber_web/check \
    /app/live/alfa_web/control \
    /app/live/alfa_web/check \
    /app/live/vtb_web/control \
    /app/live/vtb_web/check \
    /app/live/tinvest_mcp \
    /app/live/tinvest_mcp/writer \
    /app/live/tinvest_mcp/check \
    /app/live/publisher
USER 10001:10001
ENTRYPOINT ["python", "-c", "from src.user.server.app import main; main()"]
