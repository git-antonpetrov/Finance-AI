FROM python:3.11-slim
WORKDIR /app
RUN groupadd -g 10001 appuser && useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    install -d -o 10001 -g 10001 -m 0700 /app/src /app/user-mobile /app/user-enroll
COPY src/user/edge/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/user/__init__.py /app/src/user/__init__.py
COPY --chown=10001:10001 src/user/edge /app/src/user/edge
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["sh", "-ec", "if [ \"${USER_API_ENABLED:-false}\" = true ]; then python -c \"import os,sys; values=[os.getenv(k,'') for k in ('PROXY_USER_SECRET','PROXY_ENROLL_SECRET')]; sys.exit(0 if len(set(values))==2 and all(s.isascii() and s.isprintable() and len(s)>=32 and len(set(s))>=16 for s in values) else 1)\" || { echo 'PROXY_USER_SECRET and PROXY_ENROLL_SECRET must be distinct high-entropy ASCII values' >&2; exit 1; }; fi; exec uvicorn src.user.edge.app:app --host 0.0.0.0 --port 8080"]
