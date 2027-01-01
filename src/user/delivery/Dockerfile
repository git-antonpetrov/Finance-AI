FROM python:3.11-slim
WORKDIR /app
RUN groupadd -g 10001 appuser && useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    install -d -o 10001 -g 10001 -m 0700 /app/src /app/user-delivery /var/lib/user-delivery
COPY src/user/delivery/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY --chown=10001:10001 src/user/__init__.py /app/src/user/__init__.py
COPY --chown=10001:10001 src/user/delivery /app/src/user/delivery
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python", "-c", "from src.user.delivery.app import main; main()"]
