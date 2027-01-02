FROM mcr.microsoft.com/playwright/python:v1.66.1-noble
WORKDIR /app
COPY src/connectors/browser/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt && \
    install -d -m 700 -o 10001 -g 10001 /app/drivers
RUN install -d -m 700 -o 10001 -g 10001 /app/user-check
COPY src/common/__init__.py /app/src/common/
COPY src/common/wire/__init__.py src/common/wire/connector.py src/common/wire/provider_control.py src/common/wire/user_issuer.py /app/src/common/wire/
COPY src/connectors/__init__.py src/connectors/service.py src/connectors/drivers.py src/connectors/probe.py /app/src/connectors/
COPY src/connectors/browser/*.py /app/src/connectors/browser/
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
RUN install -d -m 0700 -o 10001 -g 10001 /app/live/tbank_web/control \
    /app/live/tbank_web/check \
    /app/live/sber_web/control \
    /app/live/sber_web/check \
    /app/live/alfa_web/control \
    /app/live/alfa_web/check \
    /app/live/vtb_web/control \
    /app/live/vtb_web/check
USER 10001:10001
CMD ["python", "-m", "src.connectors.browser.bank_driver"]
