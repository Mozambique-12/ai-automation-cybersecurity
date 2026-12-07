FROM python:3.12-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

RUN apt-get update && apt-get install -y --no-install-recommends \
    bash curl ca-certificates whois dnsutils nmap tesseract-ocr proxychains4 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p /app/data && python3 src/sentinel_engine.py --reset-baseline

EXPOSE 8502
CMD ["streamlit", "run", "src/security_app.py", "--server.address=0.0.0.0", "--server.port=8502", "--server.headless=true"]
