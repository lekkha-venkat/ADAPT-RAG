FROM python:3.12-slim

WORKDIR /app

# Tools required by Antigravity remote server
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
    ca-certificates \
    wget \
    util-linux \
    procps \
    which \
    && rm -rf /var/lib/apt/lists/*

# Add college network CA certificate
COPY college-ca.pem /usr/local/share/ca-certificates/college-ca.crt

RUN update-ca-certificates

COPY pyproject.toml .

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

COPY . .

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]