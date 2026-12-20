FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 stress-ng fio procps \
    && rm -rf /var/lib/apt/lists/*
COPY services/ /app/
WORKDIR /app
