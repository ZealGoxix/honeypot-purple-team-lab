FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client nmap \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir paramiko
WORKDIR /scripts
