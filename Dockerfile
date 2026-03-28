FROM python:3.11-slim

# --------------------------------------------------
# System dependencies
# --------------------------------------------------
RUN apt-get update && apt-get install -y \
    git \
    curl \
    ca-certificates \
    bash \
&& rm -rf /var/lib/apt/lists/*

# --------------------------------------------------
# App directory
# --------------------------------------------------
WORKDIR /app

# --------------------------------------------------
# Python dependencies
# --------------------------------------------------
RUN python -m pip install --upgrade pip
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --------------------------------------------------
# Copy application code
# --------------------------------------------------
COPY agents agents
COPY core core
COPY Executor Executor
COPY Auth Auth
COPY llm_factory.py llm_factory.py
COPY llm_config.py llm_config.py
COPY rai_agents.db rai_agents.db
COPY mcp_client.py mcp_client.py

# Optional (Windows only – safe to keep)
# COPY start_all.ps1 start_all.ps1

# --------------------------------------------------
# Linux startup script (Docker / K8s)
# --------------------------------------------------
COPY start_all.sh start_all.sh
RUN chmod +x start_all.sh

# --------------------------------------------------
# Expose all used ports
# --------------------------------------------------
EXPOSE 8001 \
       8002 \
       8003 \
       8004 \
       8006 \
       8008 \
       8009 \
       8010 \
       8501

# --------------------------------------------------
# Start all services
# --------------------------------------------------
CMD ["bash", "./start_all.sh"]
