#!/bin/bash
set -e
 
echo "Starting registry service on port 8001..."
python -m uvicorn core.agent_registry.registry_services:app \
  --host 0.0.0.0 --port 8001 &
sleep 3
 
echo "Starting sub-agents..."
 
agents=(
  "security_agent 8002"
  "privacy_agent 8003"
  "transparency_agent 8004"
  "bias_agent 8009"
  "reliability_agent 8006"
  
)
 
for agent in "${agents[@]}"; do
  name=$(echo $agent | awk '{print $1}')
  port=$(echo $agent | awk '{print $2}')
 
  agentFile="./agents/${name}.py"
 
  if [ -f "$agentFile" ]; then
    echo "Starting ${name} on port ${port}..."
    python -m uvicorn "agents.${name}:app" \
      --host 0.0.0.0 --port ${port} &
  else
    echo "Skipping ${name}: file not found"
  fi
done
 
sleep 4
 
# --------------------------------------------------
# RAI Master Agent (A2A Server)
# --------------------------------------------------
echo "Starting RAI Master Agent (A2A) on port 8008..."
python -m uvicorn agents.server:app \
  --host 0.0.0.0 --port 8008 &
sleep 4
 
# --------------------------------------------------
# RAI Trigger Executor
# --------------------------------------------------
echo "Starting RAI Trigger Executor on port 8010..."
python -m uvicorn agents.server:app \
  --host 0.0.0.0 --port 8010 &
sleep 2
 
# --------------------------------------------------
# Streamlit UI
# --------------------------------------------------
echo "Starting Streamlit UI..."
python -m streamlit run ui/app.py \
  --server.port 8501 \
  --server.address 0.0.0.0 &
 
echo "✅ All services started successfully."
 
# Keep all background services alive
wait