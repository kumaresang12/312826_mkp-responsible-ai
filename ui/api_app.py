import os
import uuid
import logging
import requests
import json
from urllib.parse import urlparse
 
from fastapi import FastAPI, Request, BackgroundTasks
from fastapi.responses import JSONResponse
 
from agents.RAIAgent import RAIAgent
from agents.agent_card import MASTER_AGENT_CARD
from mcp_client import MCPStoreClient
 
 
# --------------------------------------------------
# Logging
# --------------------------------------------------
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("RAI-Master")
 
 
# --------------------------------------------------
# App & Core Agent
# --------------------------------------------------
app = FastAPI(title="RAI Master Agent")
rai_master = RAIAgent()
 
 
# --------------------------------------------------
# Environment Configuration
# --------------------------------------------------
SCM_MCP_URL = os.getenv("SCM_MCP_URL")
VALIDATOR_AGENT_URL = os.getenv("VALIDATOR_AGENT_URL")
 
if not VALIDATOR_AGENT_URL:
    raise RuntimeError("VALIDATOR_AGENT_URL is not set")
 
 
# --------------------------------------------------
# Helpers
# --------------------------------------------------
def get_mcp_client() -> MCPStoreClient:
    if not SCM_MCP_URL:
        raise RuntimeError("SCM_MCP_URL is required for SCM-based operations")
    return MCPStoreClient(SCM_MCP_URL)
 
 
def parse_gitlab_clone_url(clone_url: str):
    parsed = urlparse(clone_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    repo = parsed.path.lstrip("/").replace(".git", "")
    return base_url, repo
 
 
def run_rai_evaluation(payload: dict) -> dict:
    logger.info("RAI evaluation started | run_id=%s", payload.get("run_id"))
    result = rai_master.evaluate(payload)
    logger.info("RAI evaluation completed | run_id=%s", payload.get("run_id"))
    
    logger.info("========== RAI FINAL RESULT ==========\n%s", json.dumps(result, indent=2))
    return result
 
 
# --------------------------------------------------
# Validation Update Sender (FINAL RESULT)
# --------------------------------------------------
def send_validation_update(
    validation_id: str,
    contribution_id: str,
    status: str
):
    payload = {
        "validation_id": validation_id,
        "contribution_id": contribution_id,
        "status": status   # completed | failed
    }
 
    try:
        requests.post(
            VALIDATOR_AGENT_URL,
            json=payload,
            timeout=5
        )
 
        # ✅ PRINT FINAL RESULT SENT TO EXTERNAL API
        print("\n✅ FINAL RESULT SENT TO VALIDATOR API")
        print(payload)
 
    except Exception as e:
        print("\n❌ FAILED TO SEND FINAL RESULT TO VALIDATOR API")
        print(str(e))
 
 
# --------------------------------------------------
# Background Execution (VERDICT-BASED)
# --------------------------------------------------
def run_rai_in_background(payload: dict):
    validation_id = payload.get("validation_id")
    contribution_id = payload.get("contribution_id")
 
    try:
        # -----------------------------
        # Run evaluation
        # -----------------------------
        if "asset_sources" in payload:
            result = run_rai_evaluation(payload)
 
        elif "scm" in payload:
            mcp_client = get_mcp_client()
            scm = payload["scm"]
 
            files = mcp_client.save_config_and_download_repo(
                config_name=scm["config_name"],
                scm_type=scm["scm_type"],
                base_url=scm["base_url"],
                repo=scm["repo"],
                branch=scm["branch"],
                token=scm["token"],
            )
 
            payload["asset_sources"] = {
                "uploaded_files": {
                    "file_names": list(files.keys()),
                    "file_contents": files,
                }
            }
 
            result = run_rai_evaluation(payload)
 
        else:
            raise RuntimeError("No valid asset source provided")
 
        # -----------------------------
        # Decide final status from verdict
        # -----------------------------
        overall_verdict = result.get("overall_verdict")
 
        if overall_verdict == "Pass":
            final_status = "completed"
        else:
            final_status = "failed"
 
        send_validation_update(
            validation_id=validation_id,
            contribution_id=contribution_id,
            status=final_status
        )
 
    except Exception:
        send_validation_update(
            validation_id=validation_id,
            contribution_id=contribution_id,
            status="failed"
        )
 
 
# --------------------------------------------------
# Agent Card
# --------------------------------------------------
@app.get("/.well-known/agent.json")
def get_agent_card():
    return MASTER_AGENT_CARD.model_dump()
 
 
# --------------------------------------------------
# A2A INVOKE
# --------------------------------------------------
@app.post("/a2a/invoke")
async def a2a_invoke(request: Request, bg: BackgroundTasks):
    rpc_id = None
 
    try:
        body = await request.json()
 
        if body.get("jsonrpc") != "2.0" or body.get("method") != "message/send":
            return JSONResponse(status_code=400, content={"error": "Invalid JSON-RPC"})
 
        rpc_id = body.get("id")
        message = body.get("params", {}).get("message", {})
        parts = message.get("parts", [])
 
        if not parts or not isinstance(parts, list):
            raise ValueError("message.parts must be a list")
 
        data = parts[0].get("data", {})
        validation_id = data.get("validation_id")
        contribution_id = data.get("contribution_id")
 
        if not validation_id:
            raise ValueError("validation_id is required")
 
        payload = {
            "validation_id": validation_id,
            "contribution_id": contribution_id,
            "industry": data.get("industry_type"),
            "contribution_agent": data.get("contribution_agent"),
            "run_id": f"rai-{uuid.uuid4().hex[:8]}",
        }
 
        uploaded_files = data.get("asset_sources", {}).get("uploaded_files")
        repo_clone_url = data.get("repo_clone_url")
        token = data.get("token")
 
        if uploaded_files and repo_clone_url:
            raise ValueError("Provide either uploaded_files or repo_clone_url")
 
        if uploaded_files:
            payload["asset_sources"] = {"uploaded_files": uploaded_files}
        else:
            base_url, repo = parse_gitlab_clone_url(repo_clone_url)
            payload["scm"] = {
                "repo": repo,
                "branch": data.get("branch", "main"),
                "token": token,
                "scm_type": "gitlab",
                "base_url": base_url,
                "config_name": "jsonrpc-input"
            }
 
        bg.add_task(run_rai_in_background, payload)
 
        # ✅ IMMEDIATE RESPONSE (ACK)
        return JSONResponse(
            status_code=200,
            content={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "kind": "message",
                    "messageId": str(uuid.uuid4()),
                    "role": "agent",
                    "parts": [
                        {
                            "kind": "data",
                            "data": {
                                "status": "success",
                                "status_message": "Validation started in background",
                                "contribution_id": contribution_id
                            }
                        }
                    ]
                }
            }
        )
 
    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32603, "message": str(e)}
            }
        )
 
 
# --------------------------------------------------
# Health Check
# --------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok", "agent": "RAI Master"}