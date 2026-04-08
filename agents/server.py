import os
import logging
import uvicorn
from fastapi import FastAPI
from dotenv import load_dotenv

from starlette.middleware.base import BaseHTTPMiddleware
from Auth.auth import jwt_introspection_middleware 

from a2a.types import AgentCard, AgentSkill, AgentCapabilities, SecurityScheme, HTTPAuthSecurityScheme
from a2a.server.request_handlers.default_request_handler import DefaultRequestHandler
from a2a.server.tasks import InMemoryTaskStore
from a2a.server.apps.jsonrpc.fastapi_app import A2AFastAPIApplication

from agents.RAIAgent import RAIAgent
from agents.sse_queue import SSEQueueManager
from Executor.rai_trigger_executor import RAITriggerExecutor
 
# --------------------------------------------------
# ENV + LOGGING SETUP
# --------------------------------------------------
load_dotenv()
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)
 
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8008"))
PROXY_PATH = os.getenv("PROXY_PATH", "/rai")
AGENT_BASE_PATH = os.getenv("AGENT_BASE_PATH", "/")
 
# Determine Public URL for the Agent Card
if os.getenv("SERVER_MODE") == "production":
    base_url = os.getenv("APP_URL")
else:
    base_url = f"http://{HOST}:{PORT}"
 
AGENT_PUBLIC_URL = f"{base_url}{PROXY_PATH}"
 
 
FULL_URL = f"{AGENT_PUBLIC_URL}{AGENT_BASE_PATH}"
 
# --------------------------------------------------
# AGENT CAPABILITIES & CARD
# --------------------------------------------------
def get_agent_card() -> AgentCard:
    """
    Configures the Agent Card with Task and Streaming capabilities.
    """
    
    capabilities = AgentCapabilities(
        streaming=True,
        pushNotifications=False,
        tasks=True
    )
 
    skill = AgentSkill(
        id="evaluate_rai_asset",
        name="Evaluate RAI Compliance",
        description=(
            "Evaluates uploaded files or source repositories against "
            "Responsible AI policies including privacy, security, fairness, "
            "reliability, and transparency."
        ),
        tags=["responsible-ai","rai"],
        inputModes=["application/json"],
        outputModes=["application/json"], 
        examples=[
            "Evaluate a Git repository for Responsible AI compliance",
            "Run full RAI assessment on an AI model asset"
        ]
    )
 
    return AgentCard(
        name="RAI Master Agent",
        description="Orchestrates Responsible AI evaluations by coordinating multiple internal RAI agents.",
        url=FULL_URL,
        version="1.0.0",
        defaultInputModes=["application/json"],
        defaultOutputModes=["application/json"],
        capabilities=capabilities,
        skills=[skill],

        
        # Security declaration (A2A-compliant)
        securitySchemes={
            "BearerAuth": SecurityScheme(
                root=HTTPAuthSecurityScheme(
                    type="http",
                    scheme="bearer",
                    bearerFormat="JWT",
                )
            )
        },
        security=[{"BearerAuth": []}],

    )
 
# --------------------------------------------------
# SERVER BUILDER
# --------------------------------------------------
def build_server() -> FastAPI:
    agent_card = get_agent_card()
 
    scm_mcp_url = os.getenv("SCM_MCP_URL")
    executor = RAITriggerExecutor(scm_mcp_url)
   

    shared_q_manager = SSEQueueManager()
 
    handler = DefaultRequestHandler(
        agent_executor=executor,
        task_store=InMemoryTaskStore(),
        queue_manager=shared_q_manager, 
    )
 
    a2a_app = A2AFastAPIApplication(
        agent_card=agent_card,
        http_handler=handler,
    ).build()

    # --------------------------
    a2a_app.add_middleware(BaseHTTPMiddleware, dispatch=jwt_introspection_middleware)
    # --------------------------
 
    # Logic for mounting under a specific base path (e.g., /rai)
    if not AGENT_BASE_PATH or AGENT_BASE_PATH == "/":
        a2a_app.root_path = PROXY_PATH
        return a2a_app
 
    root = FastAPI(title="RAI Master Agent", root_path=PROXY_PATH)
    root.mount(AGENT_BASE_PATH, a2a_app)
   
    return root
 
app = build_server()
 
if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=8008, reload=True)