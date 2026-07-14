# llm_config.py
 
import logging
import os
import requests
from functools import lru_cache
from dotenv import load_dotenv
 
load_dotenv()

logger = logging.getLogger(__name__)
 
GRAPHQL_URL = os.getenv("LLM_CONFIG_GRAPHQL_URL")
CONFIG_NAME = os.getenv("LLM_CONFIG_NAME", "default")
 
logger.info("GraphQL endpoint initialized")
 
 
QUERY = """
query LlmConfigs {
  llmConfigs {
    statusCode
    statusMessage
    data {
      llmId
      agentOrchestratorName
      provider
      model
      endpoint
      token
    }
  }
}
"""
 
@lru_cache(maxsize=1)
def get_llm_config() -> dict:
    if GRAPHQL_URL:
        try:
            response = requests.post(
                GRAPHQL_URL,
                json={"query": QUERY},
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                timeout=20,
            )
            if response.status_code == 200:
                payload = response.json()
                configs = payload.get("data", {}).get("llmConfigs", {}).get("data", [])
                if configs:
                    cfg = configs[0]
                    return {
                        "endpoint": cfg["endpoint"],
                        "token": cfg["token"],
                        "model": cfg["model"],
                        "provider": cfg["provider"],
                    }
                else:
                    logger.warning("No LLM configs returned from GraphQL, falling back to .env")
            else:
                logger.warning("GraphQL call failed: %s -> %s", response.status_code, response.text)
        except Exception:
            logger.exception("Error fetching LLM config from %s", GRAPHQL_URL)
            # Fall through to .env fallback

    # Fallback: load from .env
    # Support both ENDPOINT/DEPLOYMENT_NAME and BASE/DEPLOYMENT naming conventions.
    endpoint = os.getenv("AZURE_OPENAI_ENDPOINT") or os.getenv("AZURE_OPENAI_BASE")
    token = os.getenv("AZURE_OPENAI_API_KEY")
    model = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME") or os.getenv("AZURE_OPENAI_DEPLOYMENT")
    provider = "azure-openai"
    if not (endpoint and token and model):
        raise RuntimeError("No valid LLM config found in GraphQL or .env")
    return {
        "endpoint": endpoint,
        "token": token,
        "model": model,
        "provider": provider,
    }