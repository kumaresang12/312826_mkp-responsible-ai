# llm_config.py
 
from asyncio.log import logger
import os
import requests
from functools import lru_cache
from dotenv import load_dotenv
 
load_dotenv()
 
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
    if not GRAPHQL_URL:
        raise RuntimeError("LLM_CONFIG_GRAPHQL_URL not set")
 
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
 
        # 🔍 log non-200s clearly
        if response.status_code != 200:
            raise RuntimeError(
                f"GraphQL call failed: {response.status_code} → {response.text}"
            )
 
        payload = response.json()
 
        configs = payload.get("data", {}).get("llmConfigs", {}).get("data", [])
        if not configs:
            raise RuntimeError("No LLM configs returned from GraphQL")
 
        cfg = configs[0]
 
        return {
            "endpoint": cfg["endpoint"],
            "token": cfg["token"],
            "model": cfg["model"],
            "provider": cfg["provider"],
        }
 
    except Exception as e:
        print(f"❌ Error fetching LLM config from {GRAPHQL_URL}")
        print(str(e))
        raise