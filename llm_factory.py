from openai import AzureOpenAI
from llm_config import get_llm_config
 
def get_llm_client():
    """
    Returns:
      client: AzureOpenAI client
      deployment: deployment/model name
    """
    cfg = get_llm_config()
 
    client = AzureOpenAI(
        azure_endpoint=cfg["endpoint"],
        api_key=cfg["token"],
        api_version="2024-02-15-preview",
    )
 
    return client, cfg["model"]