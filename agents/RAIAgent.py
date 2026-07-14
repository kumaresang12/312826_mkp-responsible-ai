import os
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any

import requests
from dotenv import load_dotenv, find_dotenv

from llm_factory import get_llm_client

# ---------------------------------------------------------
# ENV + LOGGING
# ---------------------------------------------------------
load_dotenv(find_dotenv())
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("RAI-Master-Agent")

VERIFY_SSL = os.getenv("VERIFY_SSL", "true").lower() in ("1", "true", "yes")
MAX_WORKERS = int(os.getenv("MASTER_MAX_WORKERS", "5"))

# ---------------------------------------------------------
# CORE AGENTS
# ---------------------------------------------------------
CORE_AGENTS = {
    "security_agent": "Security",
    "privacy_agent": "Privacy",
    "transparency_agent": "Transparency",
    "reliability_agent": "Reliability",
    "bias_agent": "Fairness",
}

# ---------------------------------------------------------
# Ignore patterns
# ---------------------------------------------------------
IGNORE_PATTERNS = [
    "present",
    "referenced"
]

# ---------------------------------------------------------
# Deduplicate issues
# ---------------------------------------------------------
def deduplicate_issues(issues):

    seen = set()
    unique = []

    for issue in issues:

        text = str(issue.get("issue", "")).strip().lower()

        if not text:
            continue

        if any(p in text for p in IGNORE_PATTERNS):
            continue

        if text not in seen:
            seen.add(text)
            unique.append(issue)

    return unique


# ---------------------------------------------------------
# INTERNAL HTTP CALL
# ---------------------------------------------------------
def _post_to_agent(endpoint: str, payload: dict):

    try:

        resp = requests.post(
            endpoint,
            json=payload,
            timeout=(10, 300),
            verify=VERIFY_SSL
        )

        resp.raise_for_status()

        return resp.json()

    except requests.exceptions.ReadTimeout:

        logger.error(f"Read timeout from agent {endpoint}")

        return {"error": "timeout"}

    except Exception as e:

        logger.error(f"Agent call failed {endpoint} → {e}")

        return {"error": "agent_error", "message": str(e)}


# ---------------------------------------------------------
# MASTER AGENT
# ---------------------------------------------------------
class RAIAgent:

    def __init__(self, llm=None):

        self.registry_url = os.getenv(
            "REGISTRY_URL",
            "http://0.0.0.0:8001/agents"
        )

        self.llm = None
        self.deployment = None

        if llm:

            self.llm = llm

        else:

            try:

                client, deployment = get_llm_client()

                self.llm = client
                self.deployment = deployment

                logger.info("LLM client initialized successfully")

            except Exception as e:

                logger.warning("LLM client not configured: %s", e)

    # ---------------------------------------------------------
    # MAIN EVALUATION
    # ---------------------------------------------------------
    def evaluate(self, payload: Dict[str, Any]) -> Dict[str, Any]:

        asset_sources = payload.get("asset_sources", {}) or {}
        metadata = payload.get("metadata", {}) or {}

        # -----------------------------------------------------
        # Fetch registry
        # -----------------------------------------------------
        try:

            registry = requests.get(
                self.registry_url,
                timeout=10,
                verify=VERIFY_SSL
            ).json()

        except Exception as e:

            return {
                "status": "error",
                "message": "Registry unavailable",
                "error": str(e)
            }

        uploaded = asset_sources.get("uploaded_files", {})
        file_contents = uploaded.get("file_contents", {})
        file_paths = list(file_contents.keys())

        results: Dict[str, Any] = {}
        work_items = []

        # -----------------------------------------------------
        # Build execution plan (ONE CALL PER AGENT)
        # -----------------------------------------------------
        for agent_id, display_name in CORE_AGENTS.items():

            agent_info = registry.get(agent_id)

            if not agent_info or "endpoint" not in agent_info:

                results[agent_id] = {
                    "agent_name": display_name,
                    "issues": []
                }

                continue

            endpoint = agent_info["endpoint"]

            work_items.append(
                (
                    agent_id,
                    display_name,
                    endpoint,
                    {
                        "asset_sources": {
                            "uploaded_files": {
                                "file_names": file_paths,
                                "file_contents": file_contents
                            },
                            "domains": asset_sources.get("domains"),
                            "metadata": asset_sources.get("metadata"),
                            "scm_type": asset_sources.get("scm_type")
                        },
                        "metadata": metadata
                    }
                )
            )

        # -----------------------------------------------------
        # Parallel execution
        # -----------------------------------------------------
        with ThreadPoolExecutor(
            max_workers=min(MAX_WORKERS, len(work_items) or 1)
        ) as pool:

            futures = [
                (
                    pool.submit(
                        _post_to_agent,
                        endpoint,
                        payload
                    ),
                    agent_id,
                    name
                )
                for agent_id, name, endpoint, payload in work_items
            ]

            for future, agent_id, name in futures:

                resp = future.result()

                issues = []

                if not resp or "error" in resp:

                    issues.append({
                        "file": "repository",
                        "issue": resp.get("error", "Agent failure"),
                        "recommendation": ""
                    })

                else:

                    raw_issues = resp.get("issues", [])

                    for issue in raw_issues:

                        if isinstance(issue, dict):

                            issues.append({
                                "file": issue.get("file", "repository"),
                                "issue": issue.get("issue", ""),
                                "recommendation": issue.get("recommendation", "")
                            })

                        else:

                            issues.append({
                                "file": "repository",
                                "issue": str(issue),
                                "recommendation": ""
                            })

                issues = deduplicate_issues(issues)[:5]

                results[agent_id] = {
                    "agent_name": name,
                    "issues": issues
                }

        # -----------------------------------------------------
        # Format final response
        # -----------------------------------------------------
        formatted_results = []
        overall = "completed"

        for agent_id, agent_data in results.items():

            agent_name = agent_data["agent_name"]
            issues = agent_data["issues"]

            status = "PASS" if not issues else "FAIL"

            if status == "FAIL":
                overall = "failed"

            formatted_results.append({
                "name": agent_name,
                "status": status,
                "details": {
                    "issues": issues
                }
            })

        
                # -----------------------------------------------------
        # Generate summary
        # -----------------------------------------------------

        if overall == "completed":

            summary = (
                "The repository passed Responsible AI evaluation. "
                "No significant issues were detected across Security, Privacy, "
                "Transparency, Reliability, or Fairness checks."
            )

        else:

            summary = "Responsible AI validation failed."

            issues_text = []

            for r in formatted_results:
                if r["status"] == "FAIL":
                    for issue in r["details"].get("issues", []):
                        issues_text.append(issue.get("issue", ""))

            issues_blob = "\n".join(issues_text[:20])

            if self.llm and self.deployment:

                try:

                    prompt = f"""
You are a Responsible AI auditor.

Summarize why the repository failed Responsible AI validation based on the issues below.
Focus only on the main problems.

Issues:
{issues_blob}

Return a short summary in 1–2 sentences.
"""

                    resp = self.llm.chat.completions.create(
                        model=self.deployment,
                        messages=[{"role": "user", "content": prompt}],
                        temperature=0,
                        max_tokens=120
                    )

                    summary = resp.choices[0].message.content.strip()

                except Exception as e:

                    logger.warning("LLM summary generation failed: %s", e)

                    summary = "Responsible AI validation failed due to policy violations."

        # -----------------------------------------------------
        # FINAL RETURN
        # -----------------------------------------------------

        return {
            "status": "ok",
            "overall_verdict": overall,
            "overall_summary": summary,
            "results": formatted_results
        }