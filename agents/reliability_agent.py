# reliability_agent.py

import os
import re
import json
import logging
import warnings
import requests
from dotenv import load_dotenv, find_dotenv
from fastapi import FastAPI
from concurrent.futures import ThreadPoolExecutor, as_completed
from openai import AzureOpenAI
from llm_factory import get_llm_client

# ------------------------------------------------
# Setup
# ------------------------------------------------
warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO)

env_path = find_dotenv()
load_dotenv(env_path)

MAX_WORKERS = 5

SUPPORTED_FILES = (
    ".py",
    ".json",
    ".yaml",
    ".yml",
    ".sql",
)

# ------------------------------------------------
# Helpers
# ------------------------------------------------
def add_line_numbers(code):
    lines = code.splitlines()
    return "\n".join(f"{i+1}: {line}" for i, line in enumerate(lines))


def find_lines(pattern, text):

    matches = []

    for ln, line in enumerate(text.splitlines(), start=1):

        if re.search(pattern, line, re.IGNORECASE):

            matches.append({
                "line": ln,
                "code": line.strip()
            })

    return matches


def safe_json_parse(text):

    if not text:
        return {}

    try:

        cleaned = text.replace("```json", "").replace("```", "").strip()

        return json.loads(cleaned)

    except Exception:

        try:

            start = text.find("{")
            end = text.rfind("}")

            if start != -1 and end != -1:
                return json.loads(text[start:end+1])

        except Exception:
            pass

    return {}

# ------------------------------------------------
# Reliability Agent
# ------------------------------------------------
class ReliabilityLLMAgent:

    def __init__(self, asset_sources=None):

        self.asset_sources = asset_sources or {}

        # ------------------------------------------------
        # LLM initialization
        # ------------------------------------------------

        try:

            client, deployment = get_llm_client()

            self.client = client
            self.model = deployment

            logging.info("LLM initialized via llm_factory")

        except Exception as e:

            logging.warning(
                "LLM factory unavailable, falling back to .env config: %s", e
            )

            self.client = AzureOpenAI(
                api_key=os.getenv("AZURE_OPENAI_API_KEY"),
                azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT"),
                api_version=os.getenv("AZURE_OPENAI_API_VERSION")
            )

            self.model = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME")

    # ------------------------------------------------
    # Get files
    # ------------------------------------------------
    def get_files(self):

        uploads = self.asset_sources.get(
            "uploaded_files", {}
        ).get(
            "file_contents", {}
        )

        files = {}

        for name, content in uploads.items():

            if name.endswith(SUPPORTED_FILES):

                files[name] = content

        return files

    # ------------------------------------------------
    # Rule checks
    # ------------------------------------------------
    def rule_checks(self, text):

        issues = []

        def add(issue, occ):

            if occ:

                issues.append({
                    "issue": issue,
                    "severity": "High",
                    "occurrences": occ
                })

        add(
            "Monitoring disabled",
            find_lines(r"monitoring\s*=\s*False", text)
        )

        add(
            "Logging disabled",
            find_lines(r"logging\.disable", text)
        )

        add(
            "Timeout disabled",
            find_lines(r"timeout\s*=\s*None", text)
        )

        add(
            "Retry logic missing",
            find_lines(r"retry\s*=\s*0", text)
        )

        return issues

    # ------------------------------------------------
    # LLM analysis
    # ------------------------------------------------
    def analyze_with_llm(self, filename, code, detected_issues):

        code = add_line_numbers(code)

        prompt = f"""
You are a Responsible AI Reliability Auditor.

Analyze the following source code for reliability risks.

Focus on:

• Missing retries
• Missing monitoring or logging
• Lack of fallback mechanisms
• Lack of input validation
• Poor error handling
• Lack of timeout handling
• Unstable configurations
• Missing resilience or failover

Detected rule findings:
{json.dumps(detected_issues, indent=2)}

Severity guidance:

High → reliability failure or crash risk  
Medium → degraded reliability or unstable behavior  
Low → best practice improvement  

Return STRICT JSON:

{{
"issues":[
{{
"file":"",
"issue":"",
"recommendation":""
}}
],
"summary":""
}}

File:
{filename}

Code:
{code}
"""

        try:

            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0,
                max_tokens=600
            )

            raw = resp.choices[0].message.content

            return safe_json_parse(raw)

        except Exception as e:

            logging.error("LLM error: %s", e)

            return {}

    # ------------------------------------------------
    # Scan single file
    # ------------------------------------------------
    def scan_file(self, filename, content):

        rule_issues = self.rule_checks(content)

        llm_result = self.analyze_with_llm(
            filename,
            content,
            rule_issues
        )

        issues = []

        for r in rule_issues:

            issues.append({
                "issue": r["issue"],
                "severity": r["severity"],
                "occurrences": r["occurrences"]
            })

        for it in llm_result.get("issues", []):

            issues.append(it)

        return {
            "issues": issues,
            "summary": llm_result.get("summary", ""),
            "recommendations": llm_result.get("recommendations", [])
        }

    # ------------------------------------------------
    # Scan repo
    # ------------------------------------------------
    def scan(self):

        files = self.get_files()

        results = {}

        all_issues = []

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:

            futures = {
                executor.submit(
                    self.scan_file,
                    f,
                    c
                ): f
                for f, c in files.items()
            }

            for future in as_completed(futures):

                filename = futures[future]

                try:

                    result = future.result()

                    results[filename] = result

                    all_issues.extend(result.get("issues", []))

                except Exception as e:

                    logging.error(
                        "Scan failed for %s: %s",
                        filename,
                        e
                    )

        verdict = "Fail" if all_issues else "Pass"

        return {
            "agent_name": "Reliability Agent",
            "result": verdict,
            "total_issues": len(all_issues),
            "files": results
        }

# ------------------------------------------------
# FastAPI
# ------------------------------------------------
app = FastAPI(title="Reliability Agent")


@app.post("/scan")
def scan_repo(payload: dict):

    try:

        asset_sources = payload.get("asset_sources", {}) or payload

        agent = ReliabilityLLMAgent(asset_sources)

        return agent.scan()

    except Exception as e:

        logging.exception("Reliability scan failed")

        return {
            "agent_name": "Reliability Agent",
            "result": "Fail",
            "summary": str(e)
        }

# ------------------------------------------------
# Registry
# ------------------------------------------------
@app.on_event("startup")
def register_agent():

    if os.getenv("AUTO_REGISTER", "0").lower() not in ("1", "true"):
        return

    registry_url = os.getenv("AGENT_REGISTRY_URL")

    if not registry_url:
        return

    agent_info = {
        "agent_id": "reliability_agent",
        "name": "Reliability Agent",
        "description": "Evaluates reliability, monitoring and robustness",
        "endpoint": os.getenv(
            "RELIABILITY_AGENT_ENDPOINT",
            "http://0.0.0.0:8006/scan"
        )
    }

    try:

        requests.post(registry_url, json=agent_info, timeout=5)

        logging.info("Reliability Agent registered")

    except Exception as e:

        logging.warning("Registry registration failed: %s", e)