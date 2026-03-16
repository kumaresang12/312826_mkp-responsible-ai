import os
import re
import json
import logging
import warnings
import requests
from dotenv import load_dotenv, find_dotenv
from fastapi import FastAPI
from openai import AzureOpenAI
from llm_factory import get_llm_client

warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO)

load_dotenv(find_dotenv())

# --------------------------------------------------
# Limits
# --------------------------------------------------

MAX_REPO_CHARS = 120000
MAX_FILES = 40
MAX_FILE_CHARS = 15000

# --------------------------------------------------
# Files to ignore
# --------------------------------------------------

IGNORE_EXTENSIONS = {
    ".png",".jpg",".jpeg",".gif",
    ".pdf",".zip",".tar",".gz",
    ".exe",".dll",".so",
    ".mp4",".mov"
}

IGNORE_FILES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "results.json",
    "payload.json"
}

IGNORE_DIRS = {
    ".git",
    ".vs",
    "__pycache__",
    "node_modules",
    ".idea",
}

SUPPORTED_FILES = (
    ".py",
    ".json",
    ".yaml",
    ".yml",
    ".sql"
)

# --------------------------------------------------
# Safe JSON parsing
# --------------------------------------------------

def safe_json_parse(text):

    if not text:
        return {}

    try:
        cleaned = re.sub(r"```(?:json)?|```", "", text.strip())
        return json.loads(cleaned)

    except Exception:
        try:
            start = text.find("{")
            end = text.rfind("}")
            if start != -1 and end != -1:
                return json.loads(text[start:end + 1])
        except Exception:
            pass

    return {}

# --------------------------------------------------
# Deduplicate issues
# --------------------------------------------------

def deduplicate_issues(issues):

    seen = set()
    unique = []

    for issue in issues:

        text = str(issue.get("issue","")).lower()

        if text and text not in seen:
            seen.add(text)
            unique.append(issue)

    return unique

# --------------------------------------------------
# Fallback Azure config
# --------------------------------------------------

def load_openai_config():

    return {
        "api_key": os.getenv("AZURE_OPENAI_API_KEY"),
        "endpoint": os.getenv("AZURE_OPENAI_ENDPOINT"),
        "deployment": os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME"),
        "api_version": os.getenv("AZURE_OPENAI_API_VERSION")
    }

# --------------------------------------------------
# Fairness Agent
# --------------------------------------------------

class FairnessAgent:

    def __init__(self, asset_sources=None, llm=None):

        self.asset_sources = asset_sources or {}

        self.client = None
        self.model = None

        # -------------------------------------
        # Primary: LLM factory
        # -------------------------------------

        if llm:
            self.client = llm

        else:

            try:

                client, deployment = get_llm_client()

                self.client = client
                self.model = deployment

                logging.info("LLM initialized via llm_factory")

            except Exception as e:

                logging.warning(
                    "LLM factory unavailable, falling back to .env: %s", e
                )

        # -------------------------------------
        # Fallback: .env configuration
        # -------------------------------------

        if not self.client:

            cfg = load_openai_config()

            self.client = AzureOpenAI(
                api_key=cfg["api_key"],
                api_version=cfg["api_version"],
                azure_endpoint=cfg["endpoint"]
            )

            self.model = cfg["deployment"]

            logging.info("LLM initialized via .env configuration")

    # --------------------------------------------------
    # Collect repository
    # --------------------------------------------------

    def collect_repo(self):

        uploads = self.asset_sources.get(
            "uploaded_files", {}
        ).get("file_contents", {})

        repo_text = []
        count = 0

        for name, content in uploads.items():

            if count >= MAX_FILES:
                break

            normalized = name.replace("\\","/")
            filename = os.path.basename(normalized)
            ext = os.path.splitext(filename)[1].lower()

            if ext not in SUPPORTED_FILES:
                continue

            if ext in IGNORE_EXTENSIONS:
                continue

            if filename in IGNORE_FILES:
                continue

            if any(f"/{d}/" in normalized for d in IGNORE_DIRS):
                continue

            if filename.startswith("."):
                continue

            # Skip fairness agent code
            if filename.lower() in {"bias_agent.py", "fairness_agent.py"}:
                continue

            if len(content) > MAX_FILE_CHARS:
                content = content[:MAX_FILE_CHARS]

            repo_text.append(f"FILE: {name}\n{content}")

            count += 1

        combined = "\n\n".join(repo_text)

        logging.info("FairnessAgent collected %s files", count)

        return combined[:MAX_REPO_CHARS]

    # --------------------------------------------------
    # LLM analysis
    # --------------------------------------------------

    def analyze_repo(self, text):

        prompt = f"""
You are a Responsible AI Fairness Auditor.

Analyze the following repository for fairness and bias risks.

Detect ONLY explicit fairness violations.

Valid fairness violations include:

• Conditional logic using protected attributes
• Hardcoded demographic rules
• Dataset filtering using protected attributes
• Model training using protected attributes

Protected attributes include:

gender, sex, race, ethnicity, religion,
caste, nationality, age, disability,
marital_status

If none of these attributes appear in the code,
DO NOT report fairness issues.

Do NOT infer bias risks.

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

Repository:
{text}
"""

        try:

            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role":"user","content":prompt}],
                temperature=0,
                max_tokens=800
            )

            return safe_json_parse(resp.choices[0].message.content)

        except Exception as e:

            if "429" in str(e):
                logging.warning("Azure rate limit reached")
            else:
                logging.error("LLM error: %s", e)

            return {"issues":[],"summary":"LLM analysis failed"}

    # --------------------------------------------------
    # Scan repo
    # --------------------------------------------------

    def scan(self):

        repo_text = self.collect_repo()

        if not repo_text:

            return {
                "agent_name":"Fairness Agent",
                "result":"Pass",
                "summary":"No valid repository files detected",
                "issues":[]
            }

        llm_result = self.analyze_repo(repo_text)

        issues = deduplicate_issues(llm_result.get("issues", []))

        issues = issues[:5]

        verdict = "Pass" if not issues else "Fail"

        return {
            "agent_name":"Fairness Agent",
            "result":verdict,
            "summary":llm_result.get("summary",""),
            "issues":issues
        }

# --------------------------------------------------
# FastAPI
# --------------------------------------------------

app = FastAPI(title="Fairness Agent")

@app.post("/scan")
def scan(payload:dict):

    try:

        asset_sources = payload.get("asset_sources",{}) or payload

        agent = FairnessAgent(asset_sources)

        return agent.scan()

    except Exception as e:

        logging.exception("Fairness scan failed")

        return {
            "agent_name":"Fairness Agent",
            "result":"Fail",
            "issues":[{"issue":str(e)}]
        }

# --------------------------------------------------
# Registry
# --------------------------------------------------

@app.on_event("startup")
def register():

    if os.getenv("AUTO_REGISTER","0").lower() not in ("1","true"):
        return

    registry_url = os.getenv("AGENT_REGISTRY_URL")

    if not registry_url:
        return

    agent_info = {
        "agent_id":"bias_agent",
        "name":"Fairness Agent",
        "description":"Detects bias and fairness risks",
        "endpoint":os.getenv(
            "FAIRNESS_AGENT_ENDPOINT",
            "http://0.0.0.0:8009/scan"
        )
    }

    try:

        requests.post(registry_url,json=agent_info,timeout=5)

        logging.info("Fairness Agent registered")

    except Exception as e:

        logging.warning("Registry registration failed: %s", e)