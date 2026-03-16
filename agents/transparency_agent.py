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
    ".db",
    ".sqlite",
    ".vsidx",
    ".idx",
    ".log",
    ".lock"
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
    "CopilotIndices",
    "FileContentIndex"
}

# --------------------------------------------------
# Ignore internal RAI framework agents
# --------------------------------------------------

IGNORE_AGENT_FILES = {
    "privacy_agent.py",
    "reliability_agent.py",
    "security_agent.py",
    "bias_agent.py",
    "fairness_agent.py",
    "transparency_agent.py"
}

# --------------------------------------------------
# Detect AI decision flow (enterprise fix)
# --------------------------------------------------

AI_CALL_PATTERNS = [
    "chat.completions.create",
    "model.predict",
    "llm(",
    "pipeline(",
    "generate(",
]

DECISION_PATTERNS = [
    "if ",
    "deny",
    "reject",
    "block",
    "approve",
    "allow",
]

def detect_ai_decision_flow(text):

    ai_found = any(p in text for p in AI_CALL_PATTERNS)
    decision_found = any(p in text for p in DECISION_PATTERNS)

    return ai_found and decision_found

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

        text = str(issue.get("issue", "")).lower()
        text = re.sub(r'[^a-z ]', '', text)
        text = " ".join(text.split())

        key = text[:80]

        if key not in seen:
            seen.add(key)
            unique.append(issue)

    return unique

# --------------------------------------------------
# Transparency Agent
# --------------------------------------------------

class TransparencyAgent:

    def __init__(self, asset_sources=None):

        self.asset_sources = asset_sources or {}


        # --------------------------------------------------
# Transparency Agent
# --------------------------------------------------

class TransparencyAgent:

    def __init__(self, asset_sources=None):

        self.asset_sources = asset_sources or {}

        # --------------------------------------------------
        # LLM initialization
        # --------------------------------------------------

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
                api_version=os.getenv("AZURE_OPENAI_API_VERSION"),
                azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT")
            )

            self.model = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME")

    # -------------------------------------
    # Collect repository text
    # -------------------------------------

    def collect_repo(self):

        uploads = self.asset_sources.get(
            "uploaded_files", {}
        ).get("file_contents", {})

        repo_text = []
        count = 0

        for name, content in uploads.items():

            if count >= MAX_FILES:
                break

            normalized = name.replace("\\", "/")
            filename = os.path.basename(normalized)

            # Ignore internal RAI agents
            if filename.lower() in IGNORE_AGENT_FILES:
                continue

            ext = os.path.splitext(filename)[1].lower()

            if ext in IGNORE_EXTENSIONS:
                continue

            if filename in IGNORE_FILES:
                continue

            if any(f"/{d}/" in normalized for d in IGNORE_DIRS):
                continue

            if filename.startswith("."):
                continue

            if len(content) > MAX_FILE_CHARS:
                content = content[:MAX_FILE_CHARS]

            repo_text.append(f"FILE: {name}\n{content}")

            count += 1

        combined = "\n\n".join(repo_text)

        return combined[:MAX_REPO_CHARS]

    # -------------------------------------
    # LLM analysis
    # -------------------------------------

    def analyze_repo(self, text):

        prompt = f"""

You are a Responsible AI Transparency Auditor.

Your task is to analyze the repository and detect **explicit transparency issues in AI decision logic**.

Transparency issues occur **only when AI model outputs directly influence application behavior that affects users**.

--------------------------------
Transparency Issues to Detect
--------------------------------

Report ONLY issues where AI model outputs are used to control system behavior.

Transparency risks occur when:

AI output → directly drives application decisions.

Examples of valid transparency violations:

• AI model predictions used inside conditional logic
• AI scores used to approve or deny actions
• AI classification controlling access or permissions
• AI output determining system responses to users
• LLM responses directly triggering system actions

Example:

decision = llm(prompt)

if decision == "reject":
    block_user()

score = model.predict(user)

if score > 0.8:
    deny_access()

In these cases the AI output affects application behavior, but the system does not provide transparency or traceability.

--------------------------------
AI Model Usage Indicators
--------------------------------

AI models may appear in code through patterns such as:

• model.predict()
• classifier.predict()
• pipeline(...)
• llm(...)
• client.chat.completions.create()
• OpenAI or Azure OpenAI SDK usage
• HuggingFace model pipelines
• LangChain chains or LLM calls

However, **AI usage alone is NOT a transparency issue**.

Only report an issue if the AI output **controls application logic**.

--------------------------------
Ignore the Following
--------------------------------

Do NOT report issues related to:

• configuration values
• environment variables
• deployment scripts
• database connection strings
• service ports or endpoints
• YAML or JSON configuration files
• infrastructure configuration
• model configuration values
• API clients or SDK initialization
• environment setup code
• repository management utilities

Configuration practices are NOT transparency violations.

--------------------------------
Responsible AI Evaluation Framework
--------------------------------

The repository may contain **Responsible AI evaluation agents** designed to analyze code for governance checks.

Examples include:

• privacy scanning agents
• security scanning agents
• fairness or bias evaluation agents
• reliability validation agents
• transparency auditing tools

These agents intentionally call AI models to **analyze repositories and generate reports**.

This is **analysis logic**, not application decision logic.

AI outputs used only for:

• auditing
• evaluation
• compliance reporting
• repository analysis
• governance checks

MUST NOT be reported as transparency issues.

--------------------------------
Strict Detection Rules
--------------------------------

Follow these strict rules:

• Only report issues **explicitly visible in the code**
• Do NOT infer transparency issues
• Do NOT speculate about system behavior
• Do NOT report best practice recommendations
• Do NOT flag AI usage used only for analysis or auditing
• Do NOT report issues from Responsible AI evaluation agents
• Only flag cases where AI output controls application decisions

If no AI decision logic exists, return zero issues.

--------------------------------
Output Rules
--------------------------------

• Report issues at SYSTEM level
• Do NOT repeat the same issue across multiple files
• Maximum 5 issues

--------------------------------
Return STRICT JSON
--------------------------------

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

--------------------------------
Repository content
--------------------------------

{text}
"""

        try:

            resp = self.client.chat.completions.create(
                model=self.model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0,
                max_tokens=800
            )

            return safe_json_parse(resp.choices[0].message.content)

        except Exception as e:

            logging.error("LLM error: %s", e)

            return {
                "issues": [],
                "summary": "LLM analysis failed"
            }

    # -------------------------------------
    # Scan repository
    # -------------------------------------

    def scan(self):

        repo_text = self.collect_repo()

        if not repo_text:

            return {
                "agent_name": "Transparency Agent",
                "result": "Pass",
                "summary": "No valid repository files detected",
                "issues": []
            }

        # Enterprise transparency filter
        if not detect_ai_decision_flow(repo_text):

            return {
                "agent_name": "Transparency Agent",
                "result": "Pass",
                "summary": "No AI decision logic affecting system behavior detected",
                "issues": []
            }

        llm_result = self.analyze_repo(repo_text)

        issues = llm_result.get("issues", [])

        formatted_issues = []

        for issue in issues:

            if isinstance(issue, dict):

                formatted_issues.append({
                    "file": issue.get("file", "repository"),
                    "issue": issue.get("issue", ""),
                    "recommendation": issue.get("recommendation", "")
                })

        formatted_issues = deduplicate_issues(formatted_issues)
        formatted_issues = formatted_issues[:5]

        verdict = "Pass" if not formatted_issues else "Fail"

        return {
            "agent_name": "Transparency Agent",
            "result": verdict,
            "summary": llm_result.get("summary", ""),
            "issues": formatted_issues
        }

# --------------------------------------------------
# FastAPI Service
# --------------------------------------------------

app = FastAPI(title="Transparency Agent")

@app.post("/scan")
def scan(payload: dict):

    try:

        asset_sources = payload.get("asset_sources", {}) or payload

        agent = TransparencyAgent(asset_sources)

        return agent.scan()

    except Exception as e:

        return {
            "agent_name": "Transparency Agent",
            "result": "Fail",
            "issues": [{"issue": str(e)}]
        }

# --------------------------------------------------
# Registry
# --------------------------------------------------

@app.on_event("startup")
def register():

    if os.getenv("AUTO_REGISTER", "0").lower() not in ("1", "true"):
        return

    registry_url = os.getenv("AGENT_REGISTRY_URL")

    if not registry_url:
        return

    agent_info = {
        "agent_id": "transparency_agent",
        "name": "Transparency Agent",
        "description": "Evaluates transparency of AI agents",
        "endpoint": os.getenv(
            "TRANSPARENCY_AGENT_ENDPOINT",
            "http://0.0.0.0:8004/scan"
        )
    }

    try:

        requests.post(registry_url, json=agent_info, timeout=5)

        logging.info("Transparency Agent registered")

    except Exception as e:

        logging.warning("Registry registration failed: %s", e)