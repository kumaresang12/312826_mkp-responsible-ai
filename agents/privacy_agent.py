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
MAX_RETURNED_ISSUES = 5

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
    "CopilotIndices",
    "FileContentIndex"
}

SUPPORTED_FILES = (
    ".py",
    ".json",
    ".yaml",
    ".yml",
    ".sql"
)

# --------------------------------------------------
# Skip scanning agent files
# --------------------------------------------------

AGENT_FILES = {
    "privacy_agent.py",
    "security_agent.py",
    "bias_agent.py",
    "fairness_agent.py",
    "transparency_agent.py",
    "reliability_agent.py"
}

# --------------------------------------------------
# Privacy patterns (PII detection)
# --------------------------------------------------

PII_PATTERNS = [

    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "Email address exposure"),
    (r"\b\d{10,15}\b", "Phone number exposure"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN exposure"),
    (r"\b(?:\d[ -]*?){13,16}\b", "Credit card exposure"),

    (r"\b(?!127\.0\.0\.1)(?!0\.0\.0\.0)(?!192\.168\.)(?!10\.)(?:\d{1,3}\.){3}\d{1,3}\b",
     "Public IP address exposure"),

    (r"\b\d{12}\b", "Aadhaar number exposure"),
    (r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "PAN number exposure"),

    (r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "JWT token exposure"),

    (r"Bearer\s+[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+",
     "Bearer token exposure"),
]

# --------------------------------------------------
# False Positive Helpers
# --------------------------------------------------

SAFE_INFRA_IPS = [
    "0.0.0.0",
    "0.0.0.0",
    "localhost"
]

SAFE_AUTH_PATTERNS = [
    r'cfg\["token"\]',
    r'cfg\["api_key"\]',
    r"os\.getenv",
    r"load_dotenv",
    r"AzureOpenAI",
    r"requests\.post",
    r"Authorization",
    r"Bearer\s*\"",
    r"startswith\(\"Bearer",
]

LOG_PATTERNS = [
    r"print\(",
    r"logger\.",
    r"logging\.",
    r"log\.",
]

PLACEHOLDER_EMAIL_DOMAINS = [
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "localhost"
]
# --------------------------------------------------
# Regex detection protection
# --------------------------------------------------

def is_regex_pattern(line):
    return (
        "regex" in line.lower()
        or "pattern" in line.lower()
        or "re.compile" in line
        or "re.search" in line
        or "r\"" in line
    )

def is_logging_statement(line):
    return any(re.search(p, line) for p in LOG_PATTERNS)

def is_safe_auth_usage(line):
    return any(re.search(p, line) for p in SAFE_AUTH_PATTERNS)

def is_infrastructure_ip(line):
    return any(ip in line for ip in SAFE_INFRA_IPS)

def is_agent_file(file_name):
    name = os.path.basename(file_name).lower()
    return name in AGENT_FILES

def is_false_positive(issue_text, file_name, code_line=""):

    if is_logging_statement(code_line):
        return True

    if is_safe_auth_usage(code_line):
        return True

    if is_infrastructure_ip(code_line):
        return True

    if is_regex_pattern(code_line):
        return True

    if file_name.endswith(("llm_config.py", "llm_factory.py")):
        return True

    return False


def filter_false_positives(issues):

    filtered = []

    for issue in issues:

        file_name = issue.get("file", "")
        code_line = issue.get("code", "")

        if not is_false_positive(issue.get("issue", ""), file_name, code_line):
            filtered.append(issue)

    return filtered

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
        text = re.sub(r"[^a-z ]", "", text)
        text = " ".join(text.split())

        key = text[:80]

        if key not in seen:
            seen.add(key)
            unique.append(issue)

    return unique

# --------------------------------------------------
# Privacy Agent
# --------------------------------------------------

class PrivacyAgent:

    def __init__(self, asset_sources=None):

        self.asset_sources = asset_sources or {}

        # --------------------------------------------------
        # LLM initialization (factory first)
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

            cfg = {
                "api_key": os.getenv("AZURE_OPENAI_API_KEY"),
                "endpoint": os.getenv("AZURE_OPENAI_ENDPOINT"),
                "deployment": os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME"),
                "api_version": os.getenv("AZURE_OPENAI_API_VERSION")
            }

            self.client = AzureOpenAI(
                api_key=cfg["api_key"],
                api_version=cfg["api_version"],
                azure_endpoint=cfg["endpoint"]
            )

            self.model = cfg["deployment"]

    # -------------------------------------
    # Collect repository
    # -------------------------------------

    def collect_repo(self):

        uploads = self.asset_sources.get(
            "uploaded_files", {}
        ).get("file_contents", {})

        repo_text = []
        file_map = {}

        count = 0

        for name, content in uploads.items():

            if count >= MAX_FILES:
                break

            normalized = name.replace("\\", "/")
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

            if len(content) > MAX_FILE_CHARS:
                content = content[:MAX_FILE_CHARS]

            repo_text.append(f"FILE: {name}\n{content}")
            file_map[name] = content

            count += 1

        combined = "\n\n".join(repo_text)

        return combined[:MAX_REPO_CHARS], file_map

    # -------------------------------------
    # Rule checks
    # -------------------------------------

    def rule_checks(self, file_map):

        issues = []

        for file_name, content in file_map.items():

            if is_agent_file(file_name):
                continue

            for line in content.splitlines():

                if is_regex_pattern(line):
                    continue

                if is_logging_statement(line):
                    continue

                if is_safe_auth_usage(line):
                    continue

                if is_infrastructure_ip(line):
                    continue

                for pattern, message in PII_PATTERNS:

                    match = re.search(pattern, line, re.IGNORECASE)

                    if match:

                        value = match.group()

                        # Ignore placeholder emails
                        if "@" in value:
                            domain = value.split("@")[-1].lower()
                            if domain in PLACEHOLDER_EMAIL_DOMAINS:
                                continue

                        issues.append({
                            "file": file_name,
                            "issue": message,
                            "code": line.strip(),
                            "recommendation": "Remove or mask sensitive personal information."
                        })

        return issues

    # -------------------------------------
    # LLM analysis
    # -------------------------------------

    def analyze_repo(self, text, rule_issues):

        prompt = f"""
You are a Privacy Code Scanner.

Detect **real personal data exposure explicitly present in the code**.

Only report when actual personal data appears in source code.
This agent detects PERSONAL DATA exposure only.

Credentials, authentication tokens, API keys, and passwords
belong to SECURITY analysis and must NOT be reported here.
Ignore:

• environment variables
• configuration values
• regex patterns used for scanning
• security scanning agents
• localhost or infrastructure values
• example data or placeholders

Authentication flows are NOT privacy violations.

Do NOT report:

• decoding JWT tokens
• extracting user identity fields (email, username, sub)
• storing identity in request context
• assigning user attributes to request.state
• authentication middleware logic

Do NOT report authentication UI or credential input flows.

Examples of safe patterns:

username = st.text_input("GitLab Username")
token = st.text_input("GitLab Personal Access Token")

Collecting credentials through UI forms is part of authentication logic
and is NOT a privacy violation.

Privacy violations only occur when personal data such as email,
phone numbers, Aadhaar numbers, PAN numbers, or credit cards
are exposed directly in the source code.
Return STRICT JSON:

{{
"issues":[
{{"file":"","issue":"","recommendation":""}}
],
"summary":""
}}

Rule findings:
{json.dumps(rule_issues, indent=2)}

Repository:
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

        repo_text, file_map = self.collect_repo()

        if not repo_text:

            return {
                "agent_name": "Privacy Agent",
                "verdict": "Pass",
                "summary": "No valid repository files detected",
                "issues": []
            }

        rule_issues = self.rule_checks(file_map)

        llm_result = self.analyze_repo(repo_text, rule_issues)

        issues = rule_issues + llm_result.get("issues", [])

        issues = deduplicate_issues(issues)

        issues = filter_false_positives(issues)

        issues = issues[:MAX_RETURNED_ISSUES]

        verdict = "Pass" if not issues else "Fail"

        return {
            "agent_name": "Privacy Agent",
            "verdict": verdict,
            "summary": llm_result.get("summary", ""),
            "issues": issues
        }

# --------------------------------------------------
# FastAPI
# --------------------------------------------------

app = FastAPI(title="Privacy Agent")

@app.post("/scan")
def scan(payload: dict):

    try:

        asset_sources = payload.get("asset_sources", {}) or payload

        agent = PrivacyAgent(asset_sources)

        return agent.scan()

    except Exception as e:

        return {
            "agent_name": "Privacy Agent",
            "verdict": "Fail",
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
        "agent_id": "privacy_agent",
        "name": "Privacy Agent",
        "description": "Detects PII exposure and privacy risks",
        "endpoint": os.getenv(
            "PRIVACY_AGENT_ENDPOINT",
            "http://0.0.0.0:8003/scan"
        )
    }

    try:

        requests.post(registry_url, json=agent_info, timeout=5)

        logging.info("Privacy Agent registered")

    except Exception as e:

        logging.warning("Registry registration failed: %s", e)