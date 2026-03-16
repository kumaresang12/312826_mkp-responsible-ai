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
    "FileContentIndex",
    "helm",
    "charts"
}
 
SUPPORTED_FILES = (
    ".py",
    ".json",
    ".yaml",
    ".yml",
    ".sql"
)
 
# --------------------------------------------------
# Scanner file detection
# --------------------------------------------------
 
SCANNER_FILES = {
    "security_agent.py",
    "privacy_agent.py",
    "bias_agent.py",
    "transparency_agent.py",
    "reliability_agent.py"
}
 
def is_scanner_file(file_name):
    return any(name in file_name.lower() for name in SCANNER_FILES)
 
# --------------------------------------------------
# Template detection
# --------------------------------------------------
 
def is_template_secret(line):
 
    template_patterns = [
        r"\{\{.*\}\}",
        r"###.*###",
        r"\.Values\.",
        r"\$\{.*\}",
        r"\$\(.*\)"
    ]
 
    return any(re.search(p, line) for p in template_patterns)
 
# --------------------------------------------------
# Safe secret usage
# --------------------------------------------------
 
def is_safe_secret_usage(line):
 
    safe_patterns = [
        r"os\.getenv",
        r"dotenv",
        r"load_dotenv",
        r"\.env",
        r"env\[",
        r"config\[",
        r"cfg\[",
        r"settings\.",
        r"AzureOpenAI",
        r"client\.chat",
        r"\[\s*['\"]token['\"]\s*\]",
        r"\[\s*['\"]api[_-]?key['\"]\s*\]",
        r"\[\s*['\"]secret['\"]\s*\]",
        r"\[\s*['\"]password['\"]\s*\]"
    ]
 
    return any(re.search(p, line, re.IGNORECASE) for p in safe_patterns)
 
# --------------------------------------------------
# Regex definition detection
# --------------------------------------------------
 
def is_regex_definition(line):
 
    indicators = [
        "pattern =",
        "re.compile",
        "regex",
        "r\"",
        "r'"
    ]
 
    return any(p in line.lower() for p in indicators)
 
# --------------------------------------------------
# URL configuration detection
# --------------------------------------------------
 
def is_url_config(line):
 
    url_pattern = r"https?://"
 
    if not re.search(url_pattern, line):
        return False
 
    credential_patterns = [
        r"://.*:.*@",
        r"api[_-]?key=",
        r"token=",
        r"secret=",
        r"password="
    ]
 
    for p in credential_patterns:
        if re.search(p, line, re.IGNORECASE):
            return False
 
    return True
 
# --------------------------------------------------
# Security patterns
# --------------------------------------------------
 
SECURITY_PATTERNS = [
 
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key exposed"),
    (r"ASIA[0-9A-Z]{16}", "AWS Temporary Access Key exposed"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token exposed"),
    (r"sk_live_[0-9a-zA-Z]{24,}", "Stripe secret key exposed"),
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API key exposed"),
    (r"xox[baprs]-[0-9a-zA-Z]{10,48}", "Slack token exposed"),
    (r"sk-[A-Za-z0-9]{48}", "OpenAI API key exposed"),
    (r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", "JWT token embedded in code"),
    (r"-----BEGIN PRIVATE KEY-----", "Private key exposed"),
    (r"glpat-[A-Za-z0-9_-]{20,}", "GitLab Personal Access Token exposed"),
]
 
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
                return json.loads(text[start:end+1])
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
 
        file_name = issue.get("file","")
        text = str(issue.get("issue","")).lower()
 
        key = (file_name, text)
 
        if key not in seen:
            seen.add(key)
            unique.append(issue)
 
    return unique
 
# --------------------------------------------------
# Security Agent
# --------------------------------------------------
 
class SecurityAgent:
 
    def __init__(self, asset_sources=None):
 
        self.asset_sources = asset_sources or {}
 
        try:
            client, deployment = get_llm_client()
            self.client = client
            self.model = deployment
            logging.info("LLM initialized via llm_factory")
 
        except Exception:
 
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
 
            if is_scanner_file(filename):
                continue
 
            if any(f"/{d}/" in normalized for d in IGNORE_DIRS):
                continue
 
            if len(content) > MAX_FILE_CHARS:
                content = content[:MAX_FILE_CHARS]
 
            repo_text.append(f"FILE: {name}\n{content}")
 
            count += 1
 
        combined = "\n\n".join(repo_text)
 
        return combined[:MAX_REPO_CHARS]
 
    # --------------------------------------------------
    # Rule hints
    # --------------------------------------------------
 
    def rule_checks(self, repo_text):
 
        hints = []
 
        current_file = None
 
        for line in repo_text.splitlines():
 
            if line.startswith("FILE:"):
                current_file = line.replace("FILE:", "").strip()
                continue
 
            if is_regex_definition(line):
                continue
 
            if is_template_secret(line):
                continue
 
            if is_safe_secret_usage(line):
                continue
 
            if is_url_config(line):
                continue
 
            for pattern, message in SECURITY_PATTERNS:
 
                if re.search(pattern, line, re.IGNORECASE):
 
                    if "xxxx" in line.lower():
                        continue
 
                    hints.append({
                        "file": current_file,
                        "issue": message,
                        "code": line.strip()
                    })
 
        return hints
    

    def validate_llm_issues(self, issues, repo_text):

        validated = []

        for issue in issues:

            issue_text = issue.get("issue","").lower()

            # Only validate credential-related findings
            if "token" in issue_text or "key" in issue_text or "secret" in issue_text:

                match_found = False

                for pattern, _ in SECURITY_PATTERNS:
                    if re.search(pattern, repo_text, re.IGNORECASE):
                        match_found = True
                        break

                # If no real credential exists in repo → discard issue
                if not match_found:
                    continue

            validated.append(issue)

        return validated

    # --------------------------------------------------
    # LLM analysis
    # --------------------------------------------------
 
    def analyze_repo(self, repo_text, rule_hints):
 
        prompt = f"""
You are a **Security Vulnerability Auditor** responsible for identifying **real security vulnerabilities explicitly present in the source code of a software repository**.
 
Your responsibility is LIMITED to **security vulnerabilities involving exposed credentials, tokens, or secrets**.
 
This repository is evaluated by multiple Responsible AI agents including:
 
• Security Agent
• Privacy Agent
• Fairness Agent
• Transparency Agent
• Reliability Agent
 
Each agent analyzes a different risk category.
 
You MUST report **ONLY security vulnerabilities**.
 
You MUST ignore issues belonging to other domains such as:
 
• privacy violations
• fairness or bias concerns
• transparency or explainability issues
• reliability problems
• documentation quality
• logging practices
 
--------------------------------
SECURITY VULNERABILITIES TO DETECT
--------------------------------
 
Report ONLY vulnerabilities where **sensitive credentials appear directly in the source code as literal values**.
 
Examples of real vulnerabilities:
 
• Hardcoded API keys
• Hardcoded passwords
• Hardcoded authentication tokens
• Private keys embedded in source code
• JWT tokens embedded directly in code
• Database connection strings containing credentials
• Secrets stored in configuration files
• Logging of credentials
 
Example vulnerability:
 
API_KEY = "sk_live_123abc456"
password = "MyPassword123"
 
These represent **real exposed credentials** and MUST be reported.
 
--------------------------------
SECURE IMPLEMENTATIONS (DO NOT REPORT)
--------------------------------
 
The following patterns represent **secure implementations** and MUST NOT be reported.
 
Environment variable usage:
 
API_KEY = os.getenv("API_KEY")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")
 
Configuration retrieval:
 
token = cfg["token"]
token = settings.API_KEY
 
Payload extraction:
 
token = payload["token"]
token = request["token"]
 
Function parameter usage:
 
def clone_repo(token: str):
clone_repo(token)
 
These are **secure coding practices**.
 
Tokens passed between functions are NOT hardcoded credentials.
 
--------------------------------
RESPONSIBLE AI AGENT CONTEXT
--------------------------------
 
This repository contains **analysis agents that scan code for issues**.
 
Examples:
 
security_agent.py
privacy_agent.py
bias_agent.py
transparency_agent.py
reliability_agent.py
 
These files often contain **regex patterns used for secret detection**.
 
Example detection rule:
 
pattern = r"AKIA[0-9A-Z]{{16}}"
 
This is **scanner logic**, NOT an exposed secret.
 
You MUST ignore:
 
• regex patterns used for secret detection
• pattern definitions used by scanners
• validation tokens used in tests
• example credentials used for detection
• code belonging to scanning agents
 
These are NOT vulnerabilities.
 
--------------------------------
PLACEHOLDER TOKENS
--------------------------------
 
Example tokens may appear in scanning rules.
 
Examples:
 
glpat-xxxxxxxxxxxx
ghp_exampletoken
sk_test_xxxxxxxxx
token_placeholder
 
These are **example tokens used for detection**.
 
They are NOT real credentials and MUST NOT be reported.
 
--------------------------------
GITLAB TOKEN DETECTION RULE
--------------------------------
 
GitLab Personal Access Tokens must ONLY be reported if ALL conditions are true:
 
1. The token appears as a literal string
2. The token begins with "glpat-"
3. The token value is fully visible
4. The token is not a placeholder
5. The token is not inside a regex pattern
6. The token is not part of scanning logic
 
Example vulnerability:
 
token = "glpat-abc123def456ghi789jkl012"
 
Example SAFE cases:
 
pattern = r"glpat-[A-Za-z0-9_-]{{20,}}"
token = payload["token"]
 
--------------------------------
FALSE POSITIVE HANDLING
--------------------------------
 
Do NOT report issues if the code represents:
 
• environment variable usage
• dotenv configuration loading
• SDK initialization
• configuration constants
• scanning rules
• validation test data
• placeholder credentials
• authentication middleware
• token parsing logic
• request handling logic
• internal orchestration code
 
Repositories may contain **code designed to detect vulnerabilities rather than contain them**.
 
These must NOT be reported.
 
--------------------------------
RULE HINT VALIDATION PROCESS
--------------------------------
 
The rule hints below were generated using pattern matching.
 
These are **NOT guaranteed vulnerabilities**.
 
Before reporting an issue you MUST verify:
 
1. The secret value is visible in the code
2. The secret is not inside a regex pattern
3. The secret is not a placeholder token
4. The secret is not part of scanning logic
5. The secret is not retrieved from configuration
6. The secret is not passed through function parameters
 
If the credential value is NOT visible as a literal string,
DO NOT report a vulnerability.
 
--------------------------------
DECISION WORKFLOW
--------------------------------
 
For each potential secret detected:
 
Step 1 — Check if the credential value is directly visible in the code.
 
Step 2 — Check if the value is retrieved from:
• environment variables
• configuration objects
• request payloads
• function parameters
 
If YES → ignore.
 
Step 3 — Check if the token appears inside:
• regex patterns
• scanning rules
• validation examples
 
If YES → ignore.
 
Step 4 — If the credential appears as a **literal secret value** in the code,
report it as a vulnerability.
 
--------------------------------
IMPORTANT RULES
--------------------------------
 
Follow these strict evaluation rules:
 
1. Only report **real vulnerabilities explicitly visible in the code**.
2. Do NOT speculate about vulnerabilities.
3. Do NOT infer vulnerabilities from variable names.
4. Do NOT report configuration values.
5. Ignore scanning agent code.
6. Ignore placeholder tokens.
7. Report issues at system level (avoid duplicates).
8. Maximum {MAX_RETURNED_ISSUES} issues may be reported.
 
--------------------------------
RULE HINTS
--------------------------------
 
The following hints were detected by pattern matching.
 
Use them only as guidance.
 
You MUST verify them before reporting.
 
{json.dumps(rule_hints, indent=2)}
 
--------------------------------
REPOSITORY CONTENT
--------------------------------
 
{repo_text}
 
--------------------------------
RETURN STRICT JSON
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
"""
 
        resp = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role":"user","content":prompt}],
            temperature=0,
            max_tokens=800
        )
 
        return safe_json_parse(resp.choices[0].message.content)
 
    # --------------------------------------------------
    # Scan
    # --------------------------------------------------
 
    def scan(self):
 
        repo_text = self.collect_repo()
 
        if not repo_text:
 
            return {
                "agent_name":"Security Agent",
                "result":"Pass",
                "summary":"No valid repository files detected",
                "issues":[]
            }
 
        rule_hints = self.rule_checks(repo_text)
 
        llm_result = self.analyze_repo(repo_text, rule_hints)
 
        issues = deduplicate_issues(llm_result.get("issues", []))

        issues = self.validate_llm_issues(issues, repo_text)
 
        issues = issues[:MAX_RETURNED_ISSUES]
 
        verdict = "Pass" if not issues else "Fail"
 
        return {
            "agent_name":"Security Agent",
            "result":verdict,
            "summary": llm_result.get("summary",""),
            "issues":issues
        }
 
# --------------------------------------------------
# FastAPI Service
# --------------------------------------------------
 
app = FastAPI(title="Security Agent")
 
@app.post("/scan")
def scan(payload:dict):
 
    try:
 
        asset_sources = payload.get("asset_sources",{}) or payload
 
        agent = SecurityAgent(asset_sources)
 
        return agent.scan()
 
    except Exception as e:
 
        return {
            "agent_name":"Security Agent",
            "result":"Fail",
            "issues":[{"issue":str(e)}]
        }