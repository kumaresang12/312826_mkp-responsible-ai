import os
import re
import json
import logging
import warnings
import requests
import math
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
# Ignore configs
# --------------------------------------------------
 
IGNORE_EXTENSIONS = {".png",".jpg",".jpeg",".gif",".pdf",".zip",".tar",".gz",".exe",".dll",".so",".mp4",".mov"}
IGNORE_FILES = {".env",".env.local",".env.production",".env.development","results.json","payload.json"}
IGNORE_DIRS = {".git",".vs","__pycache__","node_modules",".idea","CopilotIndices","FileContentIndex"}
SUPPORTED_FILES = (".py",".json",".yaml",".yml",".sql")
 
AGENT_FILES = {
    "privacy_agent.py","security_agent.py","bias_agent.py",
    "fairness_agent.py","transparency_agent.py","reliability_agent.py"
}
 
# --------------------------------------------------
# PII patterns
# --------------------------------------------------
 
PII_PATTERNS = [
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "Email address exposure"),
    (r"\b\d{10,15}\b", "Phone number exposure"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN exposure"),
    (r"\b(?:\d[ -]*?){13,16}\b", "Credit card exposure"),
    (r"\b(?!127\.0\.0\.1)(?!0\.0\.0\.0)(?!192\.168\.)(?!10\.)(?:\d{1,3}\.){3}\d{1,3}\b", "Public IP exposure"),
    (r"\b\d{12}\b", "Aadhaar exposure"),
    (r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "PAN exposure"),
]
 
PLACEHOLDER_EMAIL_DOMAINS = ["example.com","example.org","example.net","test.com","localhost"]
 
# --------------------------------------------------
# Helpers
# --------------------------------------------------
 
def is_agent_file(file_name):
    return os.path.basename(file_name).lower() in AGENT_FILES
 
def is_regex_pattern(line):
    return any(x in line.lower() for x in ["regex","pattern","re.compile","re.search","r\""])
 
def is_logging_statement(line):
    return any(x in line.lower() for x in ["print(","logger.","logging.","log."])
 
def is_safe_auth_usage(line):
    return any(x in line.lower() for x in [
        "os.getenv","load_dotenv","authorization","bearer","requests.post"
    ])
 
def is_infrastructure_ip(line):
    return any(ip in line for ip in ["0.0.0.0","0.0.0.0","localhost"])
 
# ------------------ NEW ------------------
 
PLACEHOLDER_KEYWORDS = ["test","dummy","sample","example","placeholder","fake","xxxx","12345"]
 
def is_placeholder(value: str):
    return any(p in value.lower() for p in PLACEHOLDER_KEYWORDS)
 
def calculate_entropy(s: str):
    prob = [float(s.count(c))/len(s) for c in dict.fromkeys(list(s))]
    return -sum([p * math.log2(p) for p in prob])
 
def is_high_entropy(value: str):
    return len(value) > 8 and calculate_entropy(value) > 3.0
 
# --------------------------------------------------
# JSON + Dedup
# --------------------------------------------------
 
def safe_json_parse(text):
    try:
        return json.loads(re.sub(r"```(?:json)?|```","",text.strip()))
    except:
        return {}
 
def deduplicate_issues(issues):
    seen, unique = set(), []
    for i in issues:
        key = (i.get("file"), i.get("issue"))
        if key not in seen:
            seen.add(key)
            unique.append(i)
    return unique
 
# --------------------------------------------------
# Privacy Agent
# --------------------------------------------------
 
class PrivacyAgent:
 
    def __init__(self, asset_sources=None):
        self.asset_sources = asset_sources or {}
 
        try:
            self.client, self.model = get_llm_client()
        except:
            self.client = AzureOpenAI(
                api_key=os.getenv("AZURE_OPENAI_API_KEY"),
                api_version=os.getenv("AZURE_OPENAI_API_VERSION"),
                azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT")
            )
            self.model = os.getenv("AZURE_OPENAI_DEPLOYMENT_NAME")
 
    # --------------------------------------------------
    # Collect repo
    # --------------------------------------------------
 
    def collect_repo(self):
 
        uploads = self.asset_sources.get("uploaded_files", {}).get("file_contents", {})
        repo_text, file_map, count = [], {}, 0
 
        for name, content in uploads.items():
 
            if count >= MAX_FILES:
                break
 
            filename = os.path.basename(name)
            ext = os.path.splitext(filename)[1].lower()
 
            if ext not in SUPPORTED_FILES or ext in IGNORE_EXTENSIONS:
                continue
            if filename in IGNORE_FILES:
                continue
            if any(d in name for d in IGNORE_DIRS):
                continue
 
            repo_text.append(f"FILE: {name}\n{content[:MAX_FILE_CHARS]}")
            file_map[name] = content
            count += 1
 
        return "\n\n".join(repo_text)[:MAX_REPO_CHARS], file_map
 
    # --------------------------------------------------
    # NEW: Confidence scoring
    # --------------------------------------------------
 
    def score_pii(self, line, value, file_name):
 
        score = 0.4
 
        if not is_placeholder(value):
            score += 0.2
 
        if is_high_entropy(value):
            score += 0.2
 
        if "test" in file_name.lower():
            score -= 0.4
 
        if is_logging_statement(line):
            score -= 0.5
 
        if is_safe_auth_usage(line):
            score -= 0.5
 
        return max(0, min(score, 1))
 
    # --------------------------------------------------
    # Rule checks (UPDATED)
    # --------------------------------------------------
 
    def rule_checks(self, file_map):
 
        issues = []
 
        for file_name, content in file_map.items():
 
            if is_agent_file(file_name):
                continue
 
            for line in content.splitlines():
 
                if is_regex_pattern(line):
                    continue
 
                if is_infrastructure_ip(line):
                    continue
 
                for pattern, message in PII_PATTERNS:
 
                    match = re.search(pattern, line, re.IGNORECASE)
 
                    if not match:
                        continue
 
                    value = match.group()
 
                    if "@" in value:
                        domain = value.split("@")[-1].lower()
                        if domain in PLACEHOLDER_EMAIL_DOMAINS:
                            continue
 
                    if is_placeholder(value):
                        continue
 
                    score = self.score_pii(line, value, file_name)
 
                    if score < 0.5:
                        continue
 
                    issues.append({
                        "file": file_name,
                        "issue": message,
                        "code": line.strip(),
                        "confidence": round(score,2),
                        "recommendation": "Remove or mask sensitive personal information."
                    })
 
        return issues
 
    # --------------------------------------------------
    # LLM (YOUR PROMPT - UNCHANGED)
    # --------------------------------------------------
 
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
 
        repo_text, file_map = self.collect_repo()
 
        if not repo_text:
            return {"agent_name":"Privacy Agent","verdict":"Pass","issues":[]}
 
        rule_issues = self.rule_checks(file_map)
 
        if not rule_issues:
            return {
                "agent_name":"Privacy Agent",
                "verdict":"Pass",
                "summary":"No high-confidence PII detected",
                "issues":[]
            }
 
        llm_result = self.analyze_repo(repo_text, rule_issues)
 
        issues = rule_issues + llm_result.get("issues", [])
        issues = deduplicate_issues(issues)
 
        # final confidence filter
        issues = [i for i in issues if i.get("confidence", 0.7) >= 0.5]
 
        issues = issues[:MAX_RETURNED_ISSUES]
 
        return {
            "agent_name":"Privacy Agent",
            "verdict":"Fail" if issues else "Pass",
            "summary": llm_result.get("summary",""),
            "issues": issues
        }
 
# --------------------------------------------------
# FastAPI
# --------------------------------------------------
 
app = FastAPI(title="Privacy Agent")
 
@app.post("/scan")
def scan(payload: dict):
    agent = PrivacyAgent(payload.get("asset_sources", {}))
    return agent.scan()