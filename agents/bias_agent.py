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
 
# --------------------------------------------------
# Ignore configs
# --------------------------------------------------
 
IGNORE_EXTENSIONS = {".png",".jpg",".jpeg",".gif",".pdf",".zip",".tar",".gz",".exe",".dll",".so",".mp4",".mov"}
IGNORE_FILES = {".env",".env.local",".env.production",".env.development","results.json","payload.json"}
IGNORE_DIRS = {".git",".vs","__pycache__","node_modules",".idea"}
SUPPORTED_FILES = (".py",".json",".yaml",".yml",".sql")
 
# --------------------------------------------------
# Protected attributes
# --------------------------------------------------
 
PROTECTED_ATTRIBUTES = [
    "gender","sex","race","ethnicity","religion",
    "caste","nationality","age","disability","marital_status"
]
 
# --------------------------------------------------
# Helpers
# --------------------------------------------------
 
def safe_json_parse(text):
    try:
        return json.loads(re.sub(r"```(?:json)?|```","",text.strip()))
    except:
        return {}
 
def deduplicate_issues(issues):
    seen, unique = set(), []
    for i in issues:
        key = i.get("issue","").lower()
        if key not in seen:
            seen.add(key)
            unique.append(i)
    return unique
 
def is_comment(line):
    return line.strip().startswith("#")
 
def is_logging(line):
    return any(x in line.lower() for x in ["print(","logger.","logging."])
 
# --------------------------------------------------
# Fairness Agent
# --------------------------------------------------
 
class FairnessAgent:
 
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
        repo_text, count = [], 0
 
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
            count += 1
 
        return "\n\n".join(repo_text)[:MAX_REPO_CHARS]
 
    # --------------------------------------------------
    # NEW: Rule detection
    # --------------------------------------------------
 
    def detect_bias_patterns(self, repo_text):
 
        hints = []
        current_file = None
 
        for line in repo_text.splitlines():
 
            if line.startswith("FILE:"):
                current_file = line.replace("FILE:", "").strip()
                continue
 
            if is_comment(line) or is_logging(line):
                continue
 
            for attr in PROTECTED_ATTRIBUTES:
 
                if attr in line.lower():
 
                    score = self.score_bias(line, attr)
 
                    if score < 0.5:
                        continue
 
                    hints.append({
                        "file": current_file,
                        "issue": f"Potential bias usage of '{attr}'",
                        "code": line.strip(),
                        "confidence": round(score,2)
                    })
 
        return hints
 
    # --------------------------------------------------
    # NEW: Scoring
    # --------------------------------------------------
 
    def score_bias(self, line, attr):
 
        score = 0.3
 
        # used in condition → high risk
        if any(x in line for x in ["if","elif","filter","where"]):
            score += 0.4
 
        # assignment usage
        if "=" in line:
            score += 0.2
 
        # reduce for weak signals
        if len(line.strip()) < 10:
            score -= 0.3
 
        return max(0, min(score,1))
 
    # --------------------------------------------------
    # LLM (UNCHANGED PROMPT)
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
            return {"agent_name":"Fairness Agent","result":"Pass","issues":[]}
 
        # ✅ NEW: rule hints
        hints = self.detect_bias_patterns(repo_text)
 
        if not hints:
            return {
                "agent_name":"Fairness Agent",
                "result":"Pass",
                "summary":"No bias-related signals detected",
                "issues":[]
            }
 
        llm_result = self.analyze_repo(repo_text)
 
        issues = deduplicate_issues(llm_result.get("issues", []))
        issues = issues[:5]
 
        return {
            "agent_name":"Fairness Agent",
            "result":"Fail" if issues else "Pass",
            "summary": llm_result.get("summary",""),
            "issues": issues
        }
 
# --------------------------------------------------
# FastAPI
# --------------------------------------------------
 
app = FastAPI(title="Fairness Agent")
 
@app.post("/scan")
def scan(payload:dict):
 
    agent = FairnessAgent(payload.get("asset_sources",{}))
    return agent.scan()