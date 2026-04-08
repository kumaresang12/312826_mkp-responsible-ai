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

# Ignore configs

# --------------------------------------------------
 
IGNORE_EXTENSIONS = {".db",".sqlite",".vsidx",".idx",".log",".lock"}

IGNORE_FILES = {".env",".env.local",".env.production",".env.development","results.json","payload.json"}

IGNORE_DIRS = {".git",".vs","__pycache__","node_modules",".idea","CopilotIndices","FileContentIndex"}
 
# --------------------------------------------------

# Patterns

# --------------------------------------------------
 
AI_CALL_PATTERNS = [

    "chat.completions.create",

    "model.predict",

    "llm(",

    "pipeline(",

    "generate("

]
 
DECISION_PATTERNS = [

    "if ",

    "deny",

    "reject",

    "block",

    "approve",

    "allow"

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
 
def is_logging(line):

    return any(x in line.lower() for x in ["print(","logger.","logging."])
 
def is_config_line(line):

    return any(x in line.lower() for x in ["config","env","settings"])
 
# ✅ NEW: Behavior-based filtering (replaces filename ignore)

def is_scanner_logic(line):

    return any(x in line.lower() for x in [

        "pattern =",

        "re.compile",

        "regex",

        "detect_",

        "scan(",

        "analyze_repo",

        "rule_checks",

        "llm",

        "agent",

        "prompt"

    ])
 
# --------------------------------------------------

# Transparency Agent

# --------------------------------------------------
 
class TransparencyAgent:
 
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
 
            if ext in IGNORE_EXTENSIONS:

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
 
    def detect_transparency_patterns(self, repo_text):
 
        hints = []

        current_file = None

        lines = repo_text.splitlines()
 
        for i, line in enumerate(lines):
 
            if line.startswith("FILE:"):

                current_file = line.replace("FILE:", "").strip()

                continue
 
            # Skip non-relevant lines

            if is_logging(line) or is_config_line(line) or is_scanner_logic(line):

                continue
 
            # Detect AI usage

            if any(p in line for p in AI_CALL_PATTERNS):
 
                # Look ahead window for decision logic

                window = " ".join(lines[i:i+5])
 
                if any(p in window for p in DECISION_PATTERNS):
 
                    score = self.score_transparency(line, window)
 
                    if score < 0.5:

                        continue
 
                    hints.append({

                        "file": current_file,

                        "issue": "AI decision flow affecting application behavior",

                        "code": line.strip(),

                        "confidence": round(score, 2)

                    })
 
        return hints
 
    # --------------------------------------------------

    # NEW: Confidence scoring

    # --------------------------------------------------
 
    def score_transparency(self, line, context):
 
        score = 0.4
 
        if "if" in context:

            score += 0.3
 
        if any(x in context for x in ["deny","reject","block","approve","allow"]):

            score += 0.3
 
        if len(context.strip()) < 20:

            score -= 0.3
 
        return max(0, min(score, 1))
 
    # --------------------------------------------------

    # LLM (UNCHANGED PROMPT)

    # --------------------------------------------------
 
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

                "agent_name": "Transparency Agent",

                "result": "Pass",

                "summary": "No valid repository files detected",

                "issues": []

            }
 
        # ✅ Rule + scoring layer

        hints = self.detect_transparency_patterns(repo_text)
 
        # 🚫 No strong signals → skip LLM

        if not hints:

            return {

                "agent_name": "Transparency Agent",

                "result": "Pass",

                "summary": "No AI decision logic affecting system behavior detected",

                "issues": []

            }
 
        llm_result = self.analyze_repo(repo_text)
 
        issues = deduplicate_issues(llm_result.get("issues", []))

        issues = issues[:5]
 
        return {

            "agent_name": "Transparency Agent",

            "result": "Fail" if issues else "Pass",

            "summary": llm_result.get("summary", ""),

            "issues": issues

        }
 
# --------------------------------------------------

# FastAPI

# --------------------------------------------------
 
app = FastAPI(title="Transparency Agent")
 
@app.post("/scan")

def scan(payload: dict):

    agent = TransparencyAgent(payload.get("asset_sources", {}))

    return agent.scan()
 