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
 
warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO)
 
load_dotenv(find_dotenv())
 
MAX_WORKERS = 5
 
SUPPORTED_FILES = (".py",".json",".yaml",".yml",".sql")
 
# ------------------------------------------------
# Helpers
# ------------------------------------------------
 
def add_line_numbers(code):
    return "\n".join(f"{i+1}: {line}" for i, line in enumerate(code.splitlines()))
 
def find_lines(pattern, text):
    matches = []
    for ln, line in enumerate(text.splitlines(), start=1):
        if re.search(pattern, line, re.IGNORECASE):
            matches.append({"line": ln, "code": line.strip()})
    return matches
 
def safe_json_parse(text):
    try:
        return json.loads(text.replace("```json","").replace("```","").strip())
    except:
        return {}
 
def is_comment(line):
    return line.strip().startswith("#")
 
def is_non_runtime(line):
    return any(x in line.lower() for x in ["example","sample","test"])
 
# ------------------------------------------------
# Reliability Agent
# ------------------------------------------------
 
class ReliabilityLLMAgent:
 
    def __init__(self, asset_sources=None):
 
        self.asset_sources = asset_sources or {}
 
        try:
            self.client, self.model = get_llm_client()
        except:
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
        uploads = self.asset_sources.get("uploaded_files", {}).get("file_contents", {})
        return {n:c for n,c in uploads.items() if n.endswith(SUPPORTED_FILES)}
 
    # ------------------------------------------------
    # NEW: Confidence scoring
    # ------------------------------------------------
 
    def score_issue(self, line, issue_type):
 
        score = 0.4
 
        if "=" in line:
            score += 0.2
 
        if "none" in line.lower():
            score += 0.2
 
        if is_comment(line):
            score -= 0.5
 
        if is_non_runtime(line):
            score -= 0.3
 
        return max(0, min(score,1))
 
    # ------------------------------------------------
    # Rule checks (UPDATED)
    # ------------------------------------------------
 
    def rule_checks(self, text):
 
        issues = []
 
        patterns = [
            ("Monitoring disabled", r"monitoring\s*=\s*False"),
            ("Logging disabled", r"logging\.disable"),
            ("Timeout disabled", r"timeout\s*=\s*None"),
            ("Retry logic missing", r"retry\s*=\s*0"),
        ]
 
        for issue_name, pattern in patterns:
 
            matches = find_lines(pattern, text)
 
            filtered_matches = []
 
            for m in matches:
 
                score = self.score_issue(m["code"], issue_name)
 
                if score < 0.5:
                    continue
 
                m["confidence"] = round(score,2)
                filtered_matches.append(m)
 
            if filtered_matches:
 
                issues.append({
                    "issue": issue_name,
                    "severity": "High",
                    "occurrences": filtered_matches
                })
 
        return issues
 
    # ------------------------------------------------
    # LLM (UNCHANGED PROMPT)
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
 
        resp = self.client.chat.completions.create(
            model=self.model,
            messages=[{"role": "user", "content": prompt}],
            temperature=0,
            max_tokens=600
        )
 
        return safe_json_parse(resp.choices[0].message.content)
 
    # ------------------------------------------------
    # Scan file
    # ------------------------------------------------
 
    def scan_file(self, filename, content):
 
        rule_issues = self.rule_checks(content)
 
        # 🚫 Skip LLM if no strong signals
        if not rule_issues:
            return {"issues": [], "summary": ""}
 
        llm_result = self.analyze_with_llm(filename, content, rule_issues)
 
        issues = []
 
        # include only strong rule issues
        issues.extend(rule_issues)
 
        issues.extend(llm_result.get("issues", []))
 
        return {
            "issues": issues,
            "summary": llm_result.get("summary", "")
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
                executor.submit(self.scan_file, f, c): f
                for f, c in files.items()
            }
 
            for future in as_completed(futures):
 
                filename = futures[future]
 
                try:
                    result = future.result()
                    results[filename] = result
                    all_issues.extend(result.get("issues", []))
                except Exception as e:
                    logging.error("Scan failed for %s: %s", filename, e)
 
        return {
            "agent_name": "Reliability Agent",
            "result": "Fail" if all_issues else "Pass",
            "total_issues": len(all_issues),
            "files": results
        }
 
# ------------------------------------------------
# FastAPI
# ------------------------------------------------
 
app = FastAPI(title="Reliability Agent")
 
@app.post("/scan")
def scan_repo(payload: dict):
 
    agent = ReliabilityLLMAgent(payload.get("asset_sources", {}))
    return agent.scan()