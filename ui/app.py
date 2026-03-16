from asyncio.log import logger
import os
import re
import io
import json
import logging
import requests
import pandas as pd
import streamlit as st
import plotly.graph_objects as go
from fpdf import FPDF
import time
import base64
from mcp_client import MCPClient
import asyncio
import requests
from datetime import datetime
import time
 
st.set_page_config(page_title="RAI Sentinel", layout="wide")
 
status_placeholder = st.empty()
progress_placeholder = st.empty()
current_agent_placeholder = st.empty()
 
 
CORE_AGENTS = {}
 
# -------------------------------------------------------
# Streamlit Setup
# -------------------------------------------------------

logging.basicConfig(level=logging.INFO)
 
# Prevent Streamlit from losing state during long fix calls
st.session_state.setdefault("fix_running", False)
 
st.markdown(
    "<h1 style='text-align: center;'>🛡️ RAI- Sentinel</h1>",
    unsafe_allow_html=True
)
st.markdown(
    "<p style='text-align: center; font-size:16px;'>A system that scans and analyzes AI assets to ensure full Responsible AI compliance and governance standards.</p>",
    unsafe_allow_html=True
)
 
# -------------------------------------------------------
# Helper: Inject Line Numbers into Uploaded Files
# -------------------------------------------------------
def add_line_numbers_to_sources(asset_sources):
    new_sources = {"uploaded_files": {"file_names": [], "file_contents": {}}}
    uploaded = asset_sources.get("uploaded_files", {})
    contents = uploaded.get("file_contents", {})
 
    for fname, text in contents.items():
        numbered = []
        for ln, line in enumerate(text.splitlines(), start=1):
            numbered.append(f"{ln}: {line}")
        new_sources["uploaded_files"]["file_names"].append(fname)
        new_sources["uploaded_files"]["file_contents"][fname] = "\n".join(numbered)
 
    return new_sources
 
# 🔧 FIX: Canonical verdict normalization (single definition)
def normalize_result(val, issues=None):
    try:
        s = str(val).strip().lower()
    except Exception:
        return "Fail"
 
    # Any detected issues ⇒ Fail
    if issues:
        return "Fail"
 
    return "Pass" if s == "pass" else "Fail"
 
 
 
# --------------------------------------------------
# CALLBACK HELPERS
# --------------------------------------------------
def send_triggered_event(callback: dict, run_id: str):
    payload = {
        "event": "RAI_AGENT_TRIGGERED",
        "agent": "rai-master",
        "run_id": run_id,
        "status": "triggered",
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }
 
    headers = {"Content-Type": "application/json"}
    if callback.get("auth_token"):
        headers["Authorization"] = f"Bearer {callback['auth_token']}"
 
    try:
        requests.post(callback["url"], json=payload, headers=headers, timeout=3)
    except Exception as e:
        logger.warning("Trigger callback failed: %s", e)
 
# -------------------------------------------------------
# REPORT BUILDERS
# -------------------------------------------------------
def remove_non_latin1(text):
    return re.sub(r"[^\x00-\xff]", "", str(text))
 
 
def build_text_report(results, asset_name):
    lines = []
    lines.append(f"Asset: {asset_name}\n")
    lines.append("Responsible AI Agent Audit Report")
    lines.append("=" * 60 + "\n")
 
    for row in results:
        lines.append(f"Agent: {row['Agent Name']} ({row['Result']})")
        details = row.get('Details', '')
        if isinstance(details, dict):
            summary = details.get('summary', '')
            standards = details.get('standards', [])
            params = details.get('rai_security_parameters_evaluation') or details.get('rai_fairness_parameters_evaluation')
            lines.append(f"Summary: {summary}")
            if standards:
                lines.append(f"Standards: {', '.join(standards)}")
            if params:
                lines.append(f"Parameters: {json.dumps(params)}")
            lines.append("")
        else:
            lines.append(f"Summary: {details}\n")
 
        issues = row.get("Issues", [])
        if issues:
            lines.append("Detected Issues:")
            for idx, iss in enumerate(issues, start=1):
                if isinstance(iss, dict):
                    title = iss.get("issue", f"Issue {idx}")
                    lines.append(f"{idx}. {title}")
 
                    occs = iss.get("occurrences", [])
                    if occs:
                        lines.append("   Occurrences:")
                        for occ in occs:
                            if isinstance(occ, dict):
                                ln = occ.get("line", "")
                                code = occ.get("code", "").strip()
                                actual_ln = ln
                                if code:
                                    match = re.match(r"^(\d+):", code)
                                    if match:
                                        actual_ln = match.group(1)
                                        code = code[len(match.group(0)):].strip()
                                lines.append(f"      Line {actual_ln}: {code}")
                            else:
                                occ_str = str(occ)
                                match = re.match(r"^(\d+):", occ_str)
                                if match:
                                    actual_ln = match.group(1)
                                    code = occ_str[len(match.group(0)):].strip()
                                    lines.append(f"      Line {actual_ln}: {code}")
                                else:
                                    lines.append(f"      {occ}")
                else:
                    lines.append(f"{idx}. {iss}")
            lines.append("")
 
        if row.get("Recommendations"):
            lines.append("Recommendations:")
            for rec in row["Recommendations"]:
                lines.append(f"- {rec}")
 
        lines.append("\n")
 
    return "\n".join(lines)
def build_html_report(results, asset_name):
    rows_html = ""
 
    for row in results:
        color = "#22C55E" if row["Result"] == "Pass" else "#EF4444"
 
        issues_html = ""
        issues = row.get("Issues", [])
        if issues:
            issues_html += "<b>Detected Issues:</b><ul>"
            for iss in issues:
                if isinstance(iss, dict):
                    it = iss.get("issue", "Issue")
                    issues_html += f"<li>{it}<ul>"
 
                    occs = iss.get("occurrences", [])
                    for occ in occs:
                        if isinstance(occ, dict):
                            ln = occ.get("line", "")
                            code = occ.get("code", "")
                            issues_html += f"<li>Line {ln}: {code}</li>"
                        else:
                            issues_html += f"<li>{occ}</li>"
 
                    issues_html += "</ul></li>"
                else:
                    issues_html += f"<li>{iss}</li>"
            issues_html += '</ul>'
 
        rec_html = ""
        if row.get("Recommendations"):
            rec_html = "<ul>" + "".join(
                f"<li>{r}</li>" for r in row["Recommendations"]
            ) + "</ul>"
 
        details = row.get('Details', '')
        details_html = ""
        if isinstance(details, dict):
            summary = details.get('summary', '')
            standards = details.get('standards', [])
            params = details.get('rai_security_parameters_evaluation') or \
                     details.get('rai_fairness_parameters_evaluation')
            details_html += f"<b>Summary:</b> {summary}<br>"
            if standards:
                details_html += f"<b>Standards:</b> {', '.join(standards)}<br>"
            if params:
                details_html += f"<b>Parameters:</b> <pre>{json.dumps(params, indent=2)}</pre>"
        else:
            details_html = f"<b>Summary:</b> {details}<br>"
 
        rows_html += f"""
        <tr>
            <td>{row['Agent Name']}</td>
            <td style="color:{color};font-weight:bold">{row['Result']}</td>
            <td>
                {details_html}
                {issues_html}
                <b>Recommendations:</b>{rec_html}
            </td>
        </tr>
        """
 
    return f"""
    <html><body>
    <h2>RAI Sentinel - Agent Report</h2>
    <p><b>Asset:</b> {asset_name}</p>
    <table border="1" cellspacing="0" cellpadding="6">
        <tr>
            <th>Agent</th>
            <th>Result</th>
            <th>Details</th>
        </tr>
        {rows_html}
    </table>
    </body></html>
    """
 
 
def build_pdf_bytes(text_report):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=10)
    for line in text_report.split("\n"):
        pdf.multi_cell(0, 6, remove_non_latin1(line))
    return io.BytesIO(pdf.output(dest="S").encode("latin1"))
 
 
# -------------------------------------------------------
# SESSION DEFAULTS
# -------------------------------------------------------
_defaults = {
    "asset_sources": None,
    "scm_payload": None,
    "submitted": False,
    "agent_results": None,
    "gitlab_projects": [],
}
for k, v in _defaults.items():
    if k not in st.session_state:
        st.session_state[k] = v
 
 
# -------------------------------------------------------
# INPUT SECTION
# -------------------------------------------------------
st.subheader("Select Asset Input Method")
input_type = st.radio(
    "Choose input method:",
    ("Upload Files", "Git Repository (via MCP)")
)
 
local_asset_sources = {}
 
# ------------------------ Upload Files (UNCHANGED) ------------------------
if input_type == "Upload Files":
    uploaded_files = st.file_uploader("Upload files", accept_multiple_files=True)
    if uploaded_files:
        contents = {
            f.name: f.read().decode("utf-8", errors="ignore")
            for f in uploaded_files
        }
        local_asset_sources["uploaded_files"] = {
            "file_names": list(contents.keys()),
            "file_contents": contents
        }
        st.session_state.asset_sources = local_asset_sources
 
# ------------------------ Repository (via MCP) ------------------------
elif input_type == "Git Repository (via MCP)":
 
    # Clear stale upload state
    st.session_state.pop("asset_sources", None)
 
    st.subheader("🔗 Connect to Repository")
 
    scm_type = st.selectbox(
        "Source Control Provider",
        ["gitlab", "github", "bitbucket"]
    )
 
    repo_url = st.text_input(
        "Repository URL",
        placeholder="https://gitlab.com/org/project"
    )
 
    branch = st.text_input("Branch", value="main")
 
    connection_name = st.text_input(
        "Saved Connection Name",
        placeholder="finance-risk-repo",
        help="Reusable name to store and reuse this repository connection securely."
    )
 
    is_new_connection = st.checkbox(
        "Create new connection (enter token)",
        value=True
    )
 
    pat = None
    if is_new_connection:
        pat = st.text_input(
            "Access Token (PAT)",
            type="password",
            help="Required only the first time to verify and save the connection"
        )
 
        if not pat:
            st.warning("Please enter an access token to create a new connection.")
 
    # Build SCM payload BEFORE submit
    if repo_url and connection_name and (not is_new_connection or pat):
        st.session_state.scm_payload = {
            "scm_type": scm_type,
            "repo": repo_url,
            "branch": branch,
            "config_name": connection_name,
            "token": pat if is_new_connection else None
        }
        st.info("Repository will be fetched securely via MCP when you submit.")
    else:
        st.session_state.pop("scm_payload", None)
 
 
# -------------------------------------------------------
# SUBMIT
# -------------------------------------------------------
 
can_submit = (
    bool(st.session_state.get("asset_sources")) or
    bool(st.session_state.get("scm_payload"))
)
 
if can_submit:
    st.subheader("Select Industry")
 
    industry_options = [
        "Finance & Banking",
        "Healthcare & Life Sciences",
        "Government & Public Sector",
        "Retail & E-Commerce",
        "Manufacturing & Industrial AI",
        "Others"
    ]
 
    selected_industry = st.selectbox(
        "Select the industry for this asset:",
        industry_options,
        key="industry_choice"
    )
 
    other_industry = ""
    if selected_industry == "Others":
        other_industry = st.text_input(
            "If 'Others', please enter the industry name:",
            key="industry_other"
        )
 
    st.session_state.setdefault("metadata", {})
    st.session_state["metadata"]["industry"] = (
        other_industry.strip()
        if selected_industry == "Others" and other_industry
        else selected_industry
    )
 
if st.button("Submit", disabled=not can_submit):
    st.session_state["submitted"] = True
    st.session_state.agent_results = None
 
 
# -------------------------------------------------------
# CONSENT AND MASTER AGENT CALL (SINGLE SOURCE OF TRUTH)
# -------------------------------------------------------
 
if st.session_state.get("submitted", False):
 
    consent = st.radio(
        "Do you want to proceed with RAI Agent execution?",
        ("Yes", "No"),
        index=None
    )
 
    if consent == "No":
        st.warning("Execution Stopped as per user consent...")
        st.stop()
 
    if consent == "Yes" and not st.session_state.get("agent_results"):
        status_placeholder.info("Sending inputs to RAI Master Agent ...")
 
        # --------------------------------------------------
        # STEP 1: BUILD PAYLOAD (ONCE, BEFORE API CALL)
        # --------------------------------------------------
        payload = {
            "metadata": st.session_state.get("metadata", {}),
            "user_consent": True
        }
 
        # Upload Files flow
        if st.session_state.get("asset_sources"):
            payload["asset_sources"] = add_line_numbers_to_sources(
                st.session_state.asset_sources
            )
 
        # MCP Git flow
        elif st.session_state.get("scm_payload"):
            scm = st.session_state.scm_payload
            mcp_client = MCPClient("http://localhost:8002/scm")
 
            files = asyncio.run(
                mcp_client.download_repo(
                    scm_type=scm["scm_type"],
                    repo=scm["repo"],
                    branch=scm["branch"],
                    config_name=scm["config_name"],
                    token=scm.get("token")
                )
            )
 
            payload["asset_sources"] = add_line_numbers_to_sources({
                "uploaded_files": {
                    "file_names": list(files.keys()),
                    "file_contents": files
                }
            })
 
        else:
            st.error("No valid input provided.")
            st.stop()
 
        # --------------------------------------------------
        # STEP 2: SHOW PROGRESS BAR
        # --------------------------------------------------
        progress_bar = progress_placeholder.progress(
            0, text="Waiting for agent results..."
        )
 
        progress_bar.progress(10, text="Agent execution started...")
        time.sleep(0.2)  # force Streamlit render
 
        # --------------------------------------------------
        # STEP 3: SINGLE API CALL
        # --------------------------------------------------
        try:
            resp = requests.post(
                "http://0.0.0.0:8008/evaluate",
                json=payload,
                timeout=180
            )
 
            progress_bar.progress(90, text="Processing results...")
            resp.raise_for_status()
 
            st.session_state.agent_results = resp.json()
            progress_bar.progress(100, text="Completed")
 
        except Exception as e:
            st.error(f"Failed to contact RAI Master Agent: {e}")
            st.stop()
 
# ----------------------------
# Parse Results
# ----------------------------
flat_results = []
agent_results = st.session_state.agent_results or {}
results_obj = agent_results.get("results", {})
 
if isinstance(results_obj, list):
    for data in results_obj:
        flat_results.append({
            "Agent Name": data.get("agent_name", "Unknown Agent"),
            "Agent ID": data.get("agent_id", ""),
            "File": data.get("file", "(single)"),
            "Result": data.get("result", data.get("verdict", "Fail")),
            "Details": data.get("summary", ""),
            "Issues": data.get("issues", []),
            "Recommendations": data.get("recommendations", []),
        })
else:
    for agent_id, agent_data in results_obj.items():
        agent_name = agent_data.get("agent_name", agent_id)
        files_map = agent_data.get("files") if isinstance(agent_data.get("files"), dict) else None
 
        if files_map:
            for file_path, r in files_map.items():
                flat_results.append({
                    "Agent Name": agent_name,
                    "Agent ID": agent_id,
                    "File": file_path if file_path != "__whole_repo__" else "(entire repository)",
                    "Result": normalize_result(r.get("result"), r.get("issues")),
                    "Details": r.get("summary", ""),
                    "Issues": r.get("issues", []),
                    "Recommendations": r.get("recommendations", []),
                })
        else:
            flat_results.append({
                "Agent Name": agent_name,
                "Agent ID": agent_id,
                "File": "(single)",
                "Result": agent_data.get("result", "Fail"),
                "Details": agent_data.get("summary", ""),
                "Issues": agent_data.get("issues", []),
                "Recommendations": agent_data.get("recommendations", []),
            })
 
results = flat_results
total = len(results) or 1
 
# ----------------------------
# Progress UI (Post-Execution Visualization)
# ----------------------------
for idx, row in enumerate(results, start=1):
    name = row.get("Agent Name", f"Agent {idx}")
    current_agent_placeholder.info(
        f"Processing agent: {name} ({idx}/{total})"
    )
    progress_bar.progress(
        int((idx / total) * 100),
        text=f"Executing: {name} ({idx}/{total})"
    )
    time.sleep(0.05)
 
# ✅ Clear placeholders ONCE
status_placeholder.empty()
progress_placeholder.empty()
current_agent_placeholder.empty()
 
st.session_state.agent_results = results
st.success("RAI Master Agent execution completed.")
 
 
# -------------------------------------------------------
# RESULTS + REPORT DOWNLOADS
# -------------------------------------------------------
if st.session_state.agent_results:
    results = st.session_state.agent_results
    asset_name = ", ".join(
        st.session_state.asset_sources.get("uploaded_files", {}).get("file_names", [])
    )
 
    st.subheader("📋 RAI Results Dashboard")
 
    df = pd.DataFrame(results)
    if not df.empty:
 
        if "File" not in df.columns:
            df["File"] = "(single)"
 
        file_order = []
        try:
            file_order = st.session_state.get("asset_sources", {}).get(
                "uploaded_files", {}
            ).get("file_names", []) or []
        except Exception:
            file_order = []
 
        if not file_order:
            seen = []
            for f in df["File"].tolist():
                if f not in seen:
                    seen.append(f)
            file_order = seen
 
        all_files = list(df["File"].unique())
        for f in all_files:
            if f not in file_order:
                file_order.append(f)
 
        df["File"] = pd.Categorical(
            df["File"],
            categories=file_order,
            ordered=True
        )
 
        if "Agent Name" not in df.columns:
            df["Agent Name"] = df.get("Agent", "")
 
        df = df.sort_values(
            by=["File", "Agent Name"],
            kind="stable"
        ).reset_index(drop=True)
 
        df.insert(0, "S.No", range(1, len(df) + 1))
 
        def extract_details(details):
            if isinstance(details, dict):
                summary = details.get('summary', '')
                standards = details.get('standards', [])
                params = details.get('rai_security_parameters_evaluation') or \
                         details.get('rai_fairness_parameters_evaluation')
                out = summary
                if standards:
                    out += f"\nStandards: {', '.join(standards)}"
                if params:
                    out += f"\nParameters: {json.dumps(params)}"
                return out.strip()
            return str(details).strip()
 
        df["Details"] = df["Details"].apply(extract_details)
 
        display_cols = ["S.No", "Agent Name", "File", "Result", "Details"]
        st.dataframe(df[display_cols], use_container_width=True, hide_index=True)
    # -------------------------------------------------------
    # REPORT DOWNLOADS (unchanged)
    # -------------------------------------------------------
    st.subheader("📥 Download Reports")
    text_report = build_text_report(results, asset_name)
    html_report = build_html_report(results, asset_name)
    pdf_bytes = build_pdf_bytes(text_report)
 
    fmt = st.selectbox("Select Format", ["Text", "JSON", "PDF", "HTML"])
    if fmt == "Text":
        st.download_button("Download Text Report", text_report, "rai_report.txt")
    elif fmt == "JSON":
        st.download_button(
            "Download JSON Report",
            json.dumps(results, indent=2),
            "rai_report.json"
        )
    elif fmt == "PDF":
        st.download_button("Download PDF Report", pdf_bytes, "rai_report.pdf")
    elif fmt == "HTML":
        st.download_button("Download HTML Report", html_report, "rai_report.html")
    # Ensure results are canonical before computing aggregates
    df["Result"] = df.apply(
        lambda r: normalize_result(r.get("Result"), r.get("Issues")),
        axis=1
    )
 
 
    passed = (df["Result"] == "Pass").sum()
    failed = (df["Result"] == "Fail").sum()
 
    st.markdown("### **RAI Pie Chart Visualization - Pass/Fail Distribution**")
 
    chart_df = pd.DataFrame({
        "Status": ["Pass", "Fail"],
        "Count": [int(passed), int(failed)]
    })
   
    if passed + failed > 0:
        pass_agents = [
            r["Agent Name"] for r in results if r["Result"] == "Pass"
        ]
        fail_agents = [
            r["Agent Name"] for r in results if r["Result"] == "Fail"
        ]
 
        hover_text = [
            f"Pass Agents: {', '.join(pass_agents) if pass_agents else 'None'}",
            f"Fail Agents: {', '.join(fail_agents) if fail_agents else 'None'}"
        ]
 
        fig = go.Figure(
            data=[
                go.Pie(
                    labels=chart_df["Status"],
                    values=chart_df["Count"],
                    hole=0.3,
                    marker=dict(colors=['#4CAF50', '#F44336']),
                    hoverinfo="label+percent+value+text",
                    textinfo="percent",
                    textfont_size=14,
                    textposition="inside",
                    customdata=hover_text,
                    hovertemplate="%{label}: %{percent}<br>%{customdata}<extra></extra>"
                )
            ]
        )
        fig.update_layout(width=300, height=300, margin=dict(l=10, r=10, t=10, b=10), showlegend=True)
 
        col1, col2, col3 = st.columns([1, 2, 1])
        with col2:
            st.plotly_chart(fig, use_container_width=True)
            st.markdown(
                f"<div style='text-align:center'>"
                f"<b>Passed Agents:</b> {', '.join(pass_agents) if pass_agents else 'None'}"
                f"<br><b>Failed Agents:</b> {', '.join(fail_agents) if fail_agents else 'None'}"
                f"</div>",
                unsafe_allow_html=True
            )
 
       
    st.subheader("⚙️ User Consent for Auto-Fixes")
    #st.markdown("⚙️ Auto-Fix Options")
 
    apply_fix_consent = st.radio(
        "Do you want RAI to generate and apply fixes for detected issues?",
        ("No", "Yes"),
        index=None,
        key="apply_fix_consent"
    )
    # If user says NO → stop and show message
    if apply_fix_consent == "No":
        st.warning("Auto-fix skipped as per the choice. No changes have been applied.")
        st.stop()
 
 
    if apply_fix_consent == "Yes":
        fix_btn = st.button("Apply Auto-Fixes")
 
        # Allow long-running fix WITHOUT Streamlit rerun interrupting
        if fix_btn and not st.session_state.fix_running:
            st.session_state.fix_running = True
 
        if st.session_state.fix_running:
            fixing_status = st.empty()
            fixing_status.info("Applying fixes... please wait.")
 
            try:
                payload = {
                    "asset_sources": st.session_state.asset_sources,
                    "detected_results": None,
                    "user_consent_fixes": True,
                    "metadata": st.session_state.get("metadata", {})
                }
 
                # --- Critical Fix: Prevent Windows 10053 abort ---
                resp = requests.post(
                    "http://0.0.0.0:8008/apply_fixes",
                    json=payload,
                    timeout=(10, None)  # connect timeout + infinite read timeout
                )
                resp.raise_for_status()
                fix_result = resp.json()
 
                # -------------------------
                # GitLab Fix Mode
                # -------------------------
                if fix_result.get("mode") == "gitlab":
                    branch = fix_result.get("branch")
                    commit = fix_result.get("commit")
 
                    st.success(f"Fixes pushed to new branch: {branch}")
                    #st.write("Commit Info:", commit)
 
                    git_meta = st.session_state.asset_sources.get("gitlab", {})
                    git_meta["branch"] = branch
                    st.session_state.asset_sources["gitlab"] = git_meta
 
                # -------------------------
                # Upload Fix Mode
                # -------------------------
                else:
                    fixed = fix_result.get("fixed_files", {})
                    if fixed:
                        import zipfile
                        mem = io.BytesIO()
                        with zipfile.ZipFile(mem, "w", compression=zipfile.ZIP_DEFLATED) as z:
                            for path, content in fixed.items():
                                # content may be dict: {"text": "...", "pdf_base64": "...", ...}
                                if isinstance(content, dict):
                                    text_part = content.get("text") or ""
                                    # ensure filename for text file
                                    text_fname = path
                                    # if the repo path looks like a binary (e.g., .png/.pdf/.jpg) you may want to change suffix
                                    if not text_fname.lower().endswith(".txt"):
                                        text_fname = f"{text_fname}.txt"
 
                                    # write text (as utf-8)
                                    z.writestr(text_fname, text_part if isinstance(text_part, (bytes, bytearray)) else str(text_part).encode("utf-8"))
 
                                    # if PDF exists, decode and add it
                                    pdf_b64 = content.get("pdf_base64")
                                    if pdf_b64:
                                        try:
                                            pdf_bytes = base64.b64decode(pdf_b64)
                                            pdf_fname = path
                                            if not pdf_fname.lower().endswith(".pdf"):
                                                pdf_fname = f"{pdf_fname}.fixed.pdf"
                                            z.writestr(pdf_fname, pdf_bytes)
                                        except Exception:
                                            # fallback: add base64 string as .pdf.b64
                                            z.writestr(f"{path}.pdf.b64", str(pdf_b64))
                                else:
                                    # content is probably raw string/bytes — handle safely
                                    if isinstance(content, (bytes, bytearray)):
                                        z.writestr(path, bytes(content))
                                    else:
                                        z.writestr(path, str(content).encode("utf-8"))
 
                        mem.seek(0)
 
                        st.download_button(
                            "Download Fixed Files (ZIP)",
                            mem,
                            "rai_fixes.zip"
                        )
                        st.success("Fixed files ready for download.")
 
 
            except Exception as e:
                st.error(f"Auto-fix failed: {e}")
 
            finally:
                fixing_status.empty()
                st.session_state.fix_running = False