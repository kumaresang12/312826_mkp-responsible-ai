import asyncio
import base64
import io
import json
import logging
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from langchain_mcp_adapters.client import MultiServerMCPClient

# =========================================================
# Logging
# =========================================================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
log = logging.getLogger("mcp.repo.client")

# =========================================================
# MCP configuration
# =========================================================
DEFAULT_MCP_SERVERS = {
    "MCP_STORE": {
        "url": os.getenv("SCM_MCP_URL"),
        "transport": "streamable_http",
    }
}

# =========================================================
# Repo URL parsing (PURE)
# =========================================================
def resolve_repo_coordinates(repo_url: str) -> Dict[str, str]:
    """
    Parse repo URL into scm_type, base_url, repo
    """
    parsed = urlparse(repo_url)
    path = parsed.path.strip("/").removesuffix(".git")

    # GitHub
    if parsed.netloc.lower().endswith("github.com"):
        return {
            "scm_type": "github",
            "base_url": f"{parsed.scheme}://{parsed.netloc}",
            "repo": path,
        }

    # GitLab (self-hosted or cloud)
    if "/gitlab/" in parsed.path:
        return {
            "scm_type": "gitlab",
            "base_url": f"{parsed.scheme}://{parsed.netloc}/gitlab",
            "repo": path.split("gitlab/", 1)[1],
        }

    raise ValueError(f"Unsupported SCM URL: {repo_url}")

# =========================================================
# MCP ZIP payload extraction (ROBUST)
# =========================================================
def extract_zip_base64(payload: Any) -> str:
    """
    Recursively locate zip_base64 in MCP responses.
    """

    def scan(obj: Any) -> Optional[str]:
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except json.JSONDecodeError:
                return None

        if isinstance(obj, list):
            for item in obj:
                found = scan(item)
                if found:
                    return found
            return None

        if isinstance(obj, dict):
            if obj.get("type") == "text" and "text" in obj:
                return scan(obj["text"])

            zip_section = obj.get("zip_base64")
            if isinstance(zip_section, dict):
                data = zip_section.get("data")
                if isinstance(data, dict):
                    return data.get("zip_base64")

        return None

    zip_b64 = scan(payload)
    if not zip_b64:
        raise RuntimeError("ZIP payload not found in MCP response")

    return zip_b64

# =========================================================
# ZIP extraction
# =========================================================
def _safe_extract_zip(z: zipfile.ZipFile, destination: Path) -> None:
    """Extract a ZIP archive while blocking path traversal (Zip Slip)."""
    dest_root = destination.resolve()

    for member in z.infolist():
        member_path = (dest_root / member.filename).resolve()
        if member_path != dest_root and dest_root not in member_path.parents:
            raise RuntimeError(f"Blocked zip path traversal: {member.filename}")

    z.extractall(dest_root)


def unpack_repository(zip_b64: str, destination: Path) -> None:
    raw = base64.b64decode(zip_b64)
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        _safe_extract_zip(z, destination)

# =========================================================
# ASYNC MCP FETCH (PROD PATH)
# =========================================================
async def fetch_repo_async(
    *,
    repo_url: str,
    token: str,
    branch: str,
    contribution_id: str,
    validation_id: str,
    root_dir: Path,
    mcp_servers: Optional[Dict] = None,
) -> Path:
    log.info(
        "Starting repository fetch | contribution=%s validation=%s",
        contribution_id,
        validation_id,
    )

    repo_meta = resolve_repo_coordinates(repo_url)
    scm_type = repo_meta["scm_type"]
    base_url = repo_meta["base_url"]
    repo = repo_meta["repo"]

    workspace = root_dir / f"{contribution_id}_rai"

    if workspace.exists():
        import shutil
        shutil.rmtree(workspace)

    workspace.mkdir(parents=True, exist_ok=True)


    client = MultiServerMCPClient(mcp_servers or DEFAULT_MCP_SERVERS)
    tools = await client.get_tools()
    download_repo_zip = next(
        (tool for tool in tools if tool.name == "download_repo_zip"),
        None,
    )

    if not download_repo_zip:
        raise RuntimeError("download_repo_zip tool not exposed by MCP")


    log.info(
        "Calling MCP download_repo_zip | repo=%s branch=%s",
        repo_meta["repo"],
        branch,
    )

    response = await download_repo_zip.ainvoke(
        {
            "scm_type": scm_type,
            "base_url": base_url,
            "repo": repo,
            "branch": branch,
            "token": token,
        }
    )

    zip_b64 = extract_zip_base64(response)
    unpack_repository(zip_b64, workspace)

    log.info("Repository extracted successfully | path=%s", workspace)
    return workspace

# =========================================================
# LOCAL ZIP FALLBACK (NO MCP, NO GIT)
# =========================================================
def _local_repo_zip_fallback(
    *,
    repo_url: str,
    branch: str,
    root_dir: Path,
) -> Path:
    """
    Local fallback that:
    - uses repo_url
    - expects a ZIP file
    - extracts it exactly like MCP
    """

    zip_path = os.getenv("RAI_LOCAL_REPO_ZIP")

    if not zip_path:
        raise RuntimeError(
            "Local fallback enabled but RAI_LOCAL_REPO_ZIP is not set"
        )

    zip_path = Path(zip_path)
    if not zip_path.exists():
        raise RuntimeError(f"Local repo ZIP not found: {zip_path}")

    extract_path = root_dir / "rai_local_zip_repo"

    if extract_path.exists():
        import shutil
        shutil.rmtree(extract_path)

    extract_path.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path, "r") as z:
        _safe_extract_zip(z, extract_path)


    log.warning(
        "LOCAL ZIP FALLBACK | zip=%s",
        zip_path,
    )

    return extract_path

# =========================================================
# PUBLIC MCPClient (USED BY RAITriggerExecutor)
# =========================================================
class MCPClient:
    """
    Thin abstraction used by RAITriggerExecutor.
    """

    def __init__(self, mcp_servers: Optional[Dict] = None):
        self._mcp_servers = mcp_servers

    async def download_from_url(
        self,
        *,
        repo_url: str,
        token: str,
        branch: str,
    ) -> Dict[str, str]:

        try:
            workspace = await fetch_repo_async(
                repo_url=repo_url,
                token=token,
                branch=branch,
                contribution_id="repo",
                validation_id="repo",
                root_dir=Path(tempfile.gettempdir()),
                mcp_servers=self._mcp_servers,
            )
            return {"extract_path": str(workspace)}

        except Exception as exc:
            if os.getenv("RAI_LOCAL_DEV", "").lower() != "true":
                raise

            log.warning(
                "MCP unavailable. Using LOCAL ZIP fallback for repo_url=%s",
                repo_url,
            )

            workspace = _local_repo_zip_fallback(
                repo_url=repo_url,
                branch=branch,
                root_dir=Path(tempfile.gettempdir()),
            )
            return {"extract_path": str(workspace)}

    def parse_repo_url(self, repo_url: str) -> Dict[str, str]:
        """
        PURE URL parsing (no MCP, no ZIP).
        """
        return resolve_repo_coordinates(repo_url)

# =========================================================
# OPTIONAL SYNC HELPER
# =========================================================
def load_repo(
    *,
    repo_url: str,
    git_pat: str,
    branch: str,
    base_dir: Path = Path(tempfile.gettempdir()),
    mcp_servers: Optional[Dict] = None,
) -> Path:
    return asyncio.run(
        fetch_repo_async(
            repo_url=repo_url,
            token=git_pat,
            branch=branch,
            contribution_id="repo",
            validation_id="repo",
            root_dir=base_dir,
            mcp_servers=mcp_servers,
        )
    )
