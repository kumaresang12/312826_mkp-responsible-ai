import asyncio
import copy
import uuid
import logging
import traceback
import os
from datetime import datetime, timezone

from a2a.types import TaskStatusUpdateEvent, TaskArtifactUpdateEvent
from agents.RAIAgent import RAIAgent
from mcp_client import MCPClient

logger = logging.getLogger(__name__)

IGNORE_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    "venv",
    ".venv",
    "env",
    ".env",
    ".idea",
    ".vscode",
    ".pytest_cache",
    ".mypy_cache",
    ".tox",
    ".cache",
    "dist",
    "build",
    "target",
    "coverage",
    "htmlcov",
    ".next",
    ".nuxt",
}

class RAITriggerExecutor:
    def __init__(self, mcp_server_url: str | None = None):
        """
        RAI Trigger Executor

        Notes:
        - MCP server URL is NOT used directly here
        - MCPClient encapsulates all MCP tool logic
        """
        self.repo_client = MCPClient()
        self.master_agent = RAIAgent()

    async def execute(self, context, event_queue):
        context.expect_streaming = True

        context_id = getattr(context, "context_id", str(uuid.uuid4()))
        task_id = getattr(context, "task_id", str(uuid.uuid4()))

        logger.info("RAITriggerExecutor.execute() STARTED")

        # --------------------------------------------------
        # 1. Extract payload
        # --------------------------------------------------
        data_payload = self._extract_payload(context)

        if not data_payload:
            await self._emit_status(
                event_queue,
                context_id,
                task_id,
                "failed",
                "Invalid request payload",
                {},
                final=True,
            )
            return {}

        original_domains = data_payload.get("domains", [])
        original_metadata = data_payload.get("metadata", {})

        metadata = data_payload.get("metadata", {})

        # --------------------------------------------------
        # 2. SUBMITTED
        # --------------------------------------------------
        await self._emit_status(
            event_queue,
            context_id,
            task_id,
            "submitted",
            "Request received.",
            metadata,
        )

        # --------------------------------------------------
        # 3. DOWNLOAD REPOSITORY (VIA MCPClient)
        # --------------------------------------------------
        try:
            repo_url = data_payload.get("repo_url")
            token = data_payload.get("token")
            branch = data_payload.get("branch")

            if not repo_url:
                raise ValueError("repo_url is required")

            response = await self.repo_client.download_from_url(
                repo_url=repo_url,
                token=token,
                branch=branch,
            )

            extract_path = response.get("extract_path")
            if not extract_path or not os.path.isdir(extract_path):
                raise RuntimeError(
                    f"Invalid extract_path returned: {extract_path}"
                )

            files: dict[str, str] = {}

            # --------------------------------------------------
            # 1️⃣ Explicitly load README files first
            # --------------------------------------------------
            for root, dirs, filenames in os.walk(extract_path):

                dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]

                for filename in filenames:

                    lower = filename.lower()

                    if lower.startswith("readme"):

                        file_path = os.path.join(root, filename)
                        rel_path = os.path.relpath(file_path, extract_path)

                        try:
                            with open(file_path, "r", encoding="utf-8") as f:
                                files[rel_path] = f.read()
                        except Exception:
                            with open(file_path, "r", errors="ignore") as f:
                                files[rel_path] = f.read()

            # --------------------------------------------------
            # 2️⃣ Load all other repository files
            # --------------------------------------------------
            for root, dirs, filenames in os.walk(extract_path):

                dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]

                for filename in filenames:

                    if filename.lower().startswith("readme"):
                        continue

                    file_path = os.path.join(root, filename)
                    rel_path = os.path.relpath(file_path, extract_path)

                    try:
                        with open(file_path, "r", encoding="utf-8") as f:
                            files[rel_path] = f.read()
                    except Exception:
                        with open(file_path, "r", errors="ignore") as f:
                            files[rel_path] = f.read()

            repo_info = self.repo_client.parse_repo_url(repo_url)

            data_payload["asset_sources"] = {
                "scm_type": repo_info["scm_type"],
                "uploaded_files": {
                    "file_names": list(files.keys()),
                    "file_contents": files,
                },
                "domains": original_domains,
                "metadata": original_metadata,
            }

            await self._emit_status(
                event_queue,
                context_id,
                task_id,
                "working",
                f"Repository downloaded and loaded ({len(files)} files).",
                metadata,
            )

        except Exception:
            logger.error(
                "Repository download failed:\n%s",
                traceback.format_exc(),
            )
            await self._emit_status(
                event_queue,
                context_id,
                task_id,
                "failed",
                "Repository download failed",
                metadata,
                final=True,
            )
            return {}

        # --------------------------------------------------
        # 4. RUN EVALUATIONS
        # --------------------------------------------------
        await self._emit_status(
            event_queue,
            context_id,
            task_id,
            "working",
            (
                "Running Security, Privacy, Fairness, "
                "Reliability and Transparency scans"
            ),
            metadata,
        )

        try:

            result = await asyncio.get_running_loop().run_in_executor(
                None,
                self.master_agent.evaluate,
                data_payload,
            )

            all_checks = result.get("results", [])
            final_verdict = result.get("overall_verdict", "passed")
            final_summary = result.get("overall_summary", "")


            # --------------------------------------------------
            # 5. EMIT ARTIFACT
            # --------------------------------------------------
            merged_result = {
                "overall_verdict": final_verdict,
                "overall_summary": final_summary,
                "results": all_checks,
            }

            await self._emit_artifact(
                event_queue,
                context_id,
                task_id,
                "RAI_Report",
                merged_result,
                metadata,
            )

            final_state = "failed" if final_verdict == "failed" else "completed"

            await self._emit_status(
                event_queue,
                context_id,
                task_id,
                final_state,
                "Validation completed",
                metadata,
                final=True,
            )

            return {}

        except Exception:

            logger.error(
                "Evaluation failed:\n%s",
                traceback.format_exc(),
            )

            await self._emit_status(
                event_queue,
                context_id,
                task_id,
                "failed",
                "Evaluation failed",
                metadata,
                final=True,
            )

            return {}
    # --------------------------------------------------
    # Helpers
    # --------------------------------------------------
    def _extract_payload(self, context):
        for part in context.message.parts:
            root = getattr(part, "root", part)
            kind = getattr(
                getattr(root, "kind", None),
                "value",
                getattr(root, "kind", None),
            )
            if kind == "data":
                data = getattr(root, "data", None)
                return (
                    data.model_dump()
                    if hasattr(data, "model_dump")
                    else data
                )
        return None

    async def _emit_status(
        self,
        queue,
        context_id,
        task_id,
        state,
        text,
        metadata,
        final=False,
    ):
        event = {
            "contextId": context_id,
            "taskId": task_id,
            "kind": "status-update",
            "final": final,
            "status": {
                "state": state,
                "timestamp": datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "message": {
                    "kind": "message",
                    "role": "agent",
                    "messageId": str(uuid.uuid4()),
                    "parts": [
                        {"kind": "text", "text": text},
                        {
                            "kind": "data",
                            "data": {"metadata": metadata},
                        },
                    ],
                },
            },
        }

        await queue.enqueue_event(TaskStatusUpdateEvent(**event))
        await asyncio.sleep(0.05)

    async def _emit_artifact(
        self,
        queue,
        context_id,
        task_id,
        name,
        result_data,
        metadata,
    ):
        artifact = {
            "contextId": context_id,
            "taskId": task_id,
            "kind": "artifact-update",
            "artifact": {
                "artifactId": str(uuid.uuid4()),
                "name": name,
                "parts": [
                    {
                        "kind": "data",
                        "data": {
                            "metadata": {
                                "contribution_id": metadata.get(
                                    "contribution_id"
                                ),
                                "validation_id": metadata.get(
                                    "validation_id"
                                ),
                            },
                            "result": {
                                "name": "RAI Evaluation Report",
                                "status": result_data.get("overall_verdict"),
                                "summary": result_data.get("overall_summary"),
                                "checks": result_data.get("results"),
                            },
                        },
                    }
                ],
            },
        }

        await queue.enqueue_event(
            TaskArtifactUpdateEvent(**artifact)
        )