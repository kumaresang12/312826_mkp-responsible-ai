import asyncio
import uuid
import logging
import os

# A2A Infrastructure Imports
from a2a.server.agent_execution.agent_executor import AgentExecutor
from a2a.server.agent_execution.context import RequestContext
from a2a.server.events.event_queue import EventQueue
from a2a.server.tasks import TaskUpdater

from a2a.types import (
    TaskState,
    Part,
    DataPart,
)

from a2a.utils import new_task

# Local Project Dependencies
from agents.RAIAgent import RAIAgent
from mcp_client import MCPClient

logger = logging.getLogger(__name__)


class RAITriggerExecutor(AgentExecutor):
    """
    RAI Validator Agent Executor adhering to strict A2A Lifecycle and
    the Standardized Validator Agent Report Schema.
    """

    def __init__(self, mcp_server_url: str | None = None):
        super().__init__()
        self.mcp_url = mcp_server_url
        self.repo_client = MCPClient()
        self.rai_engine = RAIAgent()

    async def execute(self, context: RequestContext, event_queue: EventQueue):

        # -------------------------------------------------
        # 1. Payload & Metadata Extraction
        # -------------------------------------------------
        data_payload = self._get_payload_from_context(context)

        metadata = {
            "contribution_id": data_payload.get("metadata", {}).get("contribution_id"),
            "validation_id": data_payload.get("metadata", {}).get("validation_id"),
        }

        # -------------------------------------------------
        # 2. Lifecycle: Task Submitted
        # -------------------------------------------------
        task = context.current_task or new_task(context.message)

        if not context.current_task:
            task.history[0].parts[0].root.data["metadata"] = metadata
            await event_queue.enqueue_event(task)

        updater = TaskUpdater(event_queue, task.id, task.context_id)

        # -------------------------------------------------
        # 3. Status Update: Working
        # -------------------------------------------------
        await updater.update_status(
            TaskState.working,
            {
                "kind": "message",
                "role": "agent",
                "messageId": str(uuid.uuid4()),
                "parts": [
                    {"kind": "text", "text": "Fetching repository content..."},
                    {"kind": "data", "data": {"metadata": metadata}},
                ],
            },
            final=False
        )

        try:

            # -------------------------------------------------
            # Download Repository
            # -------------------------------------------------
            repo_url = data_payload.get("repo_url") or data_payload.get("repo_clone_url")

            download_info = await self.repo_client.download_from_url(
                repo_url=repo_url,
                token=data_payload.get("token"),
                branch=data_payload.get("branch")
            )

            root_path = download_info.get("extract_path")

            repo_files = (
                self._scan_repo(root_path)
                if root_path and os.path.isdir(root_path)
                else {}
            )

            # -------------------------------------------------
            # Empty Repository Check
            # -------------------------------------------------
            if not repo_files:

                await updater.update_status(
                    TaskState.input_required,
                    {
                        "kind": "message",
                        "role": "agent",
                        "messageId": str(uuid.uuid4()),
                        "parts": [
                            {
                                "kind": "text",
                                "text": "The provided repository is empty. Please provide a repository containing source code to proceed."
                            },
                            {"kind": "data", "data": {"metadata": metadata}},
                        ],
                    },
                    final=True
                )
                return

            # -------------------------------------------------
            # Prepare Evaluation Payload
            # -------------------------------------------------
            repo_meta = self.repo_client.parse_repo_url(repo_url)

            eval_payload = {
                **data_payload,
                "asset_sources": {
                    "scm_type": repo_meta["scm_type"],
                    "uploaded_files": {
                        "file_names": list(repo_files.keys()),
                        "file_contents": repo_files
                    },
                    "metadata": metadata,
                }
            }

            # -------------------------------------------------
            # Run RAI Evaluation
            # -------------------------------------------------
            raw_report = await asyncio.get_running_loop().run_in_executor(
                None,
                self.rai_engine.evaluate,
                eval_payload
            )

            # Safety fallback
            if not raw_report:
                logger.error("RAI engine returned empty report")

                raw_report = {
                    "overall_verdict": "failed",
                    "overall_summary": "RAI evaluation failed due to internal error.",
                    "results": []
                }

            # -------------------------------------------------
            # Ensure Summary Exists
            # -------------------------------------------------
            summary = raw_report.get("overall_summary")

            if not summary:
                if raw_report.get("overall_verdict") == "completed":
                    summary = (
                        "The repository passed Responsible AI evaluation. "
                        "No significant issues were detected across Security, "
                        "Privacy, Transparency, Reliability, or Fairness checks."
                    )
                else:
                    summary = "Responsible AI validation failed due to detected policy violations."

            # -------------------------------------------------
            # Artifact Mapping (Validator Schema)
            # -------------------------------------------------
            standard_report = {
                "name": "Responsible AI Validator",
                "status": "completed"
                if raw_report.get("overall_verdict") == "completed"
                else "failed",
                "summary": summary,
                "checks": [
                    {
                        "name": check.get("name", "Unknown Check"),
                        "status": "PASS"
                        if check.get("status", "").upper() == "PASS"
                        else "FAIL",
                        "details": check.get("details", {})
                    }
                    for check in raw_report.get("results", [])
                ]
            }

            # -------------------------------------------------
            # Emit Artifact
            # -------------------------------------------------
            await updater.add_artifact(
                name="rai_report",
                parts=[
                    Part(
                        root=DataPart(
                            data={
                                "metadata": metadata,
                                "result": standard_report,
                            }
                        )
                    )
                ],
            )

            # -------------------------------------------------
            # Final Status Update
            # -------------------------------------------------
            outcome = standard_report["status"]

            terminal_state = (
                TaskState.completed
                if outcome == "completed"
                else TaskState.failed
            )

            terminal_msg = f"Evaluation finished. Result: {outcome.upper()}"

            await updater.update_status(
                terminal_state,
                {
                    "kind": "message",
                    "role": "agent",
                    "messageId": str(uuid.uuid4()),
                    "parts": [
                        {"kind": "text", "text": terminal_msg},
                        {"kind": "data", "data": {"metadata": metadata}},
                    ],
                },
                final=True,
            )

        except Exception as e:

            logger.exception("RAI Workflow failure")

            await updater.update_status(
                TaskState.failed,
                {
                    "kind": "message",
                    "role": "agent",
                    "messageId": str(uuid.uuid4()),
                    "parts": [
                        {"kind": "text", "text": f"Pipeline Failure: {str(e)}"},
                        {"kind": "data", "data": {"metadata": metadata}},
                    ],
                },
                final=True,
            )

    async def cancel(self, context: RequestContext, event_queue: EventQueue):

        updater = TaskUpdater(event_queue, context.task_id, context.context_id)

        await updater.update_status(
            TaskState.failed,
            {
                "kind": "message",
                "role": "agent",
                "messageId": str(uuid.uuid4()),
                "parts": [
                    {"kind": "text", "text": "Validation task cancelled."},
                    {"kind": "data", "data": {"metadata": {}}},
                ],
            },
            final=True,
        )

    # -------------------------------------------------
    # Helpers
    # -------------------------------------------------

    def _get_payload_from_context(self, context):

        for part in context.message.parts:

            root = getattr(part, "root", part)
            kind = getattr(root, "kind", None)

            if kind == "data" or getattr(kind, "value", None) == "data":

                payload = getattr(root, "data", None)

                return (
                    payload.model_dump()
                    if hasattr(payload, "model_dump")
                    else payload
                )

        return {}

    def _scan_repo(self, path):

        index = {}

        skips = {".git", "__pycache__", "node_modules", "venv", ".env"}

        if not path or not os.path.exists(path):
            return index

        for root, dirs, files in os.walk(path):

            dirs[:] = [d for d in dirs if d not in skips]

            for file in files:

                abs_f = os.path.join(root, file)

                try:

                    with open(
                        abs_f,
                        "r",
                        encoding="utf-8",
                        errors="ignore"
                    ) as f:

                        index[os.path.relpath(abs_f, path)] = f.read()

                except Exception:
                    continue

        return index