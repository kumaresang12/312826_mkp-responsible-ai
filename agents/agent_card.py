# agent_card.py
from pydantic import BaseModel
from typing import List, Dict, Any


# ----------------------------
# Skill Schema
# ----------------------------
class AgentSkill(BaseModel):
    id: str
    name: str
    description: str
    tags: List[str]
    examples: List[str]


# ----------------------------
# Agent Card Schema (A2A style)
# ----------------------------
class AgentCard(BaseModel):
    name: str
    description: str
    url: str
    version: str
    capabilities: Dict[str, bool]
    defaultInputModes: List[str]
    defaultOutputModes: List[str]

    skills: List[AgentSkill]


# ----------------------------
# RAI Master Agent Card
# ----------------------------
MASTER_AGENT_CARD = AgentCard(
    name="RAI Master Agent",
    description=(
        "Orchestrates Responsible AI evaluations by coordinating multiple "
        "internal RAI agents such as privacy, security, fairness, reliability, "
        "and transparency agents."
    ),
    url="http://localhost:8008/",  # update in deployment if needed
    version="1.0.0",
  
    capabilities={
        "streaming": True,
        "pushNotifications": True
    },

    defaultInputModes=[
        "application/json"
    ],

    defaultOutputModes=[
        "application/json"
    ],
    skills=[
        AgentSkill(
            id="evaluate_rai_asset",
            name="Evaluate RAI Compliance",
            description=(
                "Evaluates uploaded files or source repositories against "
                "Responsible AI policies including privacy, security, fairness, "
                "reliability, and transparency."
            ),
            tags=[
                "responsible-ai",
                "privacy",
                "security",
                "fairness",
                "reliability",
                "transparency",
                "rai"
            ],
            inputModes=["application/json"],
            outputModes=["application/json"],
            examples=[
                "Evaluate a Git repository for Responsible AI compliance",
                "Run full RAI assessment on an AI model asset"
            ]
        )
    ]
)
