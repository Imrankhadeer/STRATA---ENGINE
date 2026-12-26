"""
Ternline Active Defense Module.
Contains response planning, policy evaluation, action authorization, approval gating, and ingestion containment filters.
"""

from backend.defense.adapters import (
    BaseDefenseAdapter,
    InternalApiKeyAdapter,
    RedisIngestBlockAdapter,
    RedisRateLimitAdapter,
    WebhookContainmentAdapter,
)
from backend.defense.approval import ApprovalManager
from backend.defense.executor import ResponseExecutor
from backend.defense.filter import IngestContainmentFilter, ingest_containment_filter
from backend.defense.planner import ResponsePlanner
from backend.defense.policy import PolicyEvaluator
from backend.defense.rollback import RollbackManager
from backend.defense.verification import VerificationManager

__all__ = [
    "ApprovalManager",
    "BaseDefenseAdapter",
    "IngestContainmentFilter",
    "InternalApiKeyAdapter",
    "PolicyEvaluator",
    "RedisIngestBlockAdapter",
    "RedisRateLimitAdapter",
    "ResponseExecutor",
    "ResponsePlanner",
    "RollbackManager",
    "VerificationManager",
    "WebhookContainmentAdapter",
    "ingest_containment_filter",
]
