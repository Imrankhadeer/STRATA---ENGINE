"""
Pydantic Schemas for Phase 2: Incident Management & Aggregation.
"""

import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class IncidentSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentStatus(str, Enum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class IncidentFindingSummary(BaseModel):
    finding_id: str
    detector_id: str
    title: str
    severity: str
    confidence: str
    created_at: datetime.datetime
    evidence: dict[str, Any] = Field(default_factory=dict)


class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    summary: str | None = None
    severity: IncidentSeverity = IncidentSeverity.MEDIUM
    finding_ids: list[str] = Field(default_factory=list)
    primary_entity_type: str | None = None
    primary_entity_id: str | None = None
    assigned_to: str | None = None


class IncidentUpdateRequest(BaseModel):
    title: str | None = Field(None, min_length=3, max_length=255)
    summary: str | None = None
    severity: IncidentSeverity | None = None
    status: IncidentStatus | None = None
    assigned_to: str | None = None


class IncidentResponse(BaseModel):
    incident_id: str
    tenant_id: str
    title: str
    summary: str | None = None
    severity: IncidentSeverity
    status: IncidentStatus
    lead_detector_id: str | None = None
    primary_entity_type: str | None = None
    primary_entity_id: str | None = None
    trace_ids: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    finding_count: int = 1
    assigned_to: str | None = None
    resolved_at: datetime.datetime | None = None
    created_at: datetime.datetime
    updated_at: datetime.datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentDetailResponse(IncidentResponse):
    findings: list[IncidentFindingSummary] = Field(default_factory=list)
    events_timeline: list[dict[str, Any]] = Field(default_factory=list)


class IncidentContainmentRequest(BaseModel):
    rationale: str = Field(..., min_length=5, description="Operational justification for incident-wide containment")
    contain_ips: bool = True
    contain_credentials: bool = True
    apply_rate_limits: bool = True


class IncidentContainmentResponse(BaseModel):
    incident_id: str
    status: str
    contained_entities_count: int
    actions_triggered: list[dict[str, Any]] = Field(default_factory=list)
    timestamp: datetime.datetime
