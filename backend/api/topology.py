"""Bounded, passive graph of services observed together in stored traces."""

import datetime as dt
from collections import defaultdict
from itertools import combinations
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import and_
from sqlalchemy.orm import Session

from backend.core.auth import AuthContext, Permission, require_permission
from backend.db.session import get_db
from backend.models import EventModel, SecurityFinding

router = APIRouter(prefix="/api/v1/topology", tags=["Service topology"])
EVENT_LIMIT = 2000
FINDING_LIMIT = 500
SERVICE_LIMIT_PER_TRACE = 16
EDGE_LIMIT = 2000
EVIDENCE_LIMIT_PER_EDGE = 8


class FindingReference(BaseModel):
    finding_id: str
    title: str


class Node(BaseModel):
    id: str
    group: str
    event_count: int = 0
    findings: list[FindingReference] = Field(default_factory=list)


class Edge(BaseModel):
    a: str
    b: str
    trace_ids: list[str] = Field(default_factory=list)


class Topology(BaseModel):
    nodes: list[Node]
    edges: list[Edge]
    complete: bool


def build_topology(events, findings, complete: bool) -> Topology:
    nodes: dict[str, Node] = {}
    apps: dict[str, set[str]] = defaultdict(set)
    traces: dict[tuple[str, str], set[str]] = defaultdict(set)
    for service, app, trace in events:
        if service not in nodes:
            nodes[service] = Node(id=service, group=app)
        nodes[service].event_count += 1
        apps[service].add(app)
        if trace:
            traces[app, trace].add(service)
    for service, node in nodes.items():
        if len(apps[service]) > 1:
            node.group = "Multiple applications"
    for service, finding_id, title in findings:
        nodes[service].findings.append(FindingReference(finding_id=finding_id, title=title))
    edges: dict[tuple[str, str], Edge] = {}
    for (_, trace), services in sorted(traces.items()):
        if len(services) > SERVICE_LIMIT_PER_TRACE:
            complete = False
        for a, b in combinations(sorted(services)[:SERVICE_LIMIT_PER_TRACE], 2):
            if (a, b) not in edges:
                if len(edges) >= EDGE_LIMIT:
                    complete = False
                    continue
                edges[a, b] = Edge(a=a, b=b)
            evidence = edges[a, b].trace_ids
            if trace not in evidence:
                if len(evidence) < EVIDENCE_LIMIT_PER_EDGE:
                    evidence.append(trace)
                else:
                    complete = False
    return Topology(nodes=list(nodes.values()), edges=list(edges.values()), complete=complete)


@router.get("", response_model=Topology)
def get_topology(
    start: Annotated[AwareDatetime, Query(alias="from")],
    end: Annotated[AwareDatetime, Query(alias="to")],
    auth: Annotated[AuthContext, Depends(require_permission(Permission.FINDINGS_READ))],
    db: Annotated[Session, Depends(get_db)],
):
    """Return shared-trace associations, not directed network dependencies."""
    if not dt.timedelta(0) < end - start <= dt.timedelta(days=7):
        raise HTTPException(400, "Expected a positive time window of at most 7 days.")
    recent = (
        db.query(EventModel.event_id, EventModel.service_id, EventModel.app_id, EventModel.trace_id)
        .filter(
            EventModel.tenant_id == auth.tenant_id,
            EventModel.timestamp >= start.astimezone(dt.UTC).replace(tzinfo=None),
            EventModel.timestamp < end.astimezone(dt.UTC).replace(tzinfo=None),
        )
        .order_by(EventModel.timestamp.desc(), EventModel.event_id.desc())
        .limit(EVENT_LIMIT + 1).all()
    )
    sample = recent[:EVENT_LIMIT]
    findings = (
        db.query(EventModel.service_id, SecurityFinding.finding_id, SecurityFinding.title)
        .join(SecurityFinding, and_(
            SecurityFinding.event_id == EventModel.event_id,
            SecurityFinding.tenant_id == EventModel.tenant_id,
        ))
        .filter(
            EventModel.tenant_id == auth.tenant_id,
            EventModel.event_id.in_([event.event_id for event in sample]),
            SecurityFinding.status == "open",
        )
        .order_by(SecurityFinding.created_at.desc(), SecurityFinding.finding_id.desc())
        .limit(FINDING_LIMIT + 1).all()
    ) if sample else []
    return build_topology(
        [(event.service_id, event.app_id, event.trace_id) for event in sample],
        findings[:FINDING_LIMIT],
        len(recent) <= EVENT_LIMIT and len(findings) <= FINDING_LIMIT,
    )
