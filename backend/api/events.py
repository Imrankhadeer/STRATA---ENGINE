"""
FastAPI router for Querying Ingested Telemetry and Historical Analysis.

Endpoints:
- GET /api/v1/events — List/filter ingested events for authenticated tenant (Event Explorer)
- GET /api/v1/events/search — Bounded historical time-range query with category/severity filtering and period comparison
- GET /api/v1/events/{event_id} — Retrieve detailed canonical event by ID
"""

import datetime
import logging
from typing import Any, TypedDict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from backend.core.auth import AuthContext, Permission, get_current_auth, require_permission
from backend.db.session import get_db
from backend.models import DeclarativeRuleModel, EventModel
from backend.ops.bus import ops_bus

router = APIRouter(prefix="/api/v1/events", tags=["Events & Historical Analysis"])
logger = logging.getLogger(__name__)

SEVERITY_RANKS = {
    "info": 1,
    "low": 2,
    "medium": 3,
    "high": 4,
    "critical": 5,
}

MIN_BURST_EVENTS = 5
MIN_BURST_BASELINE_INTERVALS = 3
BURST_BASELINE_MULTIPLIER = 3


class TrendBucket(TypedDict):
    count: int
    high_critical: int
    services: set[str]


class EventSchema(BaseModel):
    event_id: str
    schema_version: str
    timestamp: datetime.datetime
    ingested_at: datetime.datetime
    tenant_id: str
    app_id: str
    service_id: str
    event_type: str
    severity: str
    source_resource: str | None = None
    target_resource: str | None = None
    trace_id: str | None = None
    request_id: str | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    provenance: dict[str, Any] = Field(default_factory=dict)


class HistoricalSummary(BaseModel):
    total_events: int
    by_severity: dict[str, int]
    by_service: dict[str, int]


class HistoricalSearchResponse(BaseModel):
    events: list[EventSchema]
    summary: HistoricalSummary
    comparison: dict[str, Any] | None = None
    query_window: dict[str, str]


def _search_text(term: str):
    return or_(*(column.icontains(term, autoescape=True) for column in (
        EventModel.event_type, EventModel.service_id, EventModel.trace_id,
        EventModel.source_resource, EventModel.target_resource,
    )))


@router.get("", response_model=list[EventSchema])
async def list_events(
    app_id: str | None = Query(None, description="Filter by application ID"),
    service_id: str | None = Query(None, description="Filter by service name"),
    event_type: str | None = Query(None, description="Filter by event type"),
    severity: str | None = Query(None, description="Filter by severity level"),
    trace_id: str | None = Query(None, description="Filter by trace ID"),
    limit: int = Query(50, ge=1, le=200, description="Page size limit"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission(Permission.FINDINGS_READ)),
    from_param: str | None = Query(None, alias="from", max_length=64),
    to_param: str | None = Query(None, alias="to", max_length=64),
    q: str | None = Query(None, max_length=200, description="Literal text in event type, service, trace or resources"),
):
    """
    Lists ingested telemetry events for the authenticated tenant.
    Enforces tenant isolation and chronological descending order.
    """
    query = db.query(EventModel).filter(EventModel.tenant_id == auth.tenant_id)

    if app_id:
        query = query.filter(EventModel.app_id == app_id.strip())
    if service_id:
        query = query.filter(EventModel.service_id == service_id.strip())
    if event_type:
        query = query.filter(EventModel.event_type == event_type.strip())
    if severity:
        query = query.filter(EventModel.severity == severity.strip().lower())
    if trace_id:
        query = query.filter(EventModel.trace_id == trace_id.strip())

    start = _parse_iso_datetime(from_param, "from")
    end = _parse_iso_datetime(to_param, "to")
    if start is not None and end is not None and (end <= start or end - start > datetime.timedelta(days=90)):
        raise HTTPException(400, "Expected a positive time window of at most 90 days.")
    if start is not None:
        query = query.filter(EventModel.timestamp >= start)
    if end is not None:
        query = query.filter(EventModel.timestamp < end)
    if q and q.strip():
        query = query.filter(_search_text(q.strip()))

    events = query.order_by(EventModel.timestamp.desc(), EventModel.event_id.desc()).offset(offset).limit(limit).all()

    return [
        EventSchema(
            event_id=e.event_id,
            schema_version=e.schema_version,
            timestamp=e.timestamp,
            ingested_at=e.ingested_at,
            tenant_id=e.tenant_id,
            app_id=e.app_id,
            service_id=e.service_id,
            event_type=e.event_type,
            severity=e.severity,
            source_resource=e.source_resource,
            target_resource=e.target_resource,
            trace_id=e.trace_id,
            request_id=e.request_id,
            attributes=e.attributes or {},
            provenance=e.provenance or {},
        )
        for e in events
    ]


def _parse_iso_datetime(dt_str: str | None, param_name: str) -> datetime.datetime | None:
    if not dt_str:
        return None
    s = dt_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # Handle case where '+' was URL-decoded into a space
    if " " in s and "+" not in s:
        parts = s.rsplit(" ", 1)
        if len(parts) == 2 and (":" in parts[1] or len(parts[1]) == 4):
            s = f"{parts[0]}+{parts[1]}"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(datetime.UTC).replace(tzinfo=None)
        return dt
    except (ValueError, OverflowError) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid ISO-8601 datetime format for '{param_name}': '{dt_str}'. Expected e.g. 2026-11-01T12:00:00Z",
        ) from err


@router.get("/search", response_model=HistoricalSearchResponse)
async def search_events_historical(
    from_param: str | None = Query(None, alias="from", description="UTC start datetime (ISO-8601)"),
    to_param: str | None = Query(None, alias="to", description="UTC end datetime (ISO-8601)"),
    category: str | None = Query(None, description="Event type category filter (e.g. auth, exfiltration)"),
    min_severity: str | None = Query(None, description="Minimum severity threshold"),
    service_id: str | None = Query(None, description="Filter by service"),
    compare_previous: bool = Query(False, description="Compute delta metrics against equivalent prior time window"),
    limit: int = Query(50, ge=1, le=200, description="Max events to return"),
    offset: int = Query(0, ge=0, description="Pagination offset"),
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission(Permission.FINDINGS_READ)),
    q: str | None = Query(None, max_length=200, description="Literal text in event type, service, trace or resources"),
):
    """
    Bounded historical search over tenant telemetry.
    Strictly read-only: Historical queries never invoke detection evaluation or triggers.
    Enforces tenant boundaries and indexed timestamp boundaries.
    """
    now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)

    from_time = _parse_iso_datetime(from_param, "from")
    to_time = _parse_iso_datetime(to_param, "to")

    # Default window: last 24 hours if not explicitly provided
    if to_time is None:
        to_time = now
    if from_time is None:
        from_time = to_time - datetime.timedelta(hours=24)

    if from_time >= to_time:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid time range: 'from' must be strictly earlier than 'to'.",
        )

    # Max query duration: 90 days to avoid denial-of-service on database IO
    max_duration = datetime.timedelta(days=90)
    if (to_time - from_time) > max_duration:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Requested time range exceeds maximum allowed query window of 90 days.",
        )

    predicates = [EventModel.tenant_id == auth.tenant_id]
    if q and q.strip():
        predicates.append(_search_text(q.strip()))

    if service_id:
        predicates.append(EventModel.service_id == service_id.strip())

    if category:
        # Match across event_type, service_id, or source/target resource safely
        cat = category.strip().lower()
        predicates.append(
            or_(
                EventModel.event_type.ilike(f"%{cat}%"),
                EventModel.service_id.ilike(f"%{cat}%"),
                EventModel.source_resource.ilike(f"%{cat}%"),
                EventModel.target_resource.ilike(f"%{cat}%"),
            )
        )

    if min_severity:
        sev_target = min_severity.strip().lower()
        target_rank = SEVERITY_RANKS.get(sev_target)
        if target_rank is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown severity '{min_severity}'.",
            )
        allowed_sevs = [s for s, rank in SEVERITY_RANKS.items() if rank >= target_rank]
        predicates.append(EventModel.severity.in_(allowed_sevs))

    base_query = db.query(EventModel).filter(
        *predicates, EventModel.timestamp >= from_time, EventModel.timestamp < to_time,
    )

    # Aggregates for summary
    total_events = base_query.count()

    # Breakdown by severity
    sev_counts = (
        base_query.with_entities(EventModel.severity, func.count(EventModel.event_id))
        .group_by(EventModel.severity)
        .all()
    )
    by_severity = {sev: count for sev, count in sev_counts}

    # Breakdown by service
    svc_counts = (
        base_query.with_entities(EventModel.service_id, func.count(EventModel.event_id))
        .group_by(EventModel.service_id)
        .all()
    )
    by_service = {svc: count for svc, count in svc_counts}

    # Retrieve paged event items
    items = base_query.order_by(EventModel.timestamp.desc(), EventModel.event_id.desc()).offset(offset).limit(limit).all()

    # Period comparison if requested
    comparison_data = None
    if compare_previous:
        window_duration = to_time - from_time
        prev_to = from_time
        prev_from = from_time - window_duration
        prev_total = (
            db.query(func.count(EventModel.event_id))
            .filter(
                *predicates,
                EventModel.timestamp >= prev_from,
                EventModel.timestamp < prev_to,
            )
            .scalar()
            or 0
        )
        delta_events = total_events - prev_total
        pct_change = ((delta_events / prev_total) * 100.0) if prev_total > 0 else 0.0
        comparison_data = {
            "previous_period_from": prev_from.isoformat() + "Z",
            "previous_period_to": prev_to.isoformat() + "Z",
            "previous_total_events": prev_total,
            "delta_events": delta_events,
            "percentage_change": round(pct_change, 2),
        }

    try:
        ops_bus.publish(
            component="threat-hunting",
            event_type="hunting.query_executed",
            level="info",
            message=f"Threat hunt query executed: category='{category or 'all'}', min_severity='{min_severity or 'all'}', window={from_time.strftime('%H:%M')}->{to_time.strftime('%H:%M')} (matched {total_events} events)",
            tenant_id=auth.tenant_id,
            metadata={
                "category": category,
                "min_severity": min_severity,
                "service_id": service_id,
                "matches": total_events,
            },
        )
    except Exception:
        logger.debug("Could not publish historical search telemetry", exc_info=True)

    return HistoricalSearchResponse(
        events=[
            EventSchema(
                event_id=e.event_id,
                schema_version=e.schema_version,
                timestamp=e.timestamp,
                ingested_at=e.ingested_at,
                tenant_id=e.tenant_id,
                app_id=e.app_id,
                service_id=e.service_id,
                event_type=e.event_type,
                severity=e.severity,
                source_resource=e.source_resource,
                target_resource=e.target_resource,
                trace_id=e.trace_id,
                request_id=e.request_id,
                attributes=e.attributes or {},
                provenance=e.provenance or {},
            )
            for e in items
        ],
        summary=HistoricalSummary(
            total_events=total_events,
            by_severity=by_severity,
            by_service=by_service,
        ),
        comparison=comparison_data,
        query_window={
            "from": from_time.isoformat() + "Z",
            "to": to_time.isoformat() + "Z",
            "limit": str(limit),
            "offset": str(offset),
        },
    )


class EventTrendPoint(BaseModel):
    interval_start: str
    event_count: int
    high_critical_count: int
    top_services: list[str] = Field(default_factory=list)


class EventTrendsReport(BaseModel):
    window_hours: int
    interval_minutes: int
    total_events: int
    anomaly_detected: bool
    anomaly_reason: str | None = None
    timeline: list[EventTrendPoint] = Field(default_factory=list)
    generated_at: datetime.datetime = Field(
        default_factory=lambda: datetime.datetime.now(datetime.UTC)
    )


@router.get("/trends", response_model=EventTrendsReport)
async def get_event_trends_report(
    window_hours: int = Query(24, ge=1, le=168, description="Time window in hours"),
    interval_minutes: int = Query(60, ge=15, le=360, description="Bucket interval in minutes"),
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission(Permission.FINDINGS_READ)),
):
    """
    Groups tenant telemetry into intervals and flags large count spikes.
    High and critical event counts are reported separately from burst detection.
    """
    now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
    start_time = now - datetime.timedelta(hours=window_hours)

    events = (
        db.query(EventModel)
        .filter(
            EventModel.tenant_id == auth.tenant_id,
            EventModel.timestamp >= start_time,
            EventModel.timestamp <= now,
        )
        .order_by(EventModel.timestamp.asc())
        .all()
    )

    total_events = len(events)
    # Bucket into interval slices
    buckets: dict[str, TrendBucket] = {}
    delta = datetime.timedelta(minutes=interval_minutes)
    curr = start_time
    while curr <= now:
        key = curr.isoformat() + "Z"
        buckets[key] = {"count": 0, "high_critical": 0, "services": set()}
        curr += delta

    bucket_keys = sorted(buckets.keys())
    for ev in events:
        ts = ev.timestamp
        # find matching bucket
        for i in range(len(bucket_keys)):
            b_start = datetime.datetime.fromisoformat(bucket_keys[i].rstrip("Z"))
            b_end = b_start + delta
            if b_start <= ts < b_end:
                b_key = bucket_keys[i]
                buckets[b_key]["count"] += 1
                if str(ev.severity).lower() in ("high", "critical"):
                    buckets[b_key]["high_critical"] += 1
                if ev.service_id:
                    buckets[b_key]["services"].add(ev.service_id)
                break

    timeline = [
        EventTrendPoint(
            interval_start=k,
            event_count=data["count"],
            high_critical_count=data["high_critical"],
            top_services=list(data["services"])[:3],
        )
        for k, data in buckets.items()
    ]

    # Leave out the peak and any incomplete trailing interval when measuring baseline.
    counts = [p.event_count for p in timeline]
    peak_index = max(range(len(counts)), key=counts.__getitem__)
    peak_count = counts[peak_index]
    complete_intervals = (now - start_time) // delta
    baseline_counts = [count for idx, count in enumerate(counts[:complete_intervals]) if idx != peak_index]
    reason = None
    if peak_count >= MIN_BURST_EVENTS and len(baseline_counts) >= MIN_BURST_BASELINE_INTERVALS:
        baseline = max(1.0, sum(baseline_counts) / len(baseline_counts))
        threshold = BURST_BASELINE_MULTIPLIER * baseline
        if peak_count > threshold:
            reason = (
                f"Burst anomaly detected: {peak_count} events in one interval exceeded "
                f"the threshold of {threshold:.1f}."
            )

    return EventTrendsReport(
        window_hours=window_hours,
        interval_minutes=interval_minutes,
        total_events=total_events,
        anomaly_detected=reason is not None,
        anomaly_reason=reason,
        timeline=timeline,
    )


class EventFastTrackRecheckResponse(BaseModel):
    event_id: str
    evaluated_rules_count: int
    findings_generated_count: int
    matched_rules: list[str] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)
    latency_microseconds: float




@router.get("/{event_id}", response_model=EventSchema)
async def get_event(
    event_id: str,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(require_permission(Permission.FINDINGS_READ)),
):
    """
    Retrieves full details for a single ingested event by ID.
    Enforces tenant isolation.
    """
    event = db.query(EventModel).filter(
        EventModel.event_id == event_id,
        EventModel.tenant_id == auth.tenant_id,
    ).first()

    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Event '{event_id}' not found.",
        )

    return EventSchema(
        event_id=event.event_id,
        schema_version=event.schema_version,
        timestamp=event.timestamp,
        ingested_at=event.ingested_at,
        tenant_id=event.tenant_id,
        app_id=event.app_id,
        service_id=event.service_id,
        event_type=event.event_type,
        severity=event.severity,
        source_resource=event.source_resource,
        target_resource=event.target_resource,
        trace_id=event.trace_id,
        request_id=event.request_id,
        attributes=event.attributes or {},
        provenance=event.provenance or {},
    )


@router.post("/{event_id}/recheck", response_model=EventFastTrackRecheckResponse)
async def recheck_event_fast_track(
    event_id: str,
    db: Session = Depends(get_db),
    auth: AuthContext = Depends(get_current_auth),
):
    """
    Deterministically replays an individual existing event against the current active
    declarative rule set for the authenticated tenant.
    Measures isolated Fast Track evaluation latency in microseconds.
    Does not duplicate event ingestion.
    """
    import time

    from backend.detection.replay import ReplayValidationEngine
    from backend.schemas.events import CanonicalEvent
    from backend.schemas.rules import DeclarativeRule

    ev = db.query(EventModel).filter(
        EventModel.event_id == event_id,
        EventModel.tenant_id == auth.tenant_id,
    ).first()

    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Event '{event_id}' not found.")

    canonical_ev = CanonicalEvent(
        event_id=ev.event_id,
        schema_version=ev.schema_version,
        timestamp=ev.timestamp,
        ingested_at=ev.ingested_at,
        tenant_id=ev.tenant_id,
        app_id=ev.app_id,
        service_id=ev.service_id,
        event_type=ev.event_type,
        severity=ev.severity,
        source_resource=ev.source_resource,
        target_resource=ev.target_resource,
        trace_id=ev.trace_id,
        request_id=ev.request_id,
        attributes=ev.attributes or {},
        provenance=ev.provenance or {},
    )

    active_rules = db.query(DeclarativeRuleModel).filter(
        DeclarativeRuleModel.tenant_id == auth.tenant_id,
        DeclarativeRuleModel.status == "active",
    ).all()
    engine = ReplayValidationEngine()
    t0 = time.perf_counter()
    findings = []
    for row in active_rules:
        rule = DeclarativeRule.model_validate(row, from_attributes=True)
        detector = engine.instantiate_detector(rule, isolated=True)
        finding = detector.evaluate(canonical_ev)
        if finding is not None:
            finding.detector_id = rule.rule_id
            findings.append(finding)
    latency_us = round((time.perf_counter() - t0) * 1_000_000.0, 2)

    matched_rules = [f.detector_id for f in findings if f.detector_id]
    formatted_findings = [
        {
            "finding_id": f.finding_id,
            "title": f.title,
            "severity": f.severity,
            "detector_id": f.detector_id,
        }
        for f in findings
    ]

    return EventFastTrackRecheckResponse(
        event_id=event_id,
        evaluated_rules_count=len(active_rules),
        findings_generated_count=len(findings),
        matched_rules=matched_rules,
        findings=formatted_findings,
        latency_microseconds=latency_us,
    )
