"""
Process-Local Operational Event Bus for Ternline Live Console and SSE Streaming.

Architecture & Constraints:
- Process-local: Events are published in memory and streamed via SSE to connected clients.
- Single-worker per instance constraint: Matches the in-memory Fast Track correlation design.
- Bounded buffering: Retains the last 500 events in memory (collections.deque) for replay on connect.
- Zero PostgreSQL logging: Routine debug/ops events are NOT persisted to the database.
- Tenant isolation: Clients only receive events matching their tenant_id (or system-wide events if tenant is None).
- Secret redaction: Strips tokens, passwords, API keys, and connection strings before emission.
- Short-lived Stream Tickets: Implements a 60-second single-use ticket mechanism for browser EventSource
  connections to prevent exposing long-lived API keys in query parameters or URL logs.
"""

import asyncio
import collections
import datetime
import logging
import re
import secrets
import time
import uuid
from collections.abc import AsyncGenerator
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

logger = logging.getLogger(__name__)

# Patterns for sensitive keys to redact from event metadata
SENSITIVE_KEY_PATTERNS = re.compile(
    r"(key|token|secret|password|auth|authorization|cred|cookie|bearer|database_url)",
    re.IGNORECASE
)


def sanitize_ops_metadata(meta: dict[str, Any] | None) -> dict[str, Any]:
    """
    Recursively redacts sensitive values such as tokens, API keys, passwords,
    and connection strings from operational event metadata.
    """
    if not meta or not isinstance(meta, dict):
        return {}

    sanitized: dict[str, Any] = {}
    for k, v in meta.items():
        if isinstance(v, dict):
            sanitized[k] = sanitize_ops_metadata(v)
        elif SENSITIVE_KEY_PATTERNS.search(str(k)):
            sanitized[k] = "[REDACTED]"
        elif isinstance(v, list):
            sanitized[k] = [
                sanitize_ops_metadata(item) if isinstance(item, dict) else str(item)[:128]
                for item in v[:20]
            ]
        elif isinstance(v, str):
            # Redact raw Bearer tokens or high-entropy credentials if present in strings
            if "Bearer " in v or "ce_live_" in v or "postgres:" in v or "postgresql://" in v:
                sanitized[k] = "[REDACTED_SECRET]"
            else:
                sanitized[k] = v[:256]
        else:
            sanitized[k] = v
    return sanitized


OpsComponent = Literal[
    "ingest", "fast-track", "deep-track", "rules", "auth", "system", "simulation",
    "correlation", "defense", "test", "incidents", "workspaces", "apps", "threat-hunting",
]


class OpsEvent(BaseModel):
    """Structured operational event for real-time operations console."""
    event_id: str = Field(default_factory=lambda: f"ops-{uuid.uuid4().hex[:12]}")
    timestamp: str = Field(
        default_factory=lambda: datetime.datetime.now(datetime.UTC).isoformat()
    )
    level: Literal["info", "warn", "error", "success"] = "info"
    component: OpsComponent
    event_type: str
    message: str
    tenant_id: str | None = None
    service_id: str | None = None
    trace_id: str | None = None
    finding_id: str | None = None
    investigation_id: str | None = None
    rule_id: str | None = None
    rule_version: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("level", mode="before")
    @classmethod
    def normalize_level(cls, v: Any) -> Any:
        if isinstance(v, str):
            v_low = v.lower()
            if v_low in ("info", "warn", "error", "success"):
                return v_low
        return v


class _StreamTicket(BaseModel):
    ticket_id: str
    tenant_id: str
    app_id: str
    key_id: str | None = None
    auth_type: str = "api_key"
    operator_principal: str | None = None
    expires_at: float


class OpsEventBus:
    """
    In-memory bounded operational event bus supporting tenant-isolated SSE subscriptions.
    """
    def __init__(self, max_buffer_size: int = 500, ticket_ttl_seconds: float = 60.0):
        self.max_buffer_size = max_buffer_size
        self.ticket_ttl = ticket_ttl_seconds
        self._buffer: collections.deque[OpsEvent] = collections.deque(maxlen=max_buffer_size)
        self._subscribers: set[tuple[asyncio.Queue, str]] = set()
        self._tickets: dict[str, _StreamTicket] = {}
        self._lock = asyncio.Lock()

    def create_stream_ticket(
        self,
        tenant_id: str,
        app_id: str,
        key_id: str | None = None,
        auth_type: str = "api_key",
        operator_principal: str | None = None,
    ) -> str:
        """
        Creates a short-lived (60s), single-use stream ticket for SSE connections.
        Prevents long-lived API keys from appearing in browser URL query strings.
        """
        self._purge_expired_tickets()
        ticket_id = f"stk_{secrets.token_urlsafe(24)}"
        self._tickets[ticket_id] = _StreamTicket(
            ticket_id=ticket_id,
            tenant_id=tenant_id,
            app_id=app_id,
            key_id=key_id,
            auth_type=auth_type,
            operator_principal=operator_principal,
            expires_at=time.time() + self.ticket_ttl,
        )
        return ticket_id

    def consume_stream_ticket(self, ticket_id: str) -> _StreamTicket | None:
        """
        Validates and single-use consumes a stream ticket.
        """
        self._purge_expired_tickets()
        ticket = self._tickets.pop(ticket_id, None)
        if not ticket:
            return None
        if time.time() > ticket.expires_at:
            return None
        return ticket

    def validate_and_consume_ticket(self, ticket_id: str) -> tuple[str, str] | None:
        """Compatibility helper returning the tenant and app for a valid ticket."""
        ticket = self.consume_stream_ticket(ticket_id)
        if not ticket:
            return None
        return ticket.tenant_id, ticket.app_id

    def _purge_expired_tickets(self) -> None:
        now = time.time()
        expired = [tid for tid, t in self._tickets.items() if t.expires_at < now]
        for tid in expired:
            self._tickets.pop(tid, None)

    def publish(
        self,
        component: OpsComponent | OpsEvent,
        event_type: str | None = None,
        message: str | None = None,
        level: Literal["info", "warn", "error", "success"] = "info",
        tenant_id: str | None = None,
        service_id: str | None = None,
        trace_id: str | None = None,
        finding_id: str | None = None,
        investigation_id: str | None = None,
        rule_id: str | None = None,
        rule_version: int | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> OpsEvent | None:
        """
        Publishes an operational event to the buffer and active subscriber queues.
        Guaranteed non-blocking: drops queue put if a subscriber queue is full.
        Safe against unhandled exceptions breaking the caller.
        """
        try:
            if isinstance(component, OpsEvent):
                event = component
                target_tenant = event.tenant_id
            else:
                event = OpsEvent(
                    level=level,
                    component=component,
                    event_type=event_type or "system.event",
                    message=message or "",
                    tenant_id=tenant_id,
                    service_id=service_id,
                    trace_id=trace_id,
                    finding_id=finding_id,
                    investigation_id=investigation_id,
                    rule_id=rule_id,
                    rule_version=rule_version,
                    metadata=sanitize_ops_metadata(metadata),
                )
                target_tenant = tenant_id

            # Store in bounded circular buffer
            self._buffer.append(event)

            # Dispatch to active subscribers matching tenant
            dead_queues = []
            for queue, sub_tenant in list(self._subscribers):
                if sub_tenant == target_tenant:
                    try:
                        queue.put_nowait(event)
                    except asyncio.QueueFull:
                        pass
                    except Exception:  # noqa: BLE001 - Remove failed subscribers without interrupting others.
                        dead_queues.append((queue, sub_tenant))

            for dead in dead_queues:
                self._subscribers.discard(dead)

            return event
        except Exception as e:  # noqa: BLE001 - Best-effort publication must not fail the caller.
            logger.debug("Failed publishing ops event (non-fatal): %s", e)
            return None

    def get_recent(self, tenant_id: str, limit: int = 50) -> list[OpsEvent]:
        """Alias for get_buffered_events."""
        return self.get_buffered_events(tenant_id, limit)

    def unsubscribe(self, queue: asyncio.Queue, tenant_id: str) -> None:
        self._subscribers.discard((queue, tenant_id))

    def get_buffered_events(self, tenant_id: str, limit: int = 50) -> list[OpsEvent]:
        """Returns recent buffered events for a tenant, up to limit."""
        matching = [
            e for e in self._buffer
            if e.tenant_id == tenant_id
        ]
        return matching[-limit:]

    async def subscribe(
        self, tenant_id: str, replay_limit: int = 50
    ) -> AsyncGenerator[OpsEvent | None, None]:
        """
        Async generator for SSE streaming.
        Replays up to replay_limit recent buffered events, then yields real-time events.
        """
        queue: asyncio.Queue[OpsEvent] = asyncio.Queue(maxsize=100)
        sub_pair = (queue, tenant_id)
        self._subscribers.add(sub_pair)

        try:
            # 1. Replay recent events from the in-memory buffer
            for event in self.get_buffered_events(tenant_id, limit=replay_limit):
                yield event

            # 2. Stream real-time events from queue
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield event
                except TimeoutError:
                    # Timeout produces heartbeat ping via caller or SSE comment
                    yield None
        finally:
            self.unsubscribe(queue, tenant_id)

    def subscriber_count(self, tenant_id: str | None = None) -> int:
        """Returns number of active subscriber connections."""
        if tenant_id is None:
            return len(self._subscribers)
        return sum(1 for _, t in self._subscribers if t == tenant_id)

    def clear_buffer(self) -> None:
        """Clears the in-memory buffer (used in tests)."""
        self._buffer.clear()
        self._tickets.clear()


# Global singleton instance
ops_bus = OpsEventBus()
