import datetime
import uuid

from backend.models import DefenseActionModel, DefenseAuditLogModel, SecurityFinding


def test_manual_response_execution_and_rollback_are_state_gated(client, db_session, auth_headers, monkeypatch):
    monkeypatch.setattr("backend.config.settings.REDIS_URL", None)
    action = DefenseActionModel(
        action_id="manual-action",
        tenant_id="tenant-alpha",
        action_type="temporary_ip_block",
        scope="ternline_ingest",
        protection_mode="assisted",
        target_entity_type="ip_address",
        target_entity_id="192.0.2.40",
        status="approved",
        approved_by="reviewer@example.com",
        requested_by="system:response_planner",
        deduplication_fingerprint="manual-action-test",
        ttl_seconds=600,
    )
    db_session.add(action)
    db_session.commit()
    base = f"/api/v1/defense/actions/{action.action_id}"
    payload = {"rationale": "Confirmed the test containment is no longer needed."}

    early = client.post(f"{base}/rollback", headers=auth_headers, json=payload)
    assert early.status_code == 409

    action.expires_at = datetime.datetime.now(datetime.UTC) - datetime.timedelta(seconds=1)
    db_session.commit()
    expired = client.post(f"{base}/execute", headers=auth_headers)
    assert expired.status_code == 400
    assert "approval window has expired" in expired.json()["detail"]
    action.expires_at = None
    db_session.commit()

    executed = client.post(f"{base}/execute", headers=auth_headers)
    assert executed.status_code == 200
    assert executed.json()["status"] == "verified_active"
    assert client.post(f"{base}/execute", headers=auth_headers).status_code == 400

    wrong_actor = client.post(f"{base}/rollback", headers=auth_headers, json={**payload, "actor": "someone-else"})
    assert wrong_actor.status_code == 403

    rolled_back = client.post(f"{base}/rollback", headers=auth_headers, json=payload)
    assert rolled_back.status_code == 200
    assert rolled_back.json()["status"] == "rolled_back"
    assert client.post(f"{base}/rollback", headers=auth_headers, json=payload).status_code == 409

    logs = client.get("/api/v1/defense/audit", headers=auth_headers).json()
    log = next(entry for entry in logs if entry["action_id"] == action.action_id and entry["to_status"] == "rolled_back")
    assert log["transition_trigger"] == "analyst_rollback"
    assert log["actor"] == "key:payments-api"
    assert log["details"]["rationale"] == payload["rationale"]


def test_rollback_reports_missing_distributed_state_store(client, db_session, auth_headers, monkeypatch):
    monkeypatch.setattr("backend.config.settings.REDIS_URL", None)
    action = DefenseActionModel(
        action_id="redis-rollback-action",
        tenant_id="tenant-alpha",
        action_type="temporary_rate_limit",
        scope="ternline_ingest",
        target_entity_type="app_id",
        target_entity_id="fixture-app",
        status="verified_active",
        requested_by="system:response_planner",
        deduplication_fingerprint="redis-rollback-test",
        execution_result={"success": True, "redis_synced": True},
    )
    db_session.add(action)
    db_session.commit()

    response = client.post(
        f"/api/v1/defense/actions/{action.action_id}/rollback",
        headers=auth_headers,
        json={"rationale": "Remove the test rate limit."},
    )
    assert response.status_code == 200
    record = response.json()
    assert record["status"] == "rollback_failed"
    assert record["rollback_result"]["success"] is False
    assert record["rolled_back_at"] is None


def test_plan_defense_action_for_finding_endpoint(client, db_session, auth_headers):
    # Setup test finding
    finding_id = f"find-{uuid.uuid4().hex[:8]}"
    finding = SecurityFinding(
        finding_id=finding_id,
        tenant_id="tenant-alpha",
        detector_id="detector.auth.brute_force",
        detector_version="1.0.0",
        title="Excessive authentication failures",
        severity="high",
        confidence="high",
        description="Repeated failed logins from IP 198.51.100.99",
        evidence={"source_ip": "198.51.100.99"},
        status="open",
        created_at=datetime.datetime.now(datetime.UTC),
    )
    db_session.add(finding)
    db_session.commit()

    # Call POST /api/v1/defense/actions/plan/{finding_id}
    res = client.post(f"/api/v1/defense/actions/plan/{finding_id}", headers=auth_headers)
    assert res.status_code == 200
    actions = res.json()
    assert len(actions) >= 1
    assert any(a["target_entity_id"] == "198.51.100.99" for a in actions)
    assert any(a["action_type"] == "temporary_ip_block" for a in actions)


def test_list_defense_audit_logs_endpoint(client, db_session, auth_headers):
    # Setup audit log entry
    log_id = f"log-{uuid.uuid4().hex[:8]}"
    entry = DefenseAuditLogModel(
        log_id=log_id,
        action_id=None,
        tenant_id="tenant-alpha",
        from_status="observe",
        to_status="assisted",
        transition_trigger="defense.policy_updated",
        actor="operator:alice@security.org",
        details={"reason": "audit test verification"},
        timestamp=datetime.datetime.now(datetime.UTC),
    )
    db_session.add(entry)
    db_session.commit()

    # Call GET /api/v1/defense/audit
    res = client.get("/api/v1/defense/audit", headers=auth_headers)
    assert res.status_code == 200
    logs = res.json()
    assert len(logs) >= 1
    target = next((l for l in logs if l["log_id"] == log_id), None)
    assert target is not None
    assert target["actor"] == "operator:alice@security.org"
    assert target["to_status"] == "assisted"


def test_deep_search_query_endpoint(client, db_session, auth_headers, monkeypatch):
    monkeypatch.setattr('backend.config.settings.INVESTIGATOR_PROVIDER', 'mock')
    # Test POST /api/v1/investigations/query
    res = client.post(
        "/api/v1/investigations/query",
        headers=auth_headers,
        json={"query": "Investigate potential exfiltration pattern across api-service and worker-service"},
    )
    assert res.status_code == 200
    report = res.json()
    assert report["investigation_id"] is not None
    assert report["verdict"] in ("confirmed_threat", "likely_benign", "inconclusive")
    assert report["summary"] is not None
    assert len(report["hypotheses"]) >= 1
    assert len(report["recommended_mitigations"]) >= 1
