import datetime as dt
import os
import socket
import threading
from pathlib import Path
from uuid import uuid4

import pytest

from backend.api.topology import build_topology
from backend.core.security import hash_password
from backend.main import app
from backend.models import EventModel, SecurityFinding, UserModel, WorkspaceMemberModel


@pytest.fixture
def console_workspace(db_session):
    suffix = uuid4().hex[:10]
    user = UserModel(
        id=f"console-{suffix}", email=f"console-{suffix}@example.org",
        hashed_password=hash_password("Console-only-password-123"),
        role="owner", tenant_id="tenant-alpha", is_active=True, is_verified=True,
    )
    db_session.add(user)
    db_session.flush()
    memberships = [
        WorkspaceMemberModel(id=f"{suffix}-{tenant}", user_id=user.id, tenant_id=tenant, role=role)
        for tenant, role in [("tenant-alpha", "owner"), ("tenant-beta", "viewer")]
    ]
    db_session.add_all(memberships)
    now = dt.datetime.now(dt.UTC).replace(tzinfo=None)
    for tenant, short, service, kind, hours in [
        ("tenant-alpha", "a", "billing", "console_%literal", 0),
        ("tenant-alpha", "b", "payments", "console-other", 0),
        ("tenant-alpha", "old", "older", "console_%literal", 48),
        ("tenant-beta", "x", "beta-private", "console_%literal", 0),
    ]:
        db_session.add(EventModel(
            event_id=f"{suffix}-{short}", timestamp=now - dt.timedelta(hours=hours, seconds=5),
            tenant_id=tenant, app_id="payments-api", service_id=service, event_type=kind,
            trace_id=f"trace-{suffix}", severity="info",
        ))
    db_session.flush()
    db_session.add(SecurityFinding(
        finding_id=f"finding-{suffix}", tenant_id="tenant-alpha", detector_id="test",
        detector_version="1", title="Fixture finding", severity="low",
        description="Test-only persisted evidence", event_id=f"{suffix}-a", status="open",
    ))
    db_session.commit()
    return user.email, suffix, now, memberships


def login(client, email):
    response = client.post("/api/v1/auth/login", json={
        "email": email, "password": "Console-only-password-123",
    })
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_topology_does_not_infer_cross_app_edges():
    graph = build_topology(
        [("a", "one", "shared"), ("b", "two", "shared"), ("c", "one", "shared")],
        [("a", "f1", "Stored finding")], True,
    )
    assert graph.complete
    assert [(edge.a, edge.b, edge.trace_ids) for edge in graph.edges] == [("a", "c", ["shared"])]
    assert graph.nodes[0].findings[0].finding_id == "f1"
    assert not build_topology([(str(i), "app", "one") for i in range(17)], [], True).complete


def test_console_filters_graph_and_auth(client, db_session, console_workspace):
    email, suffix, now, memberships = console_workspace
    headers = login(client, email)
    params = {"from": (now - dt.timedelta(hours=1)).isoformat() + "Z", "to": now.isoformat() + "Z"}
    assert client.get("/api/v1/topology", params=params).status_code == 401
    fake_workspace = {**headers, "X-Workspace-ID": "tenant-beta"}
    events = client.get("/api/v1/events", headers=fake_workspace, params={**params, "q": "_%"})
    assert [x["event_id"] for x in events.json()] == [f"{suffix}-a"]
    hunt = client.get("/api/v1/events/search", headers=headers, params={**params, "q": "_%"}).json()
    assert hunt["summary"]["total_events"] == 1
    assert hunt["events"][0]["event_id"] == f"{suffix}-a"
    second = client.get("/api/v1/events", headers=headers, params={**params, "limit": 1, "offset": 1}).json()
    assert [row["event_id"] for row in second] == [f"{suffix}-a"]
    graph = client.get("/api/v1/topology", headers=headers, params=params).json()
    assert graph["edges"] == [{"a": "billing", "b": "payments", "trace_ids": [f"trace-{suffix}"]}]
    assert next(x for x in graph["nodes"] if x["id"] == "billing")["findings"][0]["finding_id"] == f"finding-{suffix}"
    assert client.get("/api/v1/topology", headers=headers, params={**params, "to": params["from"]}).status_code == 400
    listing = client.get("/api/v1/workspaces", headers=headers).json()
    assert {x["id"] for x in listing} == {"tenant-alpha", "tenant-beta"}
    key_page = client.get("/api/v1/keys", headers=headers, params={"limit": 1}).json()
    assert len(key_page) == 1 and "key_hash" not in key_page[0] and "api_key" not in key_page[0]
    for route in ("apps", "keys", "rules"):
        assert client.get(f"/api/v1/{route}", headers=headers, params={"limit": 201}).status_code == 422
    memberships[0].role = "viewer"
    db_session.commit()
    assert client.get("/api/v1/keys", headers=headers).status_code == 403
    assert client.get("/api/v1/events", headers=headers).status_code == 200
    switched = client.post("/api/v1/workspaces/switch", headers=headers, json={"tenant_id": "tenant-beta"})
    assert switched.status_code == 200, switched.text
    beta = {"Authorization": f"Bearer {switched.json()['access_token']}"}
    assert client.get(f"/api/v1/events/{suffix}-a", headers=beta).status_code == 404
    assert client.get("/api/v1/events", headers=beta).json()[0]["event_id"] == f"{suffix}-x"
    assert client.post(f"/api/v1/findings/finding-{suffix}/feedback", headers=beta, json={
        "status": "resolved", "reason": "Reviewed evidence",
    }).status_code == 403
    db_session.delete(memberships[1])
    db_session.commit()
    assert client.get("/api/v1/events", headers=beta).status_code == 403
    assert client.get("/api/v1/auth/me", headers=login(client, email)).json()["tenant_id"] == "tenant-alpha"


def test_console_openapi_and_account_entrypoints(client):
    paths = app.openapi()["paths"]
    assert {"from", "to", "q"} <= {p["name"] for p in paths["/api/v1/events"]["get"]["parameters"]}
    assert paths["/api/v1/topology"]["get"]["security"]
    assert "Sign in to Ternline" in client.get("/console").text
    assert 'id="gateForm"' in client.get("/verify-email").text
    assert 'id="gateForm"' in client.get("/reset-password").text
    assert "gateFormRegister" in client.get("/console-legacy.html").text


def test_browser_console_e2e(client, console_workspace, tmp_path, monkeypatch):
    browser_api = pytest.importorskip("playwright.sync_api")
    import uvicorn

    from backend.core.email import email_service

    email, suffix, _, _ = console_workspace
    outbound = {}

    def verification_email(*, to_email, token, tenant_name):
        outbound["verify"] = token
        return True

    def reset_email(*, to_email, token):
        outbound["reset"] = token
        return True

    monkeypatch.setattr(email_service, "send_verification_email", verification_email)
    monkeypatch.setattr(email_service, "send_password_reset_email", reset_email)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    ready = threading.Event()

    class TestServer(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets)
            ready.set()

    server = TestServer(uvicorn.Config(app, lifespan="off", log_level="error"))
    runner = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    runner.start()
    try:
        assert ready.wait(8)
        with browser_api.sync_playwright() as pw:
            browser = pw.chromium.launch(executable_path=os.getenv("TERNLINE_CHROMIUM") or None)
            page = browser.new_page(viewport={"width": 1366, "height": 900}, reduced_motion="reduce")
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            origin = f"http://127.0.0.1:{port}"
            page.goto(f"{origin}/")
            page.get_by_role("heading", name="Trace security findings to their source.").wait_for()
            page.screenshot(path=str(Path(tmp_path) / "landing-desktop.png"))
            page.get_by_role("heading", name="Connect the services you already run.").scroll_into_view_if_needed()
            page.screenshot(path=str(Path(tmp_path) / "landing-desktop-scrolled.png"))
            sdk_link = page.get_by_role("link", name="Read the SDK guide")
            assert sdk_link.get_attribute("href") == "/documentation#sdk-python"
            assert 'id="sdk-python"' in page.request.get(f"{origin}/documentation").text()
            health_link = page.get_by_role("link", name="API health").get_attribute("href")
            health = page.request.get(origin + health_link)
            assert health.ok and health.json()["status"] == "ok"
            page.set_viewport_size({"width": 390, "height": 844})
            page.evaluate("window.scrollTo(0, 0)")
            assert page.evaluate("document.documentElement.scrollWidth") == 390
            page.screenshot(path=str(Path(tmp_path) / "landing-mobile.png"))
            menu = page.get_by_role("button", name="Menu")
            menu.focus()
            menu.press("Enter")
            page.get_by_role("navigation", name="Main navigation").get_by_role("link", name="Sign in").wait_for()
            page.keyboard.press("Escape")
            assert menu.get_attribute("aria-expanded") == "false"
            page.get_by_role("link", name="Create a workspace").click()
            page.get_by_role("heading", name="Create an account").wait_for()
            page.goto(f"{origin}/")
            page.get_by_role("link", name="Open console").click()
            assert not page.get_by_label("Backend URL").count()
            page.set_viewport_size({"width": 1366, "height": 900})
            page.screenshot(path=str(Path(tmp_path) / "signin-desktop.png"))
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth") == 390
            page.screenshot(path=str(Path(tmp_path) / "signin-mobile.png"))
            page.get_by_role("link", name="Create an account").click()
            signup = f"new-{suffix}@example.org"
            page.get_by_label("Full name").fill("Browser Operator")
            page.get_by_label("Workspace name").fill(f"Browser Workspace {suffix}")
            page.get_by_label("Work email").fill(signup)
            page.get_by_label("Password", exact=True).fill("Browser-register-password-123")
            page.get_by_role("button", name="Create account").click()
            page.get_by_role("status").get_by_text("Registration successful", exact=False).wait_for()
            page.goto(f"{origin}/console?token={outbound['verify']}")
            assert "token=" not in page.url
            page.get_by_role("button", name="Verify email").click()
            page.get_by_role("status").get_by_text("Your email is verified", exact=False).wait_for()
            page.get_by_role("link", name="Back to sign in").click()
            page.get_by_role("link", name="Forgot password?").click()
            page.screenshot(path=str(Path(tmp_path) / "recovery-mobile.png"))
            page.get_by_label("Work email").fill(signup)
            page.get_by_role("button", name="Request reset link").click()
            page.get_by_role("status").get_by_text("If eligible", exact=False).wait_for()
            page.goto(f"{origin}/console?reset=true&token={outbound['reset']}")
            assert "token=" not in page.url
            page.get_by_label("New password", exact=True).fill("Browser-reset-password-123")
            page.get_by_role("button", name="Reset password").click()
            page.get_by_role("status").get_by_text("Password successfully reset", exact=False).wait_for()
            page.get_by_role("link", name="Back to sign in").click()
            page.get_by_label("Work email").fill(signup)
            page.get_by_label("Password", exact=True).fill("Browser-reset-password-123")
            page.get_by_role("button", name="Sign in").click()
            page.get_by_role("heading", name="Recent findings").wait_for()
            page.set_viewport_size({"width": 1366, "height": 900})
            page.goto(f"{origin}/console")
            page.locator('input[name=email]').fill(email)
            page.locator('input[name=password]').fill("Console-only-password-123")
            page.locator('input[name=password]').press("Enter")
            page.get_by_role("heading", name="Recent findings").wait_for()
            page.screenshot(path=str(Path(tmp_path) / "desktop.png"))
            page.locator("#sidebarNav").get_by_role("button", name="Incidents", exact=True).click()
            page.get_by_role("button", name="Create", exact=True).click()
            page.get_by_label("Title", exact=True).fill("Browser incident")
            page.get_by_label("Summary", exact=True).fill("Created by the console integration test")
            page.locator("#drawerBody").get_by_role("button", name="Create", exact=True).click()
            page.get_by_role("heading", name="Backend response").wait_for()
            page.keyboard.press("Escape")
            page.reload()
            page.locator('input[name=email]').fill(email)
            page.locator('input[name=password]').fill("Console-only-password-123")
            page.locator('input[name=password]').press("Enter")
            page.get_by_role("heading", name="Recent findings").wait_for()
            page.locator("#sidebarNav").get_by_role("button", name="Incidents", exact=True).click()
            page.get_by_role("cell", name="Browser incident").wait_for()
            page.locator("#sidebarNav").get_by_role("button", name="Event explorer").click()
            page.locator("#eventFilters").get_by_label("Search", exact=True).fill("_%")
            page.get_by_role("button", name="Search events").click()
            page.get_by_role("button", name=f"{suffix}-a").click()
            page.locator("#drawerBody").get_by_text("console_%literal", exact=False).wait_for()
            page.keyboard.press("Escape")
            page.locator("#wsSelect").select_option("tenant-beta")
            page.get_by_role("button", name=f"{suffix}-x").wait_for()
            assert page.get_by_role("button", name=f"{suffix}-a").count() == 0
            page.locator("#sidebarNav").get_by_role("button", name="Service topology").click()
            page.get_by_role("heading", name="Dependency explorer").wait_for()
            page.locator("#tgInspector").scroll_into_view_if_needed()
            page.screenshot(path=str(Path(tmp_path) / "desktop-scrolled.png"))
            page.set_viewport_size({"width": 390, "height": 844})
            page.get_by_role("button", name="Menu", exact=True).click()
            page.locator("#sidebarNav").get_by_role("button", name="Service topology").click()
            page.get_by_role("heading", name="Dependency explorer").wait_for()
            assert page.evaluate("document.documentElement.scrollWidth") == 390
            page.screenshot(path=str(Path(tmp_path) / "mobile.png"))
            page.locator("#tgInspector").scroll_into_view_if_needed()
            page.screenshot(path=str(Path(tmp_path) / "mobile-scrolled.png"))
            assert not errors
            browser.close()
    finally:
        server.should_exit = True
        runner.join(10)
        listener.close()
