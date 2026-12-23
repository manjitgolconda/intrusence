"""
Stage 1 tests — health check, authentication, and protected routes.

Run with:  pytest tests/ -v
"""

import os
import sys
import pytest
from fastapi.testclient import TestClient

from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

# Set a valid SECRET_KEY for tests (before importing the app)
os.environ["SECRET_KEY"] = "test-secret-key-that-is-at-least-32-characters-long-for-testing"
os.environ["DATABASE_URL"] = "sqlite:///./test_ainids.db"

from backend.main import app


@pytest.fixture(scope="module")
def client():
    """Create a test client and clean up the test DB after."""
    with TestClient(app) as c:
        yield c
    # Clean up test database
    from backend.db import session as db_session
    if db_session.engine is not None:
        db_session.engine.dispose()
    for suffix in ("", "-wal", "-shm"):
        p = f"test_ainids.db{suffix}"
        if os.path.exists(p):
            os.remove(p)


@pytest.fixture(scope="module")
def admin_token(client: TestClient) -> str:
    """Create an admin user and return a valid JWT token."""
    from backend.db.session import SessionLocal
    from backend.db.models import User
    from backend.utils.security import hash_password

    db = SessionLocal()
    try:
        existing = db.query(User).filter(User.username == "testadmin").first()
        if not existing:
            user = User(
                username="testadmin",
                password_hash=hash_password("testpassword123"),
                role="admin",
            )
            db.add(user)
            db.commit()
    finally:
        db.close()

    response = client.post("/api/auth/login", json={
        "username": "testadmin",
        "password": "testpassword123",
    })
    assert response.status_code == 200
    return response.json()["access_token"]


class TestHealthCheck:
    """Health endpoint should be accessible without authentication."""

    def test_health_returns_200(self, client: TestClient):
        response = client.get("/api/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert data["service"] == "Intrusence"

    def test_health_has_version(self, client: TestClient):
        response = client.get("/api/health")
        assert "version" in response.json()


class TestAuthentication:
    """Login, token validation, and failure cases."""

    def test_login_success(self, client: TestClient, admin_token: str):
        # admin_token fixture already verified login works
        assert admin_token is not None
        assert len(admin_token) > 0

    def test_login_returns_user_info(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": "testpassword123",
        })
        data = response.json()
        assert data["token_type"] == "bearer"
        assert data["user"]["username"] == "testadmin"
        assert data["user"]["role"] == "admin"

    def test_login_wrong_password(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": "wrongpassword1",
        })
        assert response.status_code == 401

    def test_login_nonexistent_user(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "nonexistent",
            "password": "testpassword123",
        })
        assert response.status_code == 401

    def test_login_short_password_validation(self, client: TestClient):
        response = client.post("/api/auth/login", json={
            "username": "testadmin",
            "password": "short",
        })
        assert response.status_code == 422  # Pydantic validation


class TestProtectedRoutes:
    """Endpoints requiring JWT should reject unauthenticated requests."""

    def test_me_without_token(self, client: TestClient):
        response = client.get("/api/auth/me")
        assert response.status_code == 401

    def test_me_with_valid_token(self, client: TestClient, admin_token: str):
        response = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert response.status_code == 200
        data = response.json()
        assert data["username"] == "testadmin"

    def test_me_with_invalid_token(self, client: TestClient):
        response = client.get(
            "/api/auth/me",
            headers={"Authorization": "Bearer invalid.token.here"},
        )
        assert response.status_code == 401

    @pytest.mark.parametrize("path", [
        "/api/dashboard/stats",
        "/api/dashboard/trend",
        "/api/dashboard/threats",
        "/api/events",
        "/api/alerts",
        "/api/analytics/threat-distribution",
        "/api/analytics/hourly",
        "/api/analytics/severity-trend",
        "/api/analytics/radar",
        "/api/analytics/summary",
        "/api/ml/status",
        "/api/system/info",
        "/api/reports/events/csv",
        "/api/reports/alerts/csv",
    ])
    def test_endpoints_require_auth(self, client: TestClient, path: str):
        response = client.get(path)
        assert response.status_code == 401

    def test_authenticated_core_endpoints(self, client: TestClient, admin_token: str):
        headers = {"Authorization": f"Bearer {admin_token}"}
        for path in [
            "/api/dashboard/stats",
            "/api/dashboard/trend",
            "/api/dashboard/threats",
            "/api/events",
            "/api/alerts",
            "/api/analytics/threat-distribution",
            "/api/analytics/hourly",
            "/api/analytics/severity-trend",
            "/api/analytics/radar",
            "/api/analytics/summary",
            "/api/ml/status",
            "/api/system/info",
        ]:
            resp = client.get(path, headers=headers)
            assert resp.status_code == 200, f"{path} failed: {resp.status_code} {resp.text}"

    def test_alert_status_workflow_and_audit(self, client: TestClient, admin_token: str):
        from backend.db.session import SessionLocal
        from backend.db.models import TrafficEvent, Alert

        db = SessionLocal()
        try:
            ev = TrafficEvent(
                source_ip="192.168.1.99",
                destination_ip="10.0.0.5",
                protocol="TCP",
                prediction="MALICIOUS",
                attack_type="DDoS",
                confidence=0.95,
                risk_score=85,
                severity="CRITICAL",
                data_source="demo",
            )
            db.add(ev)
            db.flush()
            al = Alert(
                event_id=ev.id,
                source_ip=ev.source_ip,
                destination_ip=ev.destination_ip,
                attack_type=ev.attack_type,
                severity=ev.severity,
                confidence=ev.confidence,
                risk_score=ev.risk_score,
                status="NEW",
            )
            db.add(al)
            db.commit()
            alert_id = al.id
        finally:
            db.close()

        headers = {"Authorization": f"Bearer {admin_token}"}
        bad = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "BOGUS"}, headers=headers)
        assert bad.status_code == 422

        ok = client.patch(f"/api/alerts/{alert_id}/status", json={"status": "INVESTIGATING"}, headers=headers)
        assert ok.status_code == 200
        assert ok.json()["status"] == "INVESTIGATING"
        assert ok.json()["updated_by"] == "testadmin"

        audit = client.get(f"/api/alerts/{alert_id}/audit", headers=headers)
        assert audit.status_code == 200
        assert len(audit.json()) == 1
        assert audit.json()[0]["old_status"] == "NEW"
        assert audit.json()[0]["new_status"] == "INVESTIGATING"
