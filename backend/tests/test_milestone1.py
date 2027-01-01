from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database.seed import DEMO_PASSWORD, seed_database
from app.database.session import Base, get_db
from app.main import app


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    db_file = Path(tmp_path_factory.mktemp("db")) / "test_m1.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False})
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as db:
        seed_database(db)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def _login(client: TestClient, email: str) -> dict:
    resp = client.post("/api/auth/login", json={"email": email, "password": DEMO_PASSWORD})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_health(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_login_refresh_and_me(client: TestClient):
    tokens = _login(client, "analyst@banka.sim")
    assert tokens["user"]["role"] == "security_analyst"
    assert tokens["user"]["bank"]["code"] == "BANK_A"

    me = client.get("/api/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@banka.sim"

    refreshed = client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200
    assert "access_token" in refreshed.json()


def test_bank_tenant_isolation(client: TestClient):
    bank_a_tokens = _login(client, "analyst@banka.sim")
    headers = {"Authorization": f"Bearer {bank_a_tokens['access_token']}"}

    banks_resp = client.get("/api/banks", headers=headers)
    assert banks_resp.status_code == 200
    assert len(banks_resp.json()) == 1
    assert banks_resp.json()[0]["code"] == "BANK_A"

    # Bank A analyst can view Bank A dashboard
    dash_a = client.get("/api/banks/11111111-1111-4111-8111-111111111111/dashboard", headers=headers)
    assert dash_a.status_code == 200
    assert dash_a.json()["total_security_events"] == 21
    assert dash_a.json()["active_incidents"] == 1

    # Bank A analyst must be blocked from Bank B dashboard
    dash_b = client.get("/api/banks/22222222-2222-4222-8222-222222222222/dashboard", headers=headers)
    assert dash_b.status_code == 403


def test_rbac_enforcement(client: TestClient):
    analyst_tokens = _login(client, "analyst@banka.sim")
    admin_tokens = _login(client, "admin@banka.sim")

    # Security Analyst cannot view audit logs or bank user management
    audit_denied = client.get("/api/audit", headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"})
    assert audit_denied.status_code == 403

    # Bank Admin can view bank users and Bank A audit logs
    users_ok = client.get(
        "/api/banks/11111111-1111-4111-8111-111111111111/users",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    assert users_ok.status_code == 200
    assert len(users_ok.json()) == 3

    audit_ok = client.get("/api/audit", headers={"Authorization": f"Bearer {admin_tokens['access_token']}"})
    assert audit_ok.status_code == 200
    assert len(audit_ok.json()) >= 1
