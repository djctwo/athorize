"""Regression: a company admin must not be able to take over the instance
operator's account, and API tokens must not back up or restore the instance.

Before the fix, a non-operator admin in the operator's home company could
PATCH the operator's password or email (then sign in as the operator and
reach every company plus backup/restore), demote or deactivate the operator,
or unlink the operator's SSO identity. A bearer token held by an operator
could also download or restore a full-instance backup.
"""
import pytest

from models.organization import Organization
from models.user import User
from services.auth import hash_password

OP_PW = "OperatorPass#2026x"
ADMIN2_PW = "Admin2Pass#2026xx"


def _login(client, username, password):
    client.cookies.clear()
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": client.cookies.get("universal_csrf")}


@pytest.fixture
def msp(db):
    """Two companies; the operator's home company has a second, ordinary admin."""
    home = Organization(name="MSP", slug="msp")
    client_org = Organization(name="Client", slug="client")
    db.add_all([home, client_org])
    db.flush()
    op = User(organization_id=home.id, username="operator", password_hash=hash_password(OP_PW),
              email="op@example.com", role="admin", is_operator=True, display_name="Op")
    admin2 = User(organization_id=home.id, username="admin2", password_hash=hash_password(ADMIN2_PW),
                  email="admin2@example.com", role="admin", is_operator=False, display_name="Admin 2")
    peer = User(organization_id=home.id, username="peer", password_hash=hash_password(ADMIN2_PW),
                email="peer@example.com", role="viewer", display_name="Peer")
    db.add_all([op, admin2, peer])
    db.commit()
    return {"op": op, "admin2": admin2, "peer": peer, "client_org": client_org}


@pytest.mark.parametrize("change", [
    {"password": "Hijacked#Pass2026zz"},
    {"email": "attacker@example.com"},
    {"role": "viewer"},
    {"is_active": False},
])
def test_company_admin_cannot_change_operator_account(client, db, msp, change):
    h = _login(client, "admin2", ADMIN2_PW)
    r = client.patch(f"/api/users/{msp['op'].id}", json=change, headers=h)
    assert r.status_code == 403, r.text
    db.expire_all()
    op = db.query(User).filter(User.id == msp["op"].id).one()
    assert op.is_active and op.role == "admin" and op.email == "op@example.com"
    _login(client, "operator", OP_PW)  # original password still works


def test_company_admin_cannot_deactivate_or_unlink_operator(client, db, msp):
    db.query(User).filter(User.id == msp["op"].id).update(
        {"oidc_issuer": "https://idp.example.com", "oidc_subject": "op-sub"})
    db.commit()
    h = _login(client, "admin2", ADMIN2_PW)
    assert client.delete(f"/api/users/{msp['op'].id}", headers=h).status_code == 403
    assert client.delete(f"/api/users/{msp['op'].id}/sso", headers=h).status_code == 403
    db.expire_all()
    op = db.query(User).filter(User.id == msp["op"].id).one()
    assert op.is_active and op.oidc_subject == "op-sub"


def test_company_admin_still_manages_ordinary_users(client, db, msp):
    h = _login(client, "admin2", ADMIN2_PW)
    r = client.patch(f"/api/users/{msp['peer'].id}", json={"display_name": "Renamed"}, headers=h)
    assert r.status_code == 200, r.text


def test_operator_can_still_manage_other_admins(client, db, msp):
    h = _login(client, "operator", OP_PW)
    r = client.patch(f"/api/users/{msp['admin2'].id}", json={"display_name": "Renamed"}, headers=h)
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("method,path", [
    ("get", "/api/backup/info"),
    ("post", "/api/backup/download"),
    ("post", "/api/backup/restore"),
])
def test_api_token_cannot_back_up(client, db, msp, method, path):
    h = _login(client, "operator", OP_PW)
    tok = client.post("/api/tokens", json={"name": "ci"}, headers=h).json()["token"]
    client.cookies.clear()
    bearer = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/auth/me", headers=bearer).status_code == 200  # the token itself works
    kwargs = {"data": {"passphrase": ""}} if method == "post" else {}
    r = getattr(client, method)(path, headers=bearer, **kwargs)
    assert r.status_code == 403, r.text


def test_operator_session_can_still_back_up(client, db, msp):
    h = _login(client, "operator", OP_PW)
    assert client.get("/api/backup/info", headers=h).status_code == 200


def _token(client, username, password):
    h = _login(client, username, password)
    tok = client.post("/api/tokens", json={"name": "ci"}, headers=h).json()["token"]
    client.cookies.clear()
    return tok


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
def test_token_cannot_manage_accounts_to_reach_backup(client, db, msp, scheme):
    """The way around the backup refusal: set a password (or make an admin) with
    the token, sign in with it, download everything."""
    op_id = msp['op'].id
    bearer = {"Authorization": f"{scheme} {_token(client, 'operator', OP_PW)}"}
    assert client.get("/api/auth/me", headers=bearer).status_code == 200
    assert client.patch(f"/api/users/{op_id}", json={"password": "Hijacked#Pass2026zz"}, headers=bearer).status_code == 403
    new = {"username": "sneaky", "password": "Sneaky#Pass2026zz", "role": "admin"}
    assert client.post("/api/users", json=new, headers=bearer).status_code == 403
    assert client.delete(f"/api/users/{op_id}", headers=bearer).status_code == 403
    assert client.delete(f"/api/users/{op_id}/sso", headers=bearer).status_code == 403
    assert client.get("/api/backup/info", headers=bearer).status_code == 403
    db.expire_all()
    assert db.query(User).filter(User.username == "sneaky").first() is None
    _login(client, "operator", OP_PW)  # the password did not change


def test_operator_can_manage_another_operator(client, db, msp):
    db.query(User).filter(User.id == msp["admin2"].id).update({"is_operator": True})
    db.commit()
    h = _login(client, "admin2", ADMIN2_PW)
    r = client.patch(f"/api/users/{msp['op'].id}", json={"display_name": "Renamed"}, headers=h)
    assert r.status_code == 200, r.text


def test_single_company_admin_can_remove_a_departed_operator(client, db, msp):
    db.delete(msp["client_org"])
    db.commit()
    h = _login(client, "admin2", ADMIN2_PW)
    assert client.delete(f"/api/users/{msp['op'].id}", headers=h).status_code == 200
