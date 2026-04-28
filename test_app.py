import os
from pathlib import Path

from fastapi.testclient import TestClient


def build_client(tmp_path: Path, mode: str = "DEV") -> TestClient:
    os.environ["MODE"] = mode
    os.environ["DOCS_USER"] = "valid_user"
    os.environ["DOCS_PASSWORD"] = "valid_password"
    os.environ["JWT_SECRET"] = "test-secret"
    os.environ["JWT_ACCESS_TOKEN_EXPIRE_MINUTES"] = "60"
    os.environ["DATABASE_PATH"] = str(tmp_path / "test.db")

    import importlib
    import app as app_module

    importlib.reload(app_module)
    return TestClient(app_module.create_app())


def test_register_basic_login_and_jwt_flow(tmp_path: Path) -> None:
    client = build_client(tmp_path)

    register_response = client.post(
        "/register",
        json={"username": "alice", "password": "qwerty123", "role": "user"},
    )
    assert register_response.status_code == 201

    basic_response = client.get("/login", auth=("alice", "qwerty123"))
    assert basic_response.status_code == 200
    assert basic_response.json()["secret"] == "You got my secret, welcome"

    jwt_response = client.post("/login", json={"username": "alice", "password": "qwerty123"})
    assert jwt_response.status_code == 200
    token = jwt_response.json()["access_token"]

    protected_response = client.get(
        "/protected_resource",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert protected_response.status_code == 200
    assert protected_response.json()["message"] == "Access granted"


def test_docs_auth_in_dev_and_hidden_in_prod(tmp_path: Path) -> None:
    dev_client = build_client(tmp_path / "dev", mode="DEV")
    unauthorized = dev_client.get("/docs")
    assert unauthorized.status_code == 401

    authorized = dev_client.get("/docs", auth=("valid_user", "valid_password"))
    assert authorized.status_code == 200

    prod_client = build_client(tmp_path / "prod", mode="PROD")
    hidden = prod_client.get("/docs")
    assert hidden.status_code == 404


def test_todo_crud(tmp_path: Path) -> None:
    client = build_client(tmp_path)

    created = client.post("/todos", json={"title": "Buy groceries", "description": "Milk"})
    assert created.status_code == 201
    todo_id = created.json()["id"]

    fetched = client.get(f"/todos/{todo_id}")
    assert fetched.status_code == 200

    updated = client.put(
        f"/todos/{todo_id}",
        json={"title": "Buy groceries", "description": "Milk and bread", "completed": True},
    )
    assert updated.status_code == 200
    assert updated.json()["completed"] is True

    deleted = client.delete(f"/todos/{todo_id}")
    assert deleted.status_code == 200


def test_role_based_access(tmp_path: Path) -> None:
    client = build_client(tmp_path)
    client.post("/register", json={"username": "guest1", "password": "guestpass", "role": "guest"})
    token_response = client.post("/login", json={"username": "guest1", "password": "guestpass"})
    token = token_response.json()["access_token"]

    forbidden = client.get("/admin/dashboard", headers={"Authorization": f"Bearer {token}"})
    assert forbidden.status_code == 403

    allowed = client.get("/guest/welcome", headers={"Authorization": f"Bearer {token}"})
    assert allowed.status_code == 200
