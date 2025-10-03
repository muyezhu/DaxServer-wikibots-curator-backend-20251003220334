from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from curator.main import app


@pytest.fixture
def client(monkeypatch, tmp_path):
    import curator.main as main_module

    def fake_setup_frontend_assets():
        dist_dir = tmp_path / "dist"
        assets_dir = dist_dir / "assets"
        assets_dir.mkdir(parents=True, exist_ok=True)
        index_file = dist_dir / "index.html"
        index_file.write_text("<html></html>")

        # Update frontend_dir to point to our temporary directory structure
        monkeypatch.setattr(main_module, "frontend_dir", str(tmp_path), raising=False)

    monkeypatch.setattr(main_module, "setup_frontend_assets", fake_setup_frontend_assets)

    with TestClient(app) as test_client:
        yield test_client


def test_register_success_sets_session(client, monkeypatch):
    monkeypatch.setenv("X_API_KEY", "valid-key")
    monkeypatch.setenv("X_USERNAME", "sessionuser")

    import curator.toolforge as toolforge
    monkeypatch.setattr(toolforge, "X_USERNAME", "sessionuser", raising=False)

    response = client.post("/auth/register", json={"api_key": "valid-key"})

    assert response.status_code == 200
    assert response.json()["username"] == "sessionuser"

    whoami = client.get("/auth/whoami")
    assert whoami.status_code == 200
    assert whoami.json() == {
        "username": "sessionuser",
        "authorized": True,
    }

    job_payload = {
        "name": "test-job",
        "cmd": "echo 'Hello'",
        "imagename": "python:3.11"
    }

    with patch("curator.toolforge.make_toolforge_request", new=AsyncMock(return_value={})):
        toolforge_response = client.post(
            "/api/toolforge/jobs/v1/tool/demo-tool/jobs/",
            json=job_payload,
        )

    assert toolforge_response.status_code == 200


def test_register_invalid_key(client, monkeypatch):
    monkeypatch.setenv("X_API_KEY", "valid-key")
    monkeypatch.setenv("X_USERNAME", "sessionuser")

    import curator.toolforge as toolforge
    monkeypatch.setattr(toolforge, "X_USERNAME", "sessionuser", raising=False)

    response = client.post("/auth/register", json={"api_key": "wrong"})

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"

    whoami = client.get("/auth/whoami")
    assert whoami.status_code == 401


def test_register_missing_username(client, monkeypatch):
    monkeypatch.setenv("X_API_KEY", "valid-key")
    monkeypatch.delenv("X_USERNAME", raising=False)

    import curator.toolforge as toolforge
    monkeypatch.setattr(toolforge, "X_USERNAME", None, raising=False)

    response = client.post("/auth/register", json={"api_key": "valid-key"})

    assert response.status_code == 500
    assert response.json()["detail"] == "Username not configured"

