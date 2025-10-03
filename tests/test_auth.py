import os
from unittest.mock import patch
from fastapi.testclient import TestClient
from curator.main import app

client = TestClient(app)


def test_register_with_api_key_success():
    with patch.dict(os.environ, {"X_API_KEY": "test-key", "X_USERNAME": "test-user"}):
        # Register with the API key
        response_register = client.post("/auth/register", json={"api_key": "test-key"})
        assert response_register.status_code == 200
        assert response_register.json() == {"message": "Authentication successful"}

        # Verify the session is set by calling whoami
        response_whoami = client.get("/auth/whoami")
        assert response_whoami.status_code == 200
        assert response_whoami.json() == {"username": "test-user", "authorized": True}


def test_register_with_api_key_failure():
    with patch.dict(os.environ, {"X_API_KEY": "test-key"}):
        response = client.post("/auth/register", json={"api_key": "wrong-key"})
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid API key"}


def test_register_with_api_key_malformed_body():
    response = client.post("/auth/register", json={"wrong_field": "test-key"})
    assert response.status_code == 422  # Unprocessable Entity
    assert "detail" in response.json()
    assert "body" in response.json()["detail"][0]["loc"]
    assert "Field required" in response.json()["detail"][0]["msg"]