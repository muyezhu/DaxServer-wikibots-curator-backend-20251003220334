import os
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient
from curator.main import app
from curator.toolforge import verify_user

client = TestClient(app)


def test_register_with_valid_api_key(monkeypatch):
    """Test successful registration with valid API key."""
    # Set environment variables
    monkeypatch.setenv("X_API_KEY", "test-api-key-12345")
    monkeypatch.setenv("X_USERNAME", "apiuser")
    
    # Make request with valid API key
    response = client.post(
        "/auth/register",
        json={"api_key": "test-api-key-12345"}
    )
    
    assert response.status_code == 200
    assert response.json() == {
        "message": "Authentication successful",
        "username": "apiuser"
    }
    
    # Verify that subsequent requests with the session work
    # Test the whoami endpoint to verify session is set correctly
    response = client.get("/auth/whoami")
    assert response.status_code == 200
    assert response.json()["username"] == "apiuser"
    assert response.json()["authorized"] is True


def test_register_with_invalid_api_key(monkeypatch):
    """Test registration failure with invalid API key."""
    # Set environment variables
    monkeypatch.setenv("X_API_KEY", "correct-api-key")
    monkeypatch.setenv("X_USERNAME", "apiuser")
    
    # Make request with invalid API key
    response = client.post(
        "/auth/register",
        json={"api_key": "wrong-api-key"}
    )
    
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid API key"


def test_register_without_environment_variables():
    """Test registration failure when environment variables are not set."""
    # Temporarily remove environment variables
    with patch.dict(os.environ, {}, clear=True):
        # Ensure X_API_KEY and X_USERNAME are not in the environment
        response = client.post(
            "/auth/register",
            json={"api_key": "any-key"}
        )
        
        assert response.status_code == 500
        assert "Server configuration error" in response.json()["detail"]


def test_register_missing_x_api_key(monkeypatch):
    """Test registration failure when X_API_KEY is not set."""
    # Only set X_USERNAME, not X_API_KEY
    monkeypatch.delenv("X_API_KEY", raising=False)
    monkeypatch.setenv("X_USERNAME", "apiuser")
    
    response = client.post(
        "/auth/register",
        json={"api_key": "test-key"}
    )
    
    assert response.status_code == 500
    assert "Server configuration error" in response.json()["detail"]


def test_register_missing_x_username(monkeypatch):
    """Test registration failure when X_USERNAME is not set."""
    # Only set X_API_KEY, not X_USERNAME
    monkeypatch.setenv("X_API_KEY", "test-api-key")
    monkeypatch.delenv("X_USERNAME", raising=False)
    
    response = client.post(
        "/auth/register",
        json={"api_key": "test-api-key"}
    )
    
    assert response.status_code == 500
    assert "Server configuration error" in response.json()["detail"]


def test_register_with_empty_api_key(monkeypatch):
    """Test registration failure with empty API key."""
    # Set environment variables
    monkeypatch.setenv("X_API_KEY", "test-api-key")
    monkeypatch.setenv("X_USERNAME", "apiuser")
    
    # Make request with empty API key
    response = client.post(
        "/auth/register",
        json={"api_key": ""}
    )
    
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid API key"


def test_register_without_body():
    """Test registration failure when no body is provided."""
    response = client.post("/auth/register")
    
    # FastAPI will return 422 for validation error
    assert response.status_code == 422


def test_register_with_malformed_body():
    """Test registration failure with malformed request body."""
    response = client.post(
        "/auth/register",
        json={"wrong_field": "value"}
    )
    
    # FastAPI will return 422 for validation error
    assert response.status_code == 422


@patch("curator.toolforge.make_toolforge_request")
def test_api_key_auth_with_verify_user(mock_make_request, monkeypatch):
    """Test that API key authentication allows access to protected endpoints."""
    from importlib import reload
    import curator.toolforge
    
    # Set environment variables
    monkeypatch.setenv("X_API_KEY", "secure-api-key")
    monkeypatch.setenv("X_USERNAME", "apiuser")
    
    # Reload the toolforge module to pick up the new X_USERNAME
    reload(curator.toolforge)
    
    # First, register with API key
    response = client.post(
        "/auth/register",
        json={"api_key": "secure-api-key"}
    )
    assert response.status_code == 200
    
    # Now test a protected endpoint that uses verify_user
    mock_response = {"id": "job1", "status": "pending"}
    mock_make_request.return_value = mock_response
    
    job_config_data = {
        "name": "test-job",
        "cmd": "echo 'Hello from API key auth!'",
        "imagename": "debian:latest"
    }
    
    response = client.post(
        "/api/toolforge/jobs/v1/tool/test-tool/jobs/",
        json=job_config_data,
    )
    
    # Should succeed because session was set by API key auth
    assert response.status_code == 200
    assert response.json() == mock_response


def test_logout_after_api_key_auth(monkeypatch):
    """Test that logout works after API key authentication."""
    # Set environment variables
    monkeypatch.setenv("X_API_KEY", "test-api-key")
    monkeypatch.setenv("X_USERNAME", "apiuser")
    
    # Register with API key
    response = client.post(
        "/auth/register",
        json={"api_key": "test-api-key"}
    )
    assert response.status_code == 200
    
    # Verify session is active
    response = client.get("/auth/whoami")
    assert response.status_code == 200
    assert response.json()["username"] == "apiuser"
    
    # Logout
    response = client.get("/auth/logout")
    assert response.status_code == 200
    
    # Verify session is cleared
    response = client.get("/auth/whoami")
    assert response.status_code == 401
    assert response.json()["message"] == "Not authenticated"