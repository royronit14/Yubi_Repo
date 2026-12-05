"""Tests for the main FastAPI application."""

import pytest
from fastapi import status
from starlette.testclient import TestClient

from src.sentinel.main import app


@pytest.fixture
def client() -> TestClient:
    """Create a test client for the FastAPI app."""
    return TestClient(app)


class TestHealthEndpoint:
    """Tests for the /health endpoint."""

    def test_health_check_returns_200(self, client: TestClient) -> None:
        """Health check should return 200 status."""
        response = client.get("/health")
        assert response.status_code == status.HTTP_200_OK

    def test_health_check_returns_healthy_status(self, client: TestClient) -> None:
        """Health check should return status 'healthy'."""
        response = client.get("/health")
        assert response.json()["status"] == "healthy"

    def test_health_check_returns_version(self, client: TestClient) -> None:
        """Health check should return version info."""
        response = client.get("/health")
        assert response.json()["version"] == "0.1.0"


class TestRootEndpoint:
    """Tests for the root endpoint."""

    def test_root_returns_app_info(self, client: TestClient) -> None:
        """Root endpoint should return app info."""
        response = client.get("/")
        assert response.status_code == status.HTTP_200_OK
        data = response.json()
        assert data["name"] == "Sentinel"
        assert "version" in data


class TestHealthEndpointValidation:
    """Property-based tests for health endpoint using Hypothesis."""

    def test_health_response_structure(self, client: TestClient) -> None:
        """Health response should always have required fields."""
        response = client.get("/health")
        assert response.status_code == status.HTTP_200_OK

        data = response.json()
        # Validate required fields
        assert "status" in data
        assert "version" in data

        # Validate types
        assert isinstance(data["status"], str)
        assert isinstance(data["version"], str)


class TestOpenAPISchema:
    """Tests for OpenAPI schema generation."""

    def test_openapi_schema_exists(self, client: TestClient) -> None:
        """OpenAPI schema should be available at /openapi.json."""
        response = client.get("/openapi.json")
        assert response.status_code == status.HTTP_200_OK

    def test_openapi_schema_has_health_endpoint(self, client: TestClient) -> None:
        """OpenAPI schema should include /health endpoint."""
        response = client.get("/openapi.json")
        schema = response.json()

        assert "/health" in schema["paths"]
        assert "get" in schema["paths"]["/health"]
