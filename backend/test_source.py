"""Tests for /api/source/{tool_id}."""
import pytest
from fastapi.testclient import TestClient

from main import app
from source_view import TOOL_FILES

client = TestClient(app)


@pytest.mark.parametrize("tool_id", list(TOOL_FILES.keys()))
def test_source_returns_all_tools(tool_id):
    r = client.get(f"/api/source/{tool_id}")
    assert r.status_code == 200
    body = r.json()
    assert body["tool"] == tool_id
    assert body["path"].startswith("backend/") and body["path"].endswith(".py")
    assert body["lines"] > 10 and "def " in body["code"]


@pytest.mark.parametrize("bad_id", ["unknown", "../main", "common", "requirements"])
def test_source_rejects_unknown_or_traversal(bad_id):
    r = client.get(f"/api/source/{bad_id}")
    assert r.status_code in (400, 404)
