"""Phase 6 integration tests: FastAPI endpoints and analyst reviews persistence."""

from __future__ import annotations

import pytest


def test_api_health(api_client):
    resp = api_client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["database_ready"] is True


def test_api_packages_list(api_client):
    resp = api_client.get("/packages?limit=10")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] > 0
    assert len(data["items"]) <= 10


def test_api_package_detail_and_risk(api_client):
    # 1. Detail of httpkit
    resp = api_client.get("/packages/httpkit")
    assert resp.status_code == 200
    data = resp.json()
    assert data["project"]["normalized_name"] == "httpkit"

    # 2. Risk breakdown of htpkit
    resp_risk = api_client.get("/packages/htpkit/risk")
    assert resp_risk.status_code == 200
    risk = resp_risk.json()
    assert risk["typo_score"] > 0.8
    assert "explanation" in risk


def test_api_package_graph(api_client):
    resp = api_client.get("/packages/httpkit/graph?depth=1")
    assert resp.status_code == 200
    data = resp.json()
    assert "nodes" in data and "edges" in data


def test_api_experiments_list(api_client):
    resp = api_client.get("/experiments")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_api_post_review_and_persistence(api_client):
    payload = {
        "candidate_id": "htpkit",
        "label": "positive",
        "reviewer": "test_analyst",
        "evidence_url": "https://example.org/test-advisory",
        "notes": "Verified typo candidate in test",
    }
    resp = api_client.post("/reviews", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert data["review_id"] > 0

    # Query package detail to check review is returned
    resp_detail = api_client.get("/packages/htpkit")
    assert resp_detail.status_code == 200
    reviews = resp_detail.json()["analyst_reviews"]
    assert any(r["reviewer"] == "test_analyst" for r in reviews)


@pytest.mark.parametrize("path", ["/packages/bad%20name", "/packages/-foo/risk", "/packages/a%3Bb/graph"])
def test_api_invalid_name_is_client_error(api_client, path):
    assert api_client.get(path).status_code == 400


def test_api_review_name_is_canonicalized(api_client):
    resp = api_client.post("/reviews", json={"candidate_id": "Data_Frames", "label": "unknown", "reviewer": "x"})
    assert resp.status_code == 200
    assert resp.json()["candidate_id"] == "data-frames"
    assert len(api_client.get("/packages/data-frames").json()["analyst_reviews"]) == 1


def test_api_review_requires_known_package(api_client):
    resp = api_client.post("/reviews", json={"candidate_id": "no-such-pkg", "label": "positive", "reviewer": "x"})
    assert resp.status_code == 404
