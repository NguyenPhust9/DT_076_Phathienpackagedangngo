"""Shared pytest fixtures. All tests run OFFLINE against the DEMO fixture (tmp copies)."""

from __future__ import annotations

import os
import socket

import pytest

from package_risk.fixtures import write_fixture
from package_risk.settings import get_dataset, load_config


@pytest.fixture(scope="session")
def cfg():
    return load_config()


@pytest.fixture()
def fixture_ds(tmp_path, cfg):
    """A fresh DEMO dataset rooted at tmp_path (raw fixture written, nothing imported)."""
    write_fixture(tmp_path / "data" / "fixtures", root=tmp_path)
    return get_dataset(cfg, "fixture", root=tmp_path)


@pytest.fixture(autouse=True)
def _block_network(monkeypatch, request):
    """Fail loudly if a non-network test tries to open an Internet connection."""
    if request.node.get_closest_marker("network") and os.environ.get("PACKAGE_RISK_NETWORK_TESTS") == "1":
        return
    real_connect = socket.socket.connect

    def guarded(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if host in ("127.0.0.1", "localhost", "::1") or isinstance(address, str):
            return real_connect(self, address)
        raise RuntimeError(f"Network access blocked in offline tests: {address}")

    monkeypatch.setattr(socket.socket, "connect", guarded)


@pytest.fixture()
def api_client(fixture_ds, cfg, monkeypatch):
    """API bound to a temporary DEMO database; the project's own databases are never touched."""
    from starlette.testclient import TestClient

    from package_risk.api import main
    from package_risk.processing.importer import import_dataset

    import_dataset(fixture_ds)
    monkeypatch.setattr(main, "_get_active_dataset", lambda: (fixture_ds, cfg))
    with TestClient(main.app, raise_server_exceptions=False) as client:
        yield client


def pytest_collection_modifyitems(config, items):
    if os.environ.get("PACKAGE_RISK_NETWORK_TESTS") == "1":
        return
    skip = pytest.mark.skip(reason="network test (set PACKAGE_RISK_NETWORK_TESTS=1)")
    for item in items:
        if "network" in item.keywords:
            item.add_marker(skip)

