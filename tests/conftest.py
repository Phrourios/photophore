"""Shared pytest fixtures. The data dir points at a scratch place before app
modules import config."""
import os
import tempfile
import threading

os.environ["PHOTOPHORE_DATA"] = tempfile.mkdtemp(prefix="photophore-test-")
# Keep every test off the real KEK: one scratch file per pytest session.
# Tests that need their own KEK monkeypatch PHOTOPHORE_KEK_FILE and call
# app.keystore.reset().
os.environ["PHOTOPHORE_KEK_FILE"] = os.path.join(
    tempfile.mkdtemp(prefix="photophore-kek-"), "hub.kek"
)
os.environ.pop("CREDENTIALS_DIRECTORY", None)

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    from app import config, db as dbmod

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "photophore.db")
    monkeypatch.setattr(config, "DROPS_DIR", tmp_path / "drops")
    dbmod._local = threading.local()  # drop cached per-thread connections
    from app.main import create_app

    with TestClient(create_app()) as c:
        yield c


def setup_token(client):
    """The one-time first-run token the app issued at startup."""
    return client.app.state.setup_token


@pytest.fixture()
def admin_client(client):
    """A client that has finished first-run setup and is signed in as admin."""
    r = client.post(
        "/setup",
        data={"username": "admin", "password": "correct horse battery",
              "confirm": "correct horse battery", "token": setup_token(client)},
        follow_redirects=False,
    )
    assert r.status_code == 303
    return client


def csrf_of(client):
    html = client.get("/dashboard").text
    marker = 'name="csrf" value="'
    start = html.find(marker)
    if start == -1:
        return ""
    start += len(marker)
    return html[start:html.find('"', start)]