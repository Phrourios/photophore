"""Host sensor: environment names that point at a file are not secrets (soak 2026-12-15)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "sensors" / "host"))
from photophore_host import procs  # noqa: E402


def env(**items) -> bytes:
    return b"\0".join(f"{k}={v}".encode() for k, v in items.items()) + b"\0"


def test_path_references_are_not_secret_names(tmp_path):
    key = tmp_path / "hub.key.pem"
    key.write_text("x")
    names = procs.secret_names(env(
        OPENAI_API_KEY="sk-not-real",
        PHOTOPHORE_TLS_KEY=str(key),
        CREDENTIALS_DIRECTORY="/run/credentials/x.service",
        DB_PASSWORD_FILE="/nowhere/pw",
        GITHUB_TOKEN="/b64+startswithslash==",
        PATH="/usr/bin",
    ))
    assert names == ["GITHUB_TOKEN", "OPENAI_API_KEY"]
