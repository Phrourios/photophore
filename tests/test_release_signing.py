"""Signed releases: cosign image digest, signed tag and checksum file."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SIGN = ROOT / "scripts" / "release-sign.sh"
PUBLISH = ROOT / "scripts" / "publish-image.sh"
DIGEST = "sha256:" + "a" * 64


def _fake_tool(path: Path, body: str) -> Path:
    path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
    path.chmod(0o755)
    return path


@pytest.mark.skipif(shutil.which("gpg") is None or shutil.which("git") is None,
                    reason="gpg and git are needed for release signing tests")
def test_release_signs_image_checksums_and_tag_then_verifies(tmp_path):
    gnupg = tmp_path / "gnupg"
    gnupg.mkdir(mode=0o700)
    env = dict(os.environ, GNUPGHOME=str(gnupg), PATH=f"{tmp_path / 'bin'}:{os.environ['PATH']}")
    subprocess.run(
        ["gpg", "--batch", "--passphrase", "", "--quick-generate-key",
         "Release Test <release@example.invalid>", "ed25519", "sign", "1d"],
        env=env, check=True, capture_output=True, text=True, timeout=60,
    )
    out = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys"],
                         env=env, check=True, capture_output=True, text=True, timeout=30)
    keyid = next(line.split(":")[4] for line in out.stdout.splitlines()
                 if line.startswith("sec:"))

    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "master"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "config", "user.name", "Release Test"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "config", "user.email", "release@example.invalid"], cwd=repo, env=env, check=True)
    (repo / "file.txt").write_text("release payload\n")
    subprocess.run(["git", "add", "file.txt"], cwd=repo, env=env, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, env=env, check=True)

    dist = repo / "dist"
    dist.mkdir()
    artifact = dist / "photophore-9.9.9.tar.gz"
    artifact.write_text("artifact payload\n")
    key = tmp_path / "cosign.key"
    pub = tmp_path / "cosign.pub"
    key.write_text("test-key-name\n")
    pub.write_text("test-public-name\n")
    log = tmp_path / "cosign.log"
    (tmp_path / "bin").mkdir()
    _fake_tool(tmp_path / "bin" / "cosign",
               'echo "$*" >> "$COSIGN_LOG"\ncase "$1" in sign|verify) exit 0;; *) exit 2;; esac\n')
    env["COSIGN_LOG"] = str(log)

    args = [
        str(SIGN), "--version", "9.9.9", "--digest", DIGEST, "--dir", str(dist),
        "--tag", "--gpg-key", keyid, "--cosign-key", str(key),
        "--cosign-pub", str(pub), "--image", "example.invalid/photophore",
    ]
    signed = subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True, timeout=60)
    assert signed.returncode == 0, signed.stdout + signed.stderr
    assert (dist / "SHA256SUMS").is_file()
    assert (dist / "SHA256SUMS.asc").is_file()
    assert (dist / "image-digest.txt").read_text().strip() == f"example.invalid/photophore@{DIGEST}"
    assert "photophore-9.9.9.tar.gz" in (dist / "SHA256SUMS").read_text()
    calls = log.read_text().splitlines()
    assert any(line.startswith("sign --yes --key ") for line in calls)
    assert any(line.startswith("verify --key ") for line in calls)

    verified = subprocess.run(args[:1] + ["--verify-only"] + args[1:],
                              cwd=repo, env=env, capture_output=True, text=True, timeout=60)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "release-sign: verified" in verified.stdout

    # A changed downloaded artifact must fail verification.
    artifact.write_text("tampered\n")
    bad = subprocess.run(args[:1] + ["--verify-only"] + args[1:],
                         cwd=repo, env=env, capture_output=True, text=True, timeout=60)
    assert bad.returncode != 0
    assert "photophore-9.9.9.tar.gz" in bad.stdout + bad.stderr


def test_publish_image_signs_the_pushed_digest(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "cosign.log"
    docker_log = tmp_path / "docker.log"
    digest = "sha256:" + "b" * 64
    _fake_tool(bin_dir / "fake-docker", """
echo "$*" >> "$FAKE_DOCKER_LOG"
if [ "$1" = "buildx" ] && [ "$2" = "version" ]; then exit 0; fi
if [ "$1" = "buildx" ] && [ "$2" = "build" ]; then
  meta=""
  prev=""
  for arg in "$@"; do
    if [ "$prev" = "--metadata-file" ]; then meta="$arg"; fi
    prev="$arg"
  done
  [ -n "$meta" ] || exit 3
  printf '{"containerimage.digest":"%s"}\\n' "$FAKE_DIGEST" > "$meta"
  exit 0
fi
exit 2
""")
    _fake_tool(bin_dir / "cosign",
               'echo "$*" >> "$COSIGN_LOG"\ncase "$1" in sign|verify) exit 0;; *) exit 2;; esac\n')
    key = tmp_path / "cosign.key"
    key.write_text("test-key-name\n")
    cfg = tmp_path / "docker-config"
    cfg.mkdir()
    (cfg / "config.json").write_text(json.dumps({"auths": {"docker.io": {}}}))
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}",
               DOCKER_CONFIG=str(cfg), PHOTOPHORE_IMAGE="example.invalid/photophore",
               PHOTOPHORE_COSIGN_KEY=str(key), COSIGN_LOG=str(log),
               FAKE_DOCKER_LOG=str(docker_log), FAKE_DIGEST=digest, DOCKER="fake-docker")
    run = subprocess.run([str(PUBLISH), "--sbom", "9.9.9"], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stdout + run.stderr
    assert f"publish-image: signed example.invalid/photophore@{digest}" in run.stdout
    assert f"sign --yes --key {key} example.invalid/photophore@{digest}" in log.read_text()
    assert "--metadata-file" in docker_log.read_text()


def test_a_prerelease_image_never_moves_latest():
    def plan(version):
        return subprocess.run(["bash", str(PUBLISH), "--dry-run", version], check=True,
                              capture_output=True, text=True, env={**os.environ, "DOCKER": "true"}).stdout
    assert ":0.4.0rc3" in plan("0.4.0rc3") and ":latest" not in plan("0.4.0rc3")
    assert ":0.4.0 " in plan("0.4.0") and ":latest" in plan("0.4.0")
