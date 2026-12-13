"""The SDK secret-file helper: mode, regular file, symlink, size and content."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk"))

from photophore_sdk.secretfile import SecretFileError, read_secret_file  # noqa: E402


def test_mode_600_loads_and_returns_stripped_text(tmp_path):
    key = tmp_path / "key"
    key.write_text("  secret\n")
    key.chmod(0o600)
    assert read_secret_file(key, "sensor.key_file", 8192) == "secret"


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o606, 0o604, 0o777])
def test_group_or_world_readable_is_refused(tmp_path, mode):
    key = tmp_path / "key"
    key.write_text("secret\n")
    key.chmod(mode)
    with pytest.raises(SecretFileError, match="must not be readable by group or others"):
        read_secret_file(key, "sensor.key_file", 8192)


def test_secret_file_error_is_a_value_error():
    assert issubclass(SecretFileError, ValueError)


def test_exported_from_the_package():
    from photophore_sdk import read_secret_file as pkg_func
    from photophore_sdk.secretfile import read_secret_file as mod_func
    assert pkg_func is mod_func


def test_symlink_is_refused(tmp_path):
    real = tmp_path / "real"
    real.write_text("secret\n")
    real.chmod(0o600)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(SecretFileError, match="is a symlink"):
        read_secret_file(link, "sensor.key_file", 8192)


def test_fifo_is_refused(tmp_path):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe, 0o600)
    with pytest.raises(SecretFileError, match="is not a regular file"):
        read_secret_file(pipe, "sensor.key_file", 8192)


def test_missing_file_is_refused(tmp_path):
    with pytest.raises(SecretFileError, match="cannot be read"):
        read_secret_file(tmp_path / "missing", "sensor.key_file", 8192)


def test_size_cap(tmp_path):
    key = tmp_path / "key"
    key.write_bytes(b"k" * 100)
    key.chmod(0o600)
    with pytest.raises(SecretFileError, match="is larger than 64 bytes"):
        read_secret_file(key, "sensor.key_file", 64)
    key.write_bytes(b"k" * 64)
    assert read_secret_file(key, "sensor.key_file", 64) == "k" * 64


def test_empty_and_whitespace_only_are_refused(tmp_path):
    key = tmp_path / "key"
    key.write_text("   \n")
    key.chmod(0o600)
    with pytest.raises(SecretFileError, match="is empty"):
        read_secret_file(key, "sensor.key_file", 8192)


def test_non_utf8_is_refused(tmp_path):
    key = tmp_path / "key"
    key.write_bytes(b"\xff\xfe\x00")
    key.chmod(0o600)
    with pytest.raises(SecretFileError, match="is not UTF-8"):
        read_secret_file(key, "sensor.key_file", 8192)