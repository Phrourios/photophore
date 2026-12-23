#!/usr/bin/env python3
"""Download the public vulnerability lists that rank findings.

    python3 scripts/update_intel.py                     all three lists
    python3 scripts/update_intel.py kev epss            only these
    python3 scripts/update_intel.py --offline-dir DIR   from files copied by hand

It writes intel/kev.json, intel/epss.json and intel/templates.json in the hub's
data folder (PHOTOPHORE_DATA, or --data). The hub reads them and downloads
nothing itself.

It always takes the full public lists. It opens no database and sends no CVE, no
address and no version, so the servers learn only that somebody downloads the
lists. A bad download never replaces a good file.

Sources, checked 2026-12-23:
  www.cisa.gov                CISA KEV catalog, CC0 1.0
  epss.empiricalsecurity.com  EPSS scores, free to use, attribution requested
  codeload.github.com         projectdiscovery/nuclei-templates, MIT

Files for --offline-dir: known_exploited_vulnerabilities.json,
epss_scores-current.csv.gz (or epss_scores-YYYY-MM-DD.csv.gz) and
nuclei-templates.tar.gz.

Exit code: 0 every list was updated, 1 at least one was not and its old file
stays, 2 the command could not run.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import http.client
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
MIB = 1024 * 1024
DOWNLOAD_LOG = "downloads.jsonl"
MAX_LOG_LINES = 200
TIMEOUT_S = 30         # for one read
DEADLINE_S = 600       # for one download
USER_AGENT = "photophore-update-intel (+https://photophore.dev)"
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}\Z")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
PATH_RE = re.compile(r"[a-z]+/(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.yaml\Z")
TAGS_RE = re.compile(rb"^[ ]{2}tags:[ \t]*(.+)$", re.M)
SEVERITIES = ("info", "low", "medium", "high", "critical", "unknown")
# A list with fewer entries than this is an error page or a cut file.
MIN_ENTRIES = {"kev": 1000, "epss": 200_000, "templates": 2000}

SOURCES = {
    "kev": {
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "hosts": ("www.cisa.gov",), "max_bytes": 16 * MIB,
        "name": "CISA Known Exploited Vulnerabilities Catalog", "license": "CC0-1.0",
        "attribution": "CISA KEV catalog, CC0 1.0. CISA does not endorse this product.",
        "offline": ("known_exploited_vulnerabilities.json",),
    },
    "epss": {
        "url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
        "hosts": ("epss.empiricalsecurity.com",), "max_bytes": 16 * MIB,
        "name": "Exploit Prediction Scoring System", "license": "free to use, attribution requested",
        "attribution": "EPSS scores by Empirical Security and the EPSS SIG at FIRST (first.org/epss).",
        "offline": ("epss_scores-current.csv.gz", "epss_scores-????-??-??.csv.gz"),
    },
    # The archive and not only cves.json: that index has no tags, and without
    # the tags nobody can tell a safe template from one that stops the service.
    "templates": {
        "url": "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main",
        "hosts": ("codeload.github.com",), "max_bytes": 64 * MIB,
        "name": "projectdiscovery/nuclei-templates", "license": "MIT",
        "attribution": "nuclei-templates, Copyright (c) 2025 ProjectDiscovery, Inc., MIT.",
        "offline": ("nuclei-templates.tar.gz",),
    },
}


class Refused(Exception):
    """A download or a file that must not replace the present one."""


# ---------------------------------------------------------------- fetch

def check_url(url: str, hosts: tuple[str, ...]) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in hosts or parts.port not in (None, 443) or parts.username:
        raise Refused(f"refused an address that is not https on {', '.join(hosts)}")


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to https on a host of the same source."""

    def __init__(self, hosts: tuple[str, ...]) -> None:
        self.hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, self.hosts)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, hosts: tuple[str, ...], max_bytes: int, opener=None) -> bytes:
    check_url(url, hosts)
    opener = opener or urllib.request.build_opener(_Redirects(hosts))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})  # noqa: S310 - https only, checked above
    end = time.monotonic() + DEADLINE_S
    out = bytearray()
    try:
        with opener.open(request, timeout=TIMEOUT_S) as response:
            if response.status != 200:
                raise Refused(f"the server answered {response.status}")
            length = response.headers.get("Content-Length")
            while chunk := response.read(256 * 1024):
                out += chunk
                if len(out) > max_bytes:
                    raise Refused(f"larger than {max_bytes // MIB} MiB")
                if time.monotonic() > end:
                    raise Refused(f"slower than {DEADLINE_S} s")
    except urllib.error.HTTPError as exc:
        raise Refused(f"the server answered {exc.code}") from None
    except (OSError, http.client.HTTPException) as exc:
        raise Refused(f"download failed: {type(exc).__name__}") from None
    if length and length.isdigit() and int(length) != len(out):
        raise Refused("the download is not complete")
    return bytes(out)


def offline(folder: Path, names: tuple[str, ...], max_bytes: int) -> bytes:
    """The newest matching file from a folder the operator filled."""
    found = sorted((p for pattern in names for p in folder.glob(pattern) if p.is_file()), key=lambda p: p.name)
    if not found:
        raise Refused(f"{names[0]} is not in {folder}")
    with found[-1].open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise Refused(f"{found[-1].name} is larger than {max_bytes // MIB} MiB")
    return raw


# ---------------------------------------------------------------- normalise

def _text(value, limit: int) -> str:
    text = value if isinstance(value, str) else ""
    return "".join(c for c in text if c.isprintable()).strip()[:limit]


def _date(value) -> str:
    return value if isinstance(value, str) and DATE_RE.match(value) else ""


def _stamp(value: str) -> str:
    """The time in our one form, or Refused."""
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        raise Refused("the list has no date") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_kev(raw: bytes) -> tuple[dict, str]:
    """({cve: entry}, time of the list) from the CISA JSON file."""
    try:
        doc = json.loads(raw)
    except (ValueError, RecursionError):
        raise Refused("not readable JSON") from None
    rows = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(rows, list) or doc.get("count") != len(rows):
        raise Refused("not the KEV catalog, or its count does not match")
    out = {}
    for row in rows:
        cve = row.get("cveID") if isinstance(row, dict) else None
        if not isinstance(cve, str) or not CVE_RE.match(cve) or not _date(row.get("dateAdded")):
            raise Refused("a KEV entry has no CVE id or no date")
        out[cve] = {"date_added": row["dateAdded"], "due_date": _date(row.get("dueDate")),
                    "ransomware": row.get("knownRansomwareCampaignUse") == "Known",
                    "name": _text(row.get("vulnerabilityName"), 200)}
    return out, _stamp(doc.get("dateReleased"))


def _gunzip(raw: bytes, limit: int) -> bytes:
    """Unpack at most `limit` bytes: a small file can unpack to a very large one."""
    unpacker = zlib.decompressobj(wbits=31)
    try:
        out = unpacker.decompress(raw, limit + 1)
    except zlib.error:
        raise Refused("not a gzip file") from None
    if len(out) > limit:
        raise Refused(f"unpacks to more than {limit // MIB} MiB")
    if not unpacker.eof:
        raise Refused("the gzip file is not complete")
    return out


def _check_gzip(raw: bytes, limit: int) -> None:
    """Read to the end of a gzip file and keep nothing. tarfile stops at the last
    member and does not notice that the end is missing."""
    unpacker, total, data = zlib.decompressobj(wbits=31), 0, raw
    try:
        while data and not unpacker.eof:
            total += len(unpacker.decompress(data, MIB))
            data = unpacker.unconsumed_tail
            if total > limit:
                raise Refused("the archive is too large")
    except zlib.error:
        raise Refused("not a complete tar.gz archive") from None
    if not unpacker.eof:
        raise Refused("not a complete tar.gz archive")


def parse_epss(raw: bytes) -> tuple[dict, str]:
    """({cve: (score, percentile)}, time of the scores) from the daily CSV."""
    try:
        text = _gunzip(raw, 64 * MIB).decode("ascii")
    except UnicodeDecodeError:
        raise Refused("not the EPSS list") from None
    first, _, rest = text.partition("\n")
    match = re.match(r"#model_version:[^,]{1,40},score_date:(\S{10,40})\s*\Z", first)
    if not match:
        raise Refused("not the EPSS list: the first line has no score date")
    rows = csv.reader(io.StringIO(rest))
    if next(rows, None) != ["cve", "epss", "percentile"]:
        raise Refused("the EPSS columns changed")
    out = {}
    for row in rows:
        try:
            cve, score, percentile = row[0], float(row[1]), float(row[2])
        except (IndexError, ValueError):
            raise Refused("an EPSS row is not readable") from None
        if not CVE_RE.match(cve) or not 0 <= score <= 1 or not 0 <= percentile <= 1:
            raise Refused("an EPSS row is out of range")
        out[cve] = (score, percentile)
    return out, _stamp(match.group(1).replace("+0000", "+00:00"))


def parse_templates(raw: bytes) -> tuple[dict, str]:
    """({cve: entry}, newest file time) from the repository archive.

    Nothing is written to disk and no template is run. The archive is read as a
    stream, and only the index and the `tags:` line of each template are kept."""
    index: dict[str, dict] = {}
    tags: dict[str, list[str]] = {}
    newest = 0
    _check_gzip(raw, 1024 * MIB)
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r|gz") as tar:
            for number, member in enumerate(tar):
                if number > 200_000:
                    raise Refused("the archive is too large")
                name = member.name.partition("/")[2]
                if not member.isfile():
                    continue
                newest = max(newest, int(member.mtime))
                if name == "cves.json":
                    if member.size > 32 * MIB:
                        raise Refused("cves.json is too large")
                    index = _template_index(_member_bytes(tar, member))
                elif "/cves/" in name and PATH_RE.match(name) and member.size <= 2 * MIB:
                    line = TAGS_RE.search(_member_bytes(tar, member))
                    if line:
                        words = line.group(1).decode("utf-8", "replace").strip(" \t\r\"'").split(",")
                        tags[name] = sorted({_text(w, 40).lower() for w in words} - {""})[:60]
    except (tarfile.TarError, EOFError, zlib.error, OSError):
        raise Refused("not a complete tar.gz archive") from None
    if not index:
        raise Refused("the archive has no cves.json")
    for entry in index.values():
        entry["tags"] = tags.get(entry["path"])  # None: not known, and the hub then shows no command
    return index, _stamp(datetime.fromtimestamp(newest, timezone.utc).isoformat())


def _member_bytes(tar: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    handle = tar.extractfile(member)
    return handle.read() if handle else b""


def _template_index(raw: bytes) -> dict:
    out = {}
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            raise Refused("cves.json has a line that is not JSON") from None
        cve = row.get("ID") if isinstance(row, dict) else None
        path = row.get("file_path") if isinstance(row, dict) else None
        info = row.get("Info") if isinstance(row, dict) else None
        if not isinstance(cve, str) or not isinstance(path, str) or not isinstance(info, dict):
            raise Refused("the form of cves.json changed")
        if not CVE_RE.match(cve) or not PATH_RE.match(path) or len(path) > 200:
            continue  # an id with a suffix, for example: nothing the hub could match
        severity = _text(info.get("Severity"), 20).lower()
        out[cve] = {"severity": severity if severity in SEVERITIES else "unknown", "path": path}
    return out


PARSERS = {"kev": parse_kev, "epss": parse_epss, "templates": parse_templates}


# ---------------------------------------------------------------- write

def _head(path: Path) -> dict:
    """What the present file says about itself, without the entries, or {}."""
    try:
        with path.open("rb") as handle:
            head = handle.read(8192).partition(b'"entries"')[0]
        doc = json.loads(head.rstrip().rstrip(b",") + b"}")
    except (OSError, ValueError):
        return {}
    return doc if isinstance(doc, dict) else {}


def _check(name: str, entries: dict, data_date: str, old: dict) -> None:
    """Refuse a list that is much smaller or older than the present one."""
    if len(entries) < MIN_ENTRIES[name]:
        raise Refused(f"only {len(entries)} entries, expected at least {MIN_ENTRIES[name]}")
    source = old.get("source") if isinstance(old.get("source"), dict) else {}
    count = source.get("count")
    if isinstance(count, int) and len(entries) < count * 0.8:
        raise Refused(f"{len(entries)} entries, but the present file has {count}")
    if isinstance(source.get("data_date"), str) and data_date < source["data_date"]:
        raise Refused(f"the list is from {data_date}, older than the present file")


def write(path: Path, name: str, entries: dict, data_date: str, generated_at: str, raw: bytes) -> None:
    """Write beside the target, flush, then rename: the hub sees the old file or
    the new one. One entry on each line, and "entries" last: app/intel.py looks
    up an EPSS score in the bytes."""
    source = SOURCES[name]
    head = {"schema": f"photophore.intel.{name}", "schema_version": "1.0", "generated_at": generated_at,
            "source": {"name": source["name"], "url": source["url"], "license": source["license"],
                       "attribution": source["attribution"], "data_date": data_date, "count": len(entries),
                       "download_sha256": hashlib.sha256(raw).hexdigest()}}
    fd, tmp = tempfile.mkstemp(prefix=f".{name}-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(json.dumps(head)[:-1] + ', "entries": {\n')
            for number, cve in enumerate(sorted(entries)):
                out.write((",\n" if number else "") + json.dumps(cve) + ":"
                          + json.dumps(entries[cve], separators=(",", ":"), sort_keys=True))
            out.write("\n}}\n")
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, 0o644)  # public data; the hub can run as another user
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def update(name: str, folder: Path, offline_dir: Path | None = None, opener=None) -> str:
    """One list. Returns a line for the log, or raises Refused."""
    source = SOURCES[name]
    if offline_dir:
        raw = offline(offline_dir, source["offline"], source["max_bytes"])
    else:
        started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            raw = fetch(source["url"], source["hosts"], source["max_bytes"], opener)
        except Refused as exc:
            note_download(folder, source["url"], started, 0, "error", str(exc))
            raise
        note_download(folder, source["url"], started, len(raw), "ok", f"{name} list")
    entries, data_date = PARSERS[name](raw)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if data_date > now:
        raise Refused(f"the list is dated {data_date}, in the future")
    path = folder / f"{name}.json"
    _check(name, entries, data_date, _head(path))
    # A copied file is as old as the list in it, not as the copy.
    write(path, name, entries, data_date, data_date if offline_dir else now, raw)
    return f"{len(entries)} entries, list of {data_date}"


def note_download(folder: Path, url: str, started: str, size: int, status: str, note: str) -> None:
    """One line for the hub's ledger. This command opens no database, so the hub
    copies the lines into its ledger of outbound calls."""
    path = folder / DOWNLOAD_LOG
    try:
        lines = path.read_text(encoding="utf-8").splitlines()[-(MAX_LOG_LINES - 1):]
    except (OSError, ValueError):
        lines = []
    lines.append(json.dumps({"ts": started, "url": url, "bytes_in": size, "status": status, "note": note[:200]}))
    fd, tmp = tempfile.mkstemp(prefix=".downloads-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write("\n".join(lines) + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except OSError:
        Path(tmp).unlink(missing_ok=True)
        raise


def data_dir(value: str | None) -> Path:
    return Path(value or os.environ.get("PHOTOPHORE_DATA") or ROOT / "data").expanduser()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download the public vulnerability lists that rank findings.")
    parser.add_argument("lists", nargs="*", help=f"which lists: {', '.join(SOURCES)}. Default: all")
    parser.add_argument("--data", help="the hub's data folder. Default: PHOTOPHORE_DATA")
    parser.add_argument("--offline-dir", type=Path, help="read the lists from this folder, download nothing")
    args = parser.parse_args(argv)
    unknown = [n for n in args.lists if n not in SOURCES]
    base = data_dir(args.data)
    problem = (f"unknown list: {', '.join(unknown)}" if unknown else
               f"{base} is not a folder. Set PHOTOPHORE_DATA or --data" if not base.is_dir() else
               f"{args.offline_dir} is not a folder" if args.offline_dir and not args.offline_dir.is_dir() else "")
    folder = base / "intel"
    if not problem:
        try:
            folder.mkdir(mode=0o755, exist_ok=True)
        except OSError as exc:
            problem = f"{folder} cannot be created: {type(exc).__name__}"
    if problem:
        print(f"update_intel: {problem}", file=sys.stderr)
        return 2
    failed = 0
    for name in args.lists or SOURCES:
        try:
            print(f"{name}: updated, {update(name, folder, args.offline_dir)}")
        except Refused as exc:
            failed += 1
            kept = "the old file stays" if (folder / f"{name}.json").is_file() else "there is no file yet"
            print(f"{name}: NOT updated, {exc}; {kept}", file=sys.stderr)
        except OSError as exc:
            failed += 1
            print(f"{name}: NOT updated, cannot write: {type(exc).__name__}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
