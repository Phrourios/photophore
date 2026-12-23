"""The list updater: a bad download never replaces a good file, and nothing about the hub leaves."""
import gzip
import io
import json
import tarfile
import urllib.request
from pathlib import Path

import pytest

from app import intel
from scripts import update_intel as up

ROOT = Path(__file__).resolve().parent.parent
CVES = [f"CVE-2024-{n}" for n in range(37030, 37040)]


@pytest.fixture(autouse=True)
def small_lists(monkeypatch):
    monkeypatch.setattr(up, "MIN_ENTRIES", {"kev": 2, "epss": 2, "templates": 2})


def kev(cves=CVES, released="2026-12-22T17:44:22.387Z", **more):
    rows = [{"cveID": c, "dateAdded": "2026-12-22", "dueDate": "2026-12-25", "vulnerabilityName": "n\x1b",
             "knownRansomwareCampaignUse": "Known"} for c in cves]
    return json.dumps({"dateReleased": released, "count": len(rows), "vulnerabilities": rows, **more}).encode()


def epss(cves=CVES, date="2026-12-23T12:00:20Z", rows=None):
    body = rows if rows is not None else [f"{c},0.5,0.9" for c in cves]
    return gzip.compress("\n".join([f"#model_version:v2026.06.15,score_date:{date}", "cve,epss,percentile",
                                    *body, ""]).encode())


def templates(cves=CVES, tags="cve,rce,Intrusive", index=None, mtime=1_798_000_000):
    out = io.BytesIO()
    rows = index if index is not None else [
        json.dumps({"ID": c, "Info": {"Severity": "critical"}, "file_path": f"http/cves/2024/{c}.yaml"}) for c in cves]
    files = {"cves.json": "\n".join(rows)}
    files |= {f"http/cves/2024/{c}.yaml": f"id: {c}\n\ninfo:\n  name: x\n  tags: {tags}\n\nhttp:\n" for c in cves[1:]}
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(f"nuclei-templates-main/{name}")
            info.size, info.mtime = len(body), mtime
            tar.addfile(info, io.BytesIO(body.encode()))
    return out.getvalue()


def fill(folder, **files):
    folder.mkdir(exist_ok=True)
    names = {"kev": "known_exploited_vulnerabilities.json", "epss": "epss_scores-2026-12-23.csv.gz",
             "templates": "nuclei-templates.tar.gz"}
    for name, raw in files.items():
        (folder / names[name]).write_bytes(raw)
    return folder


def run(tmp_path, *lists, **files):
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    code = up.main([*lists, "--data", str(data), "--offline-dir", str(fill(tmp_path / "off", **files))])
    return code, data / "intel"


def test_the_hub_reads_what_the_command_writes(tmp_path, monkeypatch):
    code, folder = run(tmp_path, kev=kev(), epss=epss(), templates=templates())
    assert code == 0 and sorted(p.name for p in folder.iterdir()) == ["epss.json", "kev.json", "templates.json"]
    for path in folder.iterdir():
        doc = json.loads(path.read_text())  # plain JSON, also the EPSS file that the hub reads as bytes
        assert doc["source"]["license"] and doc["source"]["attribution"] and list(doc)[-1] == "entries"
    monkeypatch.setattr(intel.config, "DATA_DIR", tmp_path / "data")
    snap = intel.snapshot(intel.epoch("2026-12-24T00:00:00Z"))
    assert [snap.kev.state, snap.epss.state, snap.templates.state] == ["ok"] * 3
    assert intel._kev(snap, CVES[0]) == {"date_added": "2026-12-22", "due_date": "2026-12-25", "ransomware": True,
                                         "name": "n"}
    assert intel._epss(snap, CVES[3])["percentile"] == 0.9 and intel._epss(snap, "CVE-2024-3703") is None
    assert intel._template(snap, CVES[1])["tags"] == ["cve", "intrusive", "rce"]
    assert intel._template(snap, CVES[0])["tags"] is None  # no template file in the archive: not known


BAD = [
    ("kev", b"<html>", "not readable JSON"),
    ("kev", kev(count=3), "count does not match"),
    ("kev", kev(["CVE-1"]), "no CVE id"),
    ("kev", kev(CVES[:1]), "expected at least"),
    ("kev", kev(CVES[:7]), "the present file has 10"),
    ("kev", kev(released="2026-12-01T00:00:00Z"), "older than the present file"),
    ("kev", kev(released="2036-12-01T00:00:00Z"), "in the future"),
    ("kev", kev(released=None), "no date"),
    ("epss", b"not gzip", "not a gzip file"),
    ("epss", epss()[:-12], "not complete"),
    ("epss", gzip.compress(b"cve,epss\n"), "no score date"),
    ("epss", epss(rows=["CVE-2024-1111,7,0.5"]), "out of range"),
    ("epss", epss(rows=["CVE-2024-1111,nan,0.5"]), "out of range"),
    ("epss", epss(rows=["CVE-2024-1111"]), "not readable"),
    ("templates", templates()[:-200], "not a complete tar.gz"),
    ("templates", templates(index=[]), "no cves.json"),
    ("templates", templates(index=["{"]), "not JSON"),
    ("templates", templates(index=['{"id": 1}']), "changed"),
    ("templates", templates(index=[json.dumps({"ID": c, "Info": {}, "file_path": "../../x.yaml"}) for c in CVES]),
     "no cves.json"),
]


@pytest.mark.parametrize("name, raw, why", BAD)
def test_a_bad_list_keeps_the_old_file(tmp_path, capsys, name, raw, why):
    good = {"kev": kev(), "epss": epss(), "templates": templates()}
    assert run(tmp_path, **good)[0] == 0
    code, folder = run(tmp_path, **{name: raw})
    err = capsys.readouterr().err
    assert code == 1 and why in err and "the old file stays" in err
    assert len(json.loads((folder / f"{name}.json").read_text())["entries"]) == 10
    assert not list(folder.glob(".*"))


def test_a_small_file_that_unpacks_to_a_large_one_is_refused():
    with pytest.raises(up.Refused, match="unpacks to more"):
        up._gunzip(gzip.compress(b"0" * 3_000_000), 1_000_000)


def test_the_command_says_when_it_cannot_run(tmp_path, capsys):
    assert up.main(["--data", str(tmp_path / "none")]) == 2
    assert up.main(["nvd", "--data", str(tmp_path)]) == 2
    assert up.main(["--data", str(tmp_path), "--offline-dir", str(tmp_path / "none")]) == 2
    assert not (tmp_path / "intel").exists()


# ---------------------------------------------------------------- the network

class Response(io.BytesIO):
    status = 200

    def __init__(self, body, **headers):
        super().__init__(body)
        self.headers = {k.replace("_", "-"): v for k, v in headers.items()}


class Opener:
    def __init__(self, response):
        self.response, self.requests = response, []

    def open(self, request, timeout):
        assert timeout
        self.requests.append(request)
        return self.response


HOST = ("www.cisa.gov",)


def test_a_request_holds_the_fixed_address_and_nothing_else():
    for source in up.SOURCES.values():
        opener = Opener(Response(b"x"))
        up.fetch(source["url"], source["hosts"], 10, opener)
        request = opener.requests[0]
        assert request.full_url == source["url"] and request.data is None and "?" not in request.full_url
        assert set(request.headers) == {"User-agent", "Accept"}


def test_the_command_imports_nothing_of_the_hub():
    text = (ROOT / "scripts" / "update_intel.py").read_text()
    assert "sqlite3" not in text and "from app" not in text and "import app" not in text


@pytest.mark.parametrize("response, why", [
    (Response(b"x" * 11), "larger than"),
    (Response(b"x", Content_Length="5"), "not complete"),
])
def test_a_large_or_cut_download_is_refused(response, why):
    with pytest.raises(up.Refused, match=why):
        up.fetch("https://www.cisa.gov/x", HOST, 10, Opener(response))


@pytest.mark.parametrize("url", ["http://www.cisa.gov/x", "https://evil.example/x", "https://www.cisa.gov:8443/x",
                                 "https://a@www.cisa.gov/x", "file:///etc/passwd"])
def test_only_https_on_the_source_host(url):
    with pytest.raises(up.Refused):
        up.check_url(url, HOST)
    request = urllib.request.Request("https://www.cisa.gov/a")
    with pytest.raises(up.Refused):
        up._Redirects(HOST).redirect_request(request, None, 302, "", {}, url)


# ---------------------------------------------------------------- the timer

def test_the_timer_is_installed_and_stays_off():
    script = (ROOT / "scripts" / "install-appliance.sh").read_text()
    assert "photophore-intel.service /etc/systemd/system/" in script
    assert "photophore-intel.timer /etc/systemd/system/" in script
    assert not [ln for ln in script.splitlines() if "enable" in ln and "photophore-intel" in ln
                and not ln.startswith("#")]


def test_the_image_has_the_command_and_the_rules():
    text = (ROOT / "Containerfile").read_text()
    assert "scripts/update_intel.py" in text and "COPY detections/ detections/" in text


def test_each_download_reaches_the_ledger_once(client, tmp_path):
    from app import db as dbmod
    from tests.helpers import make_user

    conn = dbmod.get_conn()
    make_user(conn, "owner", is_admin=1)
    folder = intel.config.DATA_DIR / intel.FOLDER
    folder.mkdir(exist_ok=True)
    up.update("kev", folder, None, Opener(Response(kev())))
    with pytest.raises(up.Refused):
        up.update("epss", folder, None, Opener(Response(b"x", Content_Length="5")))
    assert (intel.record_downloads(conn), intel.record_downloads(conn)) == (2, 0)
    rows = [tuple(r) for r in conn.execute(
        "SELECT host, purpose, bytes_in, status FROM ledger WHERE purpose='vulnerability lists' ORDER BY host")]
    assert rows == [("epss.empiricalsecurity.com", "vulnerability lists", 0, "error"),
                    ("www.cisa.gov", "vulnerability lists", len(kev()), "ok")]
    (folder / up.DOWNLOAD_LOG).write_text('not json\n{"url": 1}\n{"ts": "x", "url": "https://a b/", "bytes_in": 1}\n')
    assert intel.record_downloads(conn) == 0
