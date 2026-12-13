"""Read-only Prometheus HTTP API adapter. Standard library only.

The bridge reads two endpoints and nothing else:

  GET /api/v1/targets
  GET /api/v1/query?query=<fixed PromQL from the config>

Hardening: fixed total deadline, response body cap, no redirects, no
environment proxies, TLS verification on, bearer token sent only as a header
and never logged. Prometheus text is untrusted: labels lose Cc and Cf
characters and are bounded before they reach an event.
"""
import hashlib
import http.client
import json
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

API_PREFIX = "/api/v1"
MAX_BODY = 8 * 1024 * 1024
CHUNK = 64 * 1024
MAX_TARGETS = 5000
MAX_RESULTS = 100
MAX_LABEL = 64
MAX_FIELD = 256
MAX_RESPONSE_FIELD = 120
MAX_SOURCE_FIELD = 200


class PrometheusError(RuntimeError):
    """The API refused a read or answered something unusable."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect instead of following it to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     "redirect refused", headers, fp)


def _text(value, limit: int = MAX_FIELD) -> str:
    """Keep at most `limit` characters, dropping Cc, Cf and Cs categories.

    Cc and Cf cover control and format characters such as U+202E. Cs covers
    lone surrogates, which cannot be stored as UTF-8 text. Only a bounded
    prefix is scanned, so a hostile label cannot turn one event into a long
    CPU job.
    """
    if not isinstance(value, str):
        return ""
    kept: list[str] = []
    for char in value[: max(limit * 8, 1024)]:
        if len(kept) >= limit:
            break
        if unicodedata.category(char) in ("Cc", "Cf", "Cs"):
            continue
        kept.append(char)
    return "".join(kept).strip()


def target_label(job, instance, limit: int = MAX_FIELD) -> str:
    """Stable, unique target for a scrape target.

    The readable part is bounded for the hub's target column. When either raw
    label is longer than its display bound, or sanitising changes it, a short
    digest of the full raw job and instance follows, so two labels that
    sanitize alike or differ only at the end do not collide.
    """
    raw_job = job if isinstance(job, str) else ""
    raw_instance = instance if isinstance(instance, str) else ""
    shown_job = _text(raw_job, MAX_RESPONSE_FIELD)
    shown_instance = _text(raw_instance, MAX_RESPONSE_FIELD)
    if shown_job and shown_instance:
        base = f"{shown_job}@{shown_instance}"
    else:
        base = shown_job or shown_instance or "unknown-target"
    sanitized = shown_job != raw_job or shown_instance != raw_instance
    if sanitized or len(raw_job) > MAX_RESPONSE_FIELD or len(raw_instance) > MAX_RESPONSE_FIELD:
        digest = hashlib.sha256(
            raw_job.encode("utf-8", "replace") + b"\x00"
            + raw_instance.encode("utf-8", "replace")).hexdigest()[:12]
        return (base[: limit - 13] + "-" + digest)[:limit]
    return base[:limit]


def source_target(base_url: str, limit: int = MAX_SOURCE_FIELD) -> str:
    """Bounded target for findings about the Prometheus server itself.

    Used for the source finding, its clear and every check finding, so the
    hub target and the event summary stay under their limits.
    """
    if len(base_url) <= limit:
        return base_url
    digest = hashlib.sha256(base_url.encode("utf-8", "replace")).hexdigest()[:12]
    return (base_url[: limit - 13] + "-" + digest)[:limit]


def check_identity(metric) -> str:
    """Short digest of the first eight sorted labels of one result.

    The digest keys a finding, so a result keeps one finding across polls
    without putting a label value into the event.
    """
    pairs: list[str] = []
    if isinstance(metric, dict):
        for key in sorted(list(metric)[:64])[:8]:
            pairs.append(f"{_text(str(key), MAX_LABEL)}={_text(metric[key], MAX_LABEL)}")
    return hashlib.sha256("\x00".join(pairs).encode("utf-8")).hexdigest()[:12]


class PrometheusClient:
    def __init__(self, cfg, opener=None):
        self.base_url = cfg.base_url
        self.timeout = cfg.timeout_s
        self.token = cfg.token
        self._opener = opener or urllib.request.build_opener(
            urllib.request.ProxyHandler({}), _NoRedirect)
        self.truncated_targets = False

    def _get(self, path: str, params: dict | None = None) -> dict:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = f"{self.base_url}{API_PREFIX}{path}{query}"
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers, method="GET")
        deadline = time.monotonic() + self.timeout
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                announced = response.headers.get("Content-Length")
                if announced is not None:
                    try:
                        size = int(announced)
                    except ValueError:
                        raise PrometheusError(
                            f"{path} sent a malformed Content-Length") from None
                    if size < 0 or size > MAX_BODY:
                        raise PrometheusError(
                            f"{path} announced {size} bytes, more than {MAX_BODY}")
                chunks: list[bytes] = []
                total = 0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise PrometheusError(
                            f"{path} took longer than {self.timeout:g}s")
                    self._set_read_timeout(response, remaining)
                    chunk = response.read1(CHUNK)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_BODY:
                        raise PrometheusError(
                            f"{path} answered more than {MAX_BODY} bytes")
                    chunks.append(chunk)
                body = b"".join(chunks)
        except urllib.error.HTTPError as exc:
            reason = f" ({exc.reason})" if exc.reason and exc.code in (
                301, 302, 303, 307, 308) else ""
            raise PrometheusError(f"{path} answered HTTP {exc.code}{reason}") from None
        except urllib.error.URLError as exc:
            raise PrometheusError(f"{path} is unreachable ({exc.reason})") from None
        except TimeoutError:
            raise PrometheusError(
                f"{path} took longer than {self.timeout:g}s") from None
        except http.client.HTTPException:
            raise PrometheusError(f"{path} closed the connection before the body ended") from None
        except OSError as exc:
            raise PrometheusError(f"{path} failed ({exc})") from None
        try:
            payload = json.loads(body)
        except (ValueError, RecursionError):
            raise PrometheusError(f"{path} did not return JSON") from None
        if not isinstance(payload, dict):
            raise PrometheusError(f"{path} did not return a JSON object")
        if payload.get("status") != "success":
            raise PrometheusError(f"{path} returned a non-success status")
        data = payload.get("data")
        if not isinstance(data, dict):
            raise PrometheusError(f"{path} returned no data object")
        return data

    @staticmethod
    def _set_read_timeout(response, seconds: float) -> None:
        """Aim the next socket read at the pass deadline.

        urllib exposes no public setter, so this reaches the response socket
        when the implementation has one. Without it, the deadline check
        between chunks still applies.
        """
        try:
            response.fp.raw._sock.settimeout(seconds)
        except AttributeError:
            pass

    def targets(self) -> list[dict]:
        """Active scrape targets, bounded and sanitised."""
        entries = self._get("/targets").get("activeTargets")
        if not isinstance(entries, list):
            raise PrometheusError("/targets returned no activeTargets list")
        rows: list[dict] = []
        truncated = False
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            labels = entry.get("labels")
            if not isinstance(labels, dict):
                continue
            if len(rows) >= MAX_TARGETS:
                truncated = True
                break
            raw_job = labels.get("job")
            raw_instance = labels.get("instance")
            health = _text(entry.get("health"), 16).lower()
            if health not in ("up", "down"):
                health = "unknown"
            rows.append({"job": _text(raw_job, MAX_RESPONSE_FIELD),
                         "instance": _text(raw_instance, MAX_RESPONSE_FIELD),
                         "health": health,
                         "key": target_label(raw_job, raw_instance)})
        rows.sort(key=lambda row: (row["job"], row["instance"]))
        self.truncated_targets = truncated
        return rows

    def query(self, expression: str) -> tuple[list[dict], bool]:
        """Metric label sets for one fixed query, capped at MAX_RESULTS.

        Returns `(metrics, truncated)`. The caller must not clear findings
        when `truncated` is true: a result may be outside the cap.
        """
        data = self._get("/query", {"query": expression})
        results = data.get("result")
        if not isinstance(results, list):
            raise PrometheusError("/query returned no result list")
        metrics: list[dict] = []
        truncated = False
        for row in results:
            if not isinstance(row, dict) or not isinstance(row.get("metric"), dict):
                continue
            if len(metrics) >= MAX_RESULTS:
                truncated = True
                break
            metrics.append(row["metric"])
        metrics.sort(key=check_identity)
        return metrics, truncated
