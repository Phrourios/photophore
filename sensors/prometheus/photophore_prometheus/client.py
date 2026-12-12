"""Read-only Prometheus HTTP API adapter. Standard library only.

The bridge reads two endpoints and nothing else:

  GET /api/v1/targets
  GET /api/v1/query?query=<fixed PromQL from the config>

Hardening: fixed timeout, response body cap, redirects refused, TLS
verification on, bearer token sent only as a header and never logged.
Prometheus text is untrusted: labels are stripped of control characters and
bounded before they reach an event.
"""
import hashlib
import json
import re
import urllib.error
import urllib.parse
import urllib.request

API_PREFIX = "/api/v1"
MAX_BODY = 8 * 1024 * 1024
MAX_TARGETS = 5000
MAX_RESULTS = 100
MAX_LABEL = 64
MAX_FIELD = 256
MAX_RESPONSE_FIELD = 120
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


class PrometheusError(RuntimeError):
    """The API refused a read or answered something unusable."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect instead of following it to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code,
                                     "redirect refused", headers, fp)


def _text(value, limit: int = MAX_FIELD) -> str:
    if not isinstance(value, str):
        return ""
    return _CTRL_RE.sub("", value).strip()[:limit]


def target_label(job: str, instance: str) -> str:
    """Stable target for a scrape target, bounded for the hub's target column."""
    if job and instance:
        return f"{job}@{instance}"[:MAX_FIELD]
    return (job or instance or "unknown-target")[:MAX_FIELD]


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
        self._opener = opener or urllib.request.build_opener(_NoRedirect)
        self.truncated_targets = False

    def _get(self, path: str, params: dict | None = None) -> dict:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = f"{self.base_url}{API_PREFIX}{path}{query}"
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                body = response.read(MAX_BODY + 1)
        except urllib.error.HTTPError as exc:
            reason = f" ({exc.reason})" if exc.reason and exc.code in (301, 302, 303, 307, 308) else ""
            raise PrometheusError(f"{path} answered HTTP {exc.code}{reason}") from None
        except urllib.error.URLError as exc:
            raise PrometheusError(f"{path} is unreachable ({exc.reason})") from None
        except OSError as exc:
            raise PrometheusError(f"{path} failed ({exc})") from None
        if len(body) > MAX_BODY:
            raise PrometheusError(f"{path} answered more than {MAX_BODY} bytes")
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

    def targets(self) -> list[dict]:
        """Active scrape targets, bounded and sanitised."""
        entries = self._get("/targets").get("activeTargets")
        if not isinstance(entries, list):
            raise PrometheusError("/targets returned no activeTargets list")
        rows: list[dict] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            labels = entry.get("labels")
            if not isinstance(labels, dict):
                continue
            job = _text(labels.get("job"), MAX_RESPONSE_FIELD)
            instance = _text(labels.get("instance"), MAX_RESPONSE_FIELD)
            health = _text(entry.get("health"), 16).lower()
            if health not in ("up", "down"):
                health = "unknown"
            rows.append({"job": job, "instance": instance, "health": health,
                         "key": target_label(job, instance)})
        rows.sort(key=lambda row: (row["job"], row["instance"]))
        self.truncated_targets = len(rows) > MAX_TARGETS
        return rows[:MAX_TARGETS]

    def query(self, expression: str) -> tuple[list[dict], bool]:
        """Metric label sets for one fixed query, capped at MAX_RESULTS.

        Returns `(metrics, truncated)`. The caller must not clear findings
        when `truncated` is true: a result may be outside the cap.
        """
        data = self._get("/query", {"query": expression})
        results = data.get("result")
        if not isinstance(results, list):
            raise PrometheusError("/query returned no result list")
        metrics = [row.get("metric") for row in results if isinstance(row, dict)]
        metrics.sort(key=check_identity)
        truncated = len(metrics) > MAX_RESULTS
        return metrics[:MAX_RESULTS], truncated
