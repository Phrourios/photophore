"""Read-only UniFi local Network API adapter. Standard library only.

Auth is a local API key in the `X-API-KEY` header. The key is never logged,
stored in state or sent anywhere except the configured console. The cloud
Site Manager API is not used.
"""
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

API_PREFIX = "/proxy/network/integration/v1"


class APIError(RuntimeError):
    """The console refused a read. The message names the path and status."""


class NetworkAPI:
    def __init__(self, cfg, opener=None):
        self.cfg = cfg
        self._opener = opener or urllib.request.urlopen
        self._context = None
        if cfg.base_url.startswith("https://"):
            self._context = ssl.create_default_context(cafile=str(cfg.ca_file) if cfg.ca_file else None)
            if not cfg.verify_tls:
                self._context.check_hostname = False
                self._context.verify_mode = ssl.CERT_NONE

    def get(self, path: str, params: dict | None = None) -> dict:
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        url = f"{self.cfg.base_url}{API_PREFIX}{path}{query}"
        request = urllib.request.Request(url, headers={
            "X-API-KEY": self.cfg.api_key,
            "Accept": "application/json",
        })
        kwargs = {"timeout": self.cfg.timeout_s}
        if self._context is not None:
            kwargs["context"] = self._context
        try:
            with self._opener(request, **kwargs) as response:
                body = response.read() or b"{}"
        except urllib.error.HTTPError as exc:
            raise APIError(f"{path} answered HTTP {exc.code}") from None
        except urllib.error.URLError as exc:
            raise APIError(f"{path} is unreachable ({exc.reason})") from None
        try:
            payload = json.loads(body)
        except ValueError:
            raise APIError(f"{path} did not return JSON") from None
        if not isinstance(payload, dict):
            raise APIError(f"{path} did not return a JSON object")
        return payload

    def paged(self, path: str, limit: int = 200, max_pages: int = 20) -> list:
        items: list = []
        offset = 0
        for _ in range(max_pages):
            payload = self.get(path, {"offset": offset, "limit": limit})
            page = payload.get("data")
            if not isinstance(page, list):
                page = []
            items.extend(page)
            offset += len(page)
            total = payload.get("totalCount")
            if not page or len(page) < limit or (isinstance(total, int) and offset >= total):
                break
        return items

    def sites(self) -> list:
        return [s for s in self.paged("/sites") if isinstance(s, dict)]

    def site_id(self) -> str:
        if self.cfg.site:
            return self.cfg.site
        sites = self.sites()
        if not sites or not sites[0].get("id"):
            raise APIError("no UniFi site is visible to this key")
        return str(sites[0]["id"])

    def devices(self, site_id: str) -> list:
        return self.paged(f"/sites/{urllib.parse.quote(site_id)}/devices")

    def clients(self, site_id: str) -> list:
        return self.paged(f"/sites/{urllib.parse.quote(site_id)}/clients")
