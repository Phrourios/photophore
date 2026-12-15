# Web exposure checks

The scanner runs read-only GET checks from `sensors/scanner/checks/web.toml`
against every HTTP and HTTPS service it finds. This page lists each check,
the requests it makes, the content proof that confirms a hit, its severity
and its fix. The scanner sensor README is at
[sensors/scanner/README.md](../sensors/scanner/README.md).

## Safety rules

- The scanner only sends GET requests. No payloads, no login attempts, no
  brute force and no write paths.
- Each check makes at most two requests. One shared random-path probe is
  sent per service first, to detect SPA catch-all responses.
- A hit needs a content proof. A 200 status alone is not a finding.
- A host gets at most 4 requests per second and a total request cap per
  scan (`scan.web_max_requests_per_host`, default 60).
- Every request uses `scope.may_probe`: `scope.deny` wins, addresses outside
  `scope.include` are never contacted, and `no_probe` ports are skipped.
- `scan.web_opt_out` lists targets to skip, as an IP (`192.168.1.20`) or an
  IP and port (`192.168.1.20:8080`). Set `scan.web_checks = false` to turn
  the lane off.
- Evidence is capped at 200 bytes. The scanner never stores file contents
  in an event; for `.env` it stores variable names only.
- Backup and dump checks send `Range: bytes=0-511` and read at most 512
  bytes. The actuator check reads only `/actuator` and never downloads a
  heapdump.

## Events

Each hit is one `web.exposure` event from the scanner sensor. The data
carries `code`, `path` (also written as `url_path`), `evidence`,
`severity` and `fix`. The hub turns the event into a finding with the same
kind and code. A later sighting updates the same finding.

## Checks

| Check | Requests | Content proof | Severity | Fix |
|---|---|---|---|---|
| `git-head` | GET `/.git/HEAD` | First line is `ref: refs/...` or a 40-hex SHA | high | Block `/.git` and remove the Git directory from the web root. |
| `env-file` | GET `/.env` | At least two `NAME=value` lines with uppercase names, one real value, not an HTML or help page. Evidence holds names only. | high | Block dotfiles and keep `.env` outside the served root. |
| `backup-zip` | ranged GET `/backup.zip` (512 bytes) | Bytes start with `PK\x03\x04` or `PK\x05\x06` | medium | Remove backup files and block their extensions. |
| `backup-db` | ranged GET `/db.sql` (512 bytes) | A SQL statement starts a line, or a dump header is present | medium | Remove dump files and block their extensions. |
| `backup-dump` | ranged GET `/dump.sql` (512 bytes) | Same SQL proof | medium | Remove dump files and block their extensions. |
| `backup-dsstore` | ranged GET `/.DS_Store` (512 bytes) | `.DS_Store` magic bytes | medium | Remove `.DS_Store` files. |
| `directory-listing` | GET `/` | `Index of /` or `Directory listing for /` with links | medium | Disable autoindex in the web server. |
| `admin-portainer` | GET `/api/status`, `/api/endpoints` | Both answer 200 JSON without auth | high | Enable authentication and restrict the port to localhost. |
| `admin-grafana` | GET `/api/health`, `/api/admin/stats` | Health JSON with database and version, and admin stats answers 200 | high | Disable anonymous access or set the role to Viewer. |
| `admin-jenkins` | GET `/api/json` | JSON with `mode` and `nodeName` without auth | high | Enable Jenkins security realm authentication. |
| `admin-traefik` | GET `/api/rawdata` | JSON with `routers` and `services` without auth | medium | Add authentication to the Traefik API. |
| `admin-prometheus` | GET `/api/v1/status/config` | JSON `status` is `success` with `data` | medium | Set `web.config.file` basic auth. |
| `admin-kibana` | GET `/api/status` | JSON with `version` and `status` without auth | medium | Enable Kibana security. |
| `admin-phpmyadmin` | GET `/phpmyadmin/`, `/phpmyadmin/index.php` | phpMyAdmin marker with no password input | high | Put phpMyAdmin behind an authenticated proxy. |
| `admin-adminer` | GET `/adminer.php`, `/adminer/` | Adminer marker with no password input | high | Remove Adminer or put it behind an authenticated proxy. |
| `api-spec-json` | GET `/openapi.json`, `/swagger.json` | JSON with `openapi` or `swagger` and a `paths` object, or Swagger UI markup | low | Restrict the specification to trusted networks. |
| `api-spec-v3` | GET `/v3/api-docs` | Same spec proof | low | Restrict the specification to trusted networks. |
| `api-spec-ui` | GET `/swagger-ui/` | Swagger UI markup | low | Restrict Swagger UI to trusted networks. |
| `debug-actuator` | GET `/actuator` | `_links` lists `env` or `heapdump` | high | Expose only `/actuator/health` or require auth. |
| `debug-django` | GET `/` and the random probe | Django debug page marker | medium | Set `DEBUG = False`. |
| `debug-phpinfo` | GET `/phpinfo.php`, `/info.php` | `phpinfo()` with `PHP Version` or `PHP Credits` | medium | Remove the phpinfo page. |
| `debug-werkzeug` | GET `/` and the random probe | Werkzeug debugger marker and console marker | high | Turn off the Werkzeug debugger. |
| `cors-echo` | GET `/` with `Origin: https://photophore.invalid` | `Access-Control-Allow-Origin` echoes the origin and `Access-Control-Allow-Credentials` is `true` | medium | Use an explicit origin allowlist and disable credentialed requests. |
| `headers-hsts` | GET `/` on HTTPS | No `Strict-Transport-Security` header | low | Send HSTS with a 6-month max-age. |
| `headers-login` | GET `/login`, `/admin/login` | Login form with no `X-Frame-Options` and no `Content-Security-Policy` | low | Send frame protection and CSP with `frame-ancestors`. |
| `tls-facts` | No HTTP request; reads the native TLS summary | Certificate expired, or subject equals issuer (self-signed is info only) | low, info | Replace the certificate or use a trusted CA. |

## Version fingerprints

The `[[version]]` blocks in `web.toml` match known default pages and put the
product and version into the existing service fields, so ExploitGraph can
match advisories. No finding is raised by itself.

| Name | Page | Product |
|---|---|---|
| `nginx-default` | `Welcome to nginx!` with a `Server: nginx/<version>` header | nginx |
| `apache-default` | Apache2 Debian or Ubuntu default page with a `Server: Apache/<version>` header | Apache httpd |
| `tomcat-default` | `Apache Tomcat/<version>` in the body | Apache Tomcat |
| `lighttpd-default` | lighttpd page with a `Server: lighttpd/<version>` header | lighttpd |

## Tests

`tests/test_scanner_web.py` runs every check against a positive and a
negative fixture in `tests/fixtures/web/`. It also covers the SPA catch-all
false positive, the `.env` help page case, secret redaction in events, the
scope and opt-out rules, the request cap and rate limit, and the findings
rule.
