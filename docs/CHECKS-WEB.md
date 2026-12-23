# Web exposure checks

The scanner sensor looks for common mistakes on every HTTP and HTTPS service it
finds: a readable `.env` file, an admin page with no login, a debug page left on.
The checks run with each scan and are on by default. To install the scanner, see
[Scanner sensor](sensors/scanner.md).

## What you get

Each hit is a `web.exposure` event, and the hub turns it into a finding with the
path, the evidence, a severity and a fix. A later scan updates the same finding.
A 200 response alone is not a hit: each check needs proof in the content.

## Settings

Set these in the `[scan]` section of the scanner config.

| Setting | Default | Meaning |
|---|---|---|
| `web_checks` | `true` | Set `false` to turn the web checks off |
| `web_opt_out` | Empty | Targets to skip, as `192.168.1.20` or `192.168.1.20:8080` |
| `web_rate_per_host` | 4 | Requests per second per host, 1 to 4 |
| `web_max_requests_per_host` | 60 | Requests per host per scan, 1 to 500 |

## Safety rules

- The scanner sends GET requests only. It sends no payload, tries no login and
  writes nothing.
- It stays inside your scope file. An address in `scope.deny` or outside
  `scope.include` gets no request, and neither does a `no_probe` port.
- A check makes at most 2 requests. The scanner also requests one random path per
  service, to detect sites that answer 200 for any path.
- Evidence is at most 200 bytes. The scanner does not store file contents; for a
  `.env` file it stores the variable names only.
- Backup checks read at most 512 bytes. The actuator check does not download a
  heap dump.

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
| `headers-login` | GET `/login`, `/admin/login` | Login form with no `X-Frame-Options` and no `Content-Security-Policy` | low | Send frame protection and CSP with `frame-ancestors`. |
| `tls-facts` | No HTTP request; reads the native TLS summary | Certificate expired, or subject equals issuer | low (expired), info (self-signed) | Replace the certificate or use a trusted CA. |

## Version fingerprints

The scanner also reads the product and version from known default pages. It
raises no finding for these; ExploitGraph uses them to match advisories.

| Name | Page | Product |
|---|---|---|
| `nginx-default` | `Welcome to nginx!` with a `Server: nginx/<version>` header | nginx |
| `apache-default` | Apache2 Debian or Ubuntu default page with a `Server: Apache/<version>` header | Apache httpd |
| `tomcat-default` | `Apache Tomcat/<version>` in the body | Apache Tomcat |
| `lighttpd-default` | lighttpd page with a `Server: lighttpd/<version>` header | lighttpd |

## Limits

- The checks request the paths in the table and nothing else. They do not crawl a
  site.
- A service behind a host name that the scanner does not send, such as a virtual
  host on a shared proxy, can hide an exposed page.

## Next steps

- [Scanner sensor](sensors/scanner.md)
- [Export findings as SARIF](SARIF.md)
