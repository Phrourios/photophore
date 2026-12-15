"""Integrations page: status, settings and sync for each integration. Admin only."""
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, Response

from .. import integrations as integ
from .. import audit as audit_mod
from .. import platform_store as store
from ..integrations import manifest as integ_manifest
from ..integrations import pairs as pairmod
from ..auth import check_csrf, client_ip
from ..main import TEMPLATES
from .platform import _admin

router = APIRouter()

# Files a user may download, per integration. Nothing else is served.
FILES = {
    "repograph": {"observed-inventory.json": lambda cfg: integ.repograph.export_path(cfg)},
    "exploitgraph": {
        name: (lambda cfg, n=name: integ.exploitgraph.out_dir(cfg) / n)
        for name in ("packages.json", "services.json", "osv.json", "assess.json", "assess.sef.json")
    },
}


def _page(request, auth, **extra):
    cards, statuses, runs = [], {}, {}
    for name, mod in integ.REGISTRY.items():
        cfg = integ.settings_for(auth.conn, name)
        try:
            status = mod.status(auth.conn, cfg)
        except Exception as exc:  # show the problem, keep the page up
            status = {"available": False, "reason": f"{type(exc).__name__}: {exc}"[:300]}
        statuses[name] = status
        runs[name] = store.last_integration_run(auth.conn, name)
        files = [f for f, path in FILES.get(name, {}).items() if Path(path(cfg)).is_file()]
        cards.append({"name": name, "title": mod.TITLE, "description": mod.DESCRIPTION, "status": status,
                      "manifest": integ_manifest.describe(name),
                      "settings": [(k, cfg[k], d, h) for k, (d, h) in mod.SETTINGS.items()],
                      "host_settings": [(integ.env_key(name, k), cfg[k], h)
                                        for k, (d, h) in getattr(mod, "HOST_SETTINGS", {}).items()],
                      "last": runs[name], "files": files})
    pair_features = pairmod.evaluate(statuses.get("repograph", {}), statuses.get("exploitgraph", {}),
                                     runs.get("repograph"), runs.get("exploitgraph"))
    ctx = {"auth": auth, "csrf": auth.csrf(), "cards": cards, "pairs": pair_features}
    ctx.update(extra)
    return TEMPLATES.TemplateResponse(request, "integrations.html", ctx)


@router.get("/integrations", response_class=HTMLResponse)
def integrations_page(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    return _page(request, auth)


@router.post("/integrations/{name}/settings")
async def integrations_settings(request: Request, name: str):
    auth, deny = _admin(request)
    if deny:
        return deny
    if name not in integ.REGISTRY:
        return Response(status_code=404)
    form = await request.form()
    if not check_csrf(auth.conn, auth.session["session_id"], str(form.get("csrf", ""))):
        return Response("CSRF check failed.", status_code=403)
    try:
        integ.save_settings(auth.conn, name, {k: str(form.get(k, "")) for k in integ.REGISTRY[name].SETTINGS})
    except ValueError as exc:
        resp = _page(request, auth, settings_error=str(exc))
        resp.status_code = 400
        return resp
    audit_mod.record(auth.conn, auth.username, "integration.settings_saved", name,
                     None, client_ip(request))
    return RedirectResponse("/integrations", status_code=303)


@router.post("/integrations/{name}/sync", response_class=HTMLResponse)
async def integrations_sync(request: Request, name: str):
    auth, deny = _admin(request)
    if deny:
        return deny
    if name not in integ.REGISTRY:
        return Response(status_code=404)
    form = await request.form()
    if not check_csrf(auth.conn, auth.session["session_id"], str(form.get("csrf", ""))):
        return Response("CSRF check failed.", status_code=403)
    audit_mod.record(auth.conn, auth.username, "integration.run_started", name,
                     None, client_ip(request))
    result = integ.run(auth.conn, name)
    return _page(request, auth, ran={"name": name, "status": result.get("status")})


@router.post("/integrations/exploitgraph/osv", response_class=HTMLResponse)
async def integrations_osv(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    form = await request.form()
    if not check_csrf(auth.conn, auth.session["session_id"], str(form.get("csrf", ""))):
        return Response("CSRF check failed.", status_code=403)
    try:
        result = integ.exploitgraph.update_osv(auth.conn, integ.settings_for(auth.conn, "exploitgraph"), auth.user_id)
        note = f"OSV snapshot: {result['vulns']} advisories for {result['queried']} package versions."
    except Exception as exc:
        note = f"OSV update failed: {type(exc).__name__}: {exc}"[:300]
    return _page(request, auth, osv_note=note)


@router.post("/integrations/strix/export-targets", response_class=HTMLResponse)
async def integrations_strix_export(request: Request):
    auth, deny = _admin(request)
    if deny:
        return deny
    form = await request.form()
    if not check_csrf(auth.conn, auth.session["session_id"], str(form.get("csrf", ""))):
        return Response("CSRF check failed.", status_code=403)
    audit_mod.record(auth.conn, auth.username, "integration.strix_targets_exported", "strix",
                     None, client_ip(request))
    try:
        result = integ.strix.export_targets(auth.conn, integ.settings_for(auth.conn, "strix"))
        note = (f"Strix target list: {result['targets']} local target(s), scope {result['scope_id']}. "
                "Download only. Photophore never starts Strix.")
    except Exception as exc:
        note = f"Strix target list export failed: {type(exc).__name__}: {exc}"[:300]
    return _page(request, auth, strix_note=note)


@router.get("/integrations/strix/targets/{filename}")
def integrations_strix_file(request: Request, filename: str):
    auth, deny = _admin(request)
    if deny:
        return deny
    path = integ.strix.target_file(integ.settings_for(auth.conn, "strix"), filename)
    if path is None or not path.is_file():
        return Response(status_code=404)
    media = "application/json" if filename.endswith(".json") else "text/plain"
    return FileResponse(path, media_type=media, filename=filename)


@router.get("/integrations/{name}/files/{filename}")
def integrations_file(request: Request, name: str, filename: str):
    auth, deny = _admin(request)
    if deny:
        return deny
    getter = FILES.get(name, {}).get(filename)
    if getter is None:
        return Response(status_code=404)
    path = Path(getter(integ.settings_for(auth.conn, name)))
    if not path.is_file():
        return Response(status_code=404)
    return FileResponse(path, media_type="application/json", filename=filename)
