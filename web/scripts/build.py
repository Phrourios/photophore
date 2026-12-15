#!/usr/bin/env python3
"""Compose the Photophore landing page from partials and data.

No framework. The template language is four rules:
  {{> name}}            include partials/name.html
  {{#each path}}...{{/each}}   repeat for each item, fields become local
  {{ path }}            insert a scalar from data/site.json
It reads partials/ and data/site.json, writes index.html.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PARTIALS = ROOT / "partials"
DATA = json.loads((ROOT / "data" / "site.json").read_text(encoding="utf-8"))

EACH = re.compile(r"\{\{#each\s+([\w.]+)\s*\}\}(.*?)\{\{/each\}\}", re.S)
INCLUDE = re.compile(r"\{\{>\s*([\w-]+)\s*\}\}")
VAR = re.compile(r"\{\{\s*([\w.]+)\s*\}\}")


def lookup(path: str, ctx: dict):
    cur = ctx
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part, "")
        else:
            return ""
    return cur


def render(text: str, ctx: dict) -> str:
    def each(match: re.Match) -> str:
        key, body = match.group(1), match.group(2)
        items = lookup(key, ctx) or []
        if isinstance(items, dict):
            items = [items]
        out = []
        for item in items:
            local = dict(ctx)
            if isinstance(item, dict):
                local.update(item)
            local["this"] = item
            out.append(render(body, local))
        return "".join(out)

    text = EACH.sub(each, text)
    text = INCLUDE.sub(
        lambda m: render((PARTIALS / f"{m.group(1)}.html").read_text(encoding="utf-8"), ctx),
        text,
    )

    def var(match: re.Match) -> str:
        path = match.group(1)
        if path == "this":
            value = ctx.get("this", "")
        else:
            value = lookup(path, ctx)
        return "" if isinstance(value, (dict, list)) else str(value)

    return VAR.sub(var, text)


def main() -> None:
    template = (ROOT / "index.template.html").read_text(encoding="utf-8")
    out = render(template, DATA)
    out = "\n".join(line.rstrip() for line in out.splitlines()) + "\n"
    (ROOT / "index.html").write_text(out, encoding="utf-8")
    print(f"wrote {ROOT / 'index.html'} ({len(out)} bytes)")


if __name__ == "__main__":
    main()
