# Building the documentation site

The site is MkDocs Material over `docs/`. The built HTML goes to
`site/`, which git ignores. CI builds it on every push and pull request.

## Build

```sh
scripts/build_docs.sh
```

The script creates `.venv-docs/` when it is missing and installs the pinned
`mkdocs-material` release. The first run needs network access. Later runs use
the venv and need none.

The build is strict. A broken link, a missing nav page or a bad anchor stops
the build. Links to repository files outside `docs/` point to their GitHub URL.


## Layout

| Path | What it is |
|---|---|
| `mkdocs.yml` | Site name, palette, navigation and theme settings. |
| `docs/index.md` | Landing page: hero, role entry table, status and links. |
| `docs/stylesheets/extra.css` | Brand colors and styles. No remote assets. |
| `docs/brand/` | Logo, favicon and SVG art. |
| `site/` | Built output, not in git. |

`docs/SECURITY.md` and `docs/sensors/*.md` are symlinks to the repository
files, so the site has one copy of each page.

## Checks

```sh
.venv/bin/python -m pytest tests/test_site.py -q
```

The checks are offline and do not build the site. They confirm the brand
palette, the local fonts and the hero link. The checks on the built pages skip when
`site/` does not exist; the CI `docs` job builds it first.
`tests/test_docs_links.py` checks every tracked markdown file for broken
relative links, em dashes, AI vocabulary, example addresses and remote assets.

The docs site has a light and a dark scheme in `mkdocs.yml`. The dark scheme
(slate) is the brand default. The toggle is in the header.

## Change the palette

Edit the hex values in `docs/brand/BRAND.md`, `mkdocs.yml` under `extra.brand`
and `docs/stylesheets/extra.css`, then rebuild.
