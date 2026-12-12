# Photophore website

The landing page is a static site with no framework and no external requests.
`python web/scripts/build.py` composes `index.html` from `index.template.html`,
`partials/` and `data/site.json`.

## Sections

Each section is one partial and one block of data:

| Partial | Data |
|---|---|
| `header.html` | wordmark and navigation |
| `hero.html`, `hero-visual.html` | headline, install command, animated hero |
| `sees.html` | four signals |
| `swarm.html` | agent-swarm patterns |
| `integrations.html` | Photophore, Repograph and ExploitGraph jobs and pairs |
| `proof.html` | measured numbers |
| `install.html` | install paths and beta status |
| `docs.html` | documentation links |
| `footer.html` | licence and contact |

Edit the partial or `data/site.json`, run the build, and check the page. Do not
edit `index.html` by hand.

## Deploy

```sh
set -a; . ~/.config/enyo/secrets/cloudflare.env; set +a
wrangler pages deploy web --project-name photophore --branch main
```

The docs site is separate: `site/` deploys to the `photophore-docs` Pages
project and serves `https://docs.photophore.dev`. The landing page serves
`https://photophore.dev` and `https://www.photophore.dev`.

No secret is stored in this folder. The token path above is read at deploy
time only.
