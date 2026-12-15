# Photophore website

The landing page is a static site with no framework and no external requests.
`python web/scripts/build.py` composes `index.html` from `index.template.html`,
`partials/` and `data/site.json`.

## Sections

Each section is one partial and one block of data:

| Partial | Data |
|---|---|
| `header.html` | wordmark and navigation |
| `hero.html`, `hero-visual.html` | headline, product line, tabbed install block, interactive sensor hub and signed event preview |
| `sees.html` | four signals |
| `swarm.html` | agent-swarm patterns |
| `deployment.html` | deployment models, separation of duties, tiers, who it is for |
| `sizing.html` | hardware sizing ladder and measured anchors |
| `integrations.html` | Photophore, Repograph and ExploitGraph switches, file-contract diagram and capabilities |
| `proof.html` | measured numbers |
| `install.html` | install paths, release status and AI-agent note |
| `status.html` | released, running, in review, in progress, planned |
| `docs.html` | documentation links |
| `footer.html` | licence and contact |

Styles are `styles/tokens.css` (brand tokens and `@font-face`),
`styles/site.css` (layout and components) and `styles/sections.css` (new
sections and interactive components). The two self-hosted OFL variable fonts
live in `fonts/` with their licence files, latin subset and under 40 KB
combined. The page makes no external request.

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
