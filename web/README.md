# Photophore landing site

The public site at `https://photophore.dev`. It is plain HTML, CSS and one small
stdlib build script. There is no framework, no bundler and no runtime.

## Layout

```
web/
  index.template.html   page shell; includes the partials
  index.html            build output; deploy this folder
  partials/             one file per section
    header.html hero.html hero-visual.html sees.html swarm.html
    integrations.html proof.html install.html docs.html footer.html
  data/site.json        facts and lists used by the partials
  styles/tokens.css     brand colours, type scale, spacing scale
  styles/site.css       layout and components
  assets/               favicon, site.js, social card, source SVGs
  scripts/build.py      composes partials + data into index.html
```

## How it composes

`index.template.html` holds the page shell. The build script replaces three
kinds of token:

- `{{> name}}` includes `partials/name.html`.
- `{{#each path}} ... {{/each}}` repeats a block for each item in
  `data/site.json`.
- `{{ path }}` inserts one value from `data/site.json`.

To change copy or numbers, edit `data/site.json`, then rebuild. Facts come from
`README.md`, `docs/AGENT-SWARM.md`, `docs/PLATFORM.md` and
`docs/integrations/index.md`. Do not add a number that does not have a
measurement in the repository.

The Proxmox VE helper script is not available. The install section says it is
planned for beta testers this month and is not available yet. Keep that wording
until the script is accepted.

The hero visual is a cropped inline copy of `docs/brand/hero-animated.svg`. It
keeps the SMIL animation and `assets/site.js` pauses it when the visitor asks
for reduced motion. `assets/architecture.svg` is available for future sections.
No page loads a font, script, image or stylesheet from another host.

## Build and preview

```sh
python3 web/scripts/build.py
cd web && python3 -m http.server 8099
```

Open `http://127.0.0.1:8099/`.

## Deploy

The landing goes to the Cloudflare Pages project `photophore`, with
`photophore.dev` and `www.photophore.dev` bound to it.

```sh
set -a; . ~/.config/enyo/secrets/cloudflare.env; set +a
wrangler pages deploy web --project-name photophore --branch main
```

The documentation site is separate. Build MkDocs from the existing docs, then
deploy the output to the `photophore-docs` project. Bind
`docs.photophore.dev` to that project.

```sh
mkdocs build
wrangler pages deploy site --project-name photophore-docs --branch main
```

DNS records are CNAMEs to the matching `*.pages.dev` host, proxied. The apex and
`www` CNAMEs use the landing project's real subdomain, not another project's
name.
