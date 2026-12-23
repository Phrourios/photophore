# Photophore brand

Version 1, 2026-12-12. Message set updated 2026-12-22.
This note covers the vector assets in this folder and the rules for using them.

## Message set

Use these lines as written. Do not add a second tagline.

| Use | Text |
|---|---|
| Category line | Security monitoring for self-hosted AI. |
| One sentence | Photophore finds AI services that answer without a login, records what changes on your network, and keeps the evidence on hardware you own. |
| Headline | Who else can use your local AI? |
| Second line, for the hero art | See what your local network exposes, and what changed. |
| Scope limit | It observes and alerts. It does not exploit targets. |

Say what a feature does or give the measured number. Do not compare it to a
product class ("SIEM-grade") or to a standard nobody has checked. A number
carries its date and its version. State an open gate beside the result it
limits.

## Files

| File | Size | Use |
|---|---|---|
| `hero.svg` | 1600 x 640 | Docs landing, talks |
| `screenshots/*.webp` | 2880 x 1800 | README, website and docs gallery. Built from the demo network with `scripts/build_screenshots.py`. Never use a screenshot of a real network |
| `check.svg` | 960 x 506 | The quick check, animated. README, website and docs home. Plays once and stops |
| `architecture.svg` | 1600 x 900 | Platform docs, explainer |
| `lifecycle.svg` | 1600 x 400 | Overview, onboarding |
| `social-card.svg` | 1280 x 640 | Social preview, release posts |
| `social-card.png` | 1280 x 640 | Rendered export for Open Graph and the GitHub social preview |
| `palette.svg` | 800 x 400 | Reference sheet |

All source art is hand-written SVG. The PNG is rendered from
`social-card.svg` with `rsvg-convert`. The art uses no external fonts, no
raster images and no filters except the lure glow.

## Palette

| Name | Hex | Use |
|---|---|---|
| Base | `#0a0f11` | Page background, the abyss |
| Surface | `#131c20` | Panels, cards, diagram nodes |
| Deep teal | `#0f3346` | Rules, rings, quiet fills, hairline strokes |
| Lure cyan | `#4fd6cf` | One accent: the point of light, the hub border, active nodes |
| Ice | `#e6ecec` | Headings and primary text |
| Slate | `#8b9a9d` | Secondary text, labels, lines for events |
| Amber | `#f7b83d` | Warnings and advisory state only |

Contrast, measured on base: ice 16.0:1, lure cyan 11.8:1, slate 6.4:1, amber
11.0:1. Body text must reach 4.5:1. Deep teal on base is 1.5:1: use it for
strokes and fills, never for text.

Lure cyan carries meaning. One cyan element per view is the lure. Do not use it
for body links, table borders or buttons.

Amber is a warning color. The optional local model is drawn with a dashed amber
line because its output is advisory and never blocking.

## Type

- Stack: `ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`.
  No web fonts, no downloads, no external CDNs.
- Weights: 400 for body and secondary lines, 600 for headings and the wordmark.
  No 300, no 700 or above, no italics.
- Wordmark: uppercase, weight 600, tracking 0.22em at large sizes
  (`letter-spacing` 13 at 60px, 11 at 52px).
- Headings in sentence case. Only the wordmark uses capitals and wide tracking.
- Diagram node names and step names: 600, sentence case. Supporting lines: 400,
  slate, 13 to 17px.
- Numbers in diagrams (step numbers, size notes): 400, slate, 13px.
- No gradients on text. No outlined or glowing text.

## Spacing

- Grid unit: 8px. Gaps between panels: 16px or 24px. Outer margin: 40 to 60px
  for sheets, 88 to 112px for the hero and social card.
- Diagrams breathe: at least 24px inside a node between text and edge.
- Lines are 1.5px. The only 2px stroke is the short mark beside the wordmark.
- The lure glow is the only soft element. No drop shadows anywhere.

## Logo and clear space

The wordmark is `PHOTOPHORE`, set in the stack above, weight 600, tracking
0.22em, ice on base. It is the only mark.

- Clear space on all sides: the height of the letters, at minimum. Use 1x the
  cap height, never less.
- Minimum width: 160px for print, 200px for screen.
- The optional short-line-and-dot mark (a 2px line with a 3.5px dot) may stand
  alone at 24px or larger. Keep it away from other lines and dots.
- On light backgrounds, set the wordmark in base `#0a0f11` and drop the glow.

## Do not

- Do not stretch, rotate, outline or re-color the wordmark.
- Do not add a second accent color, or use amber for anything except warnings
  and advisory state.
- Do not put gradients, glows or shadows on text.
- Do not use em dashes, exclamation marks, emojis or exclamation-style copy.
- Do not add stock art, raster screenshots behind the text, or external fonts.
- Do not use deep teal for text; it does not reach readable contrast.
- Do not use the lure cyan on more than one element per view.
- Do not write the name in lowercase or with a camel case variant; it is
  `Photophore` in prose and `PHOTOPHORE` as the wordmark.

## Icons

`favicon.svg` is the one source for every app icon. `scripts/build_icons.sh`
renders the favicon (16, 32 and 48 in one `favicon.ico`), the SVG favicon, the
180 px touch icon and the 192, 512 and maskable 512 PNGs into `static/icons/`.
It also copies a 512 px PNG to `deploy/community-scripts/photophore.png` and
the touch icon to `web/assets/`.

- The mark is the short line and the lure dot on base `#0a0f11`.
- The maskable icon keeps the mark inside the 80 percent safe zone, on the
  same base color, so Android can mask it without cropping the mark.
- The console theme color is `#0a0f11`, the same value as the base.
- Do not change an icon by hand. Change `favicon.svg` and run the script.

## Voice

Calm and technical. Short sentences. Say what happens and the number. No hype
adjectives, no urgency, no fear framing. The product watches the dark and lights
what should not be there; the copy does not need to say that twice.

## Suite palette (2026-12-14)

The console, the icons, photophore.dev and docs.photophore.dev moved to the
ramp PhrourRepograph and ExploitGraph use, so the three tools read as one
suite. Old to new: base `#050d1a` to `#0a0f11`, surface `#0b1a2a` to
`#131c20`, lure cyan `#3ce0cf` to `#4fd6cf`, ice `#d6edf2` to `#e6ecec`, slate
`#7f97a6` to `#8b9a9d`, amber `#ffb454` to `#f7b83d`. The tables above carry
the new values.

- Type: Inter for the interface and JetBrains Mono for data (targets, names,
  times, code), with system fallbacks. No web font download. Labels, buttons
  and state words are sans, never mono, and never below 11 px.
- The mark is the lure: a short line into a lit ring with a 2 px core. The
  console uses the same ring as its only status marker: a ring with a lit core
  is live, an amber ring is quiet, a hollow ring has never reported.
- Photophore keeps its own shape: a full sidebar with grouped navigation, not
  the icon rail of its companions. The sidebar lists the companions under
  Extensions, with their last run state, and opens their UI when a `ui_url`
  is set.

## Landing page amendment (2026-12-15)

Operator exception for photophore.dev, recorded 2026-12-15. This supersedes
"No web fonts" and the 2026-12-14 suite palette for the landing page only.
The console and docs keep the system stack.

- Aesthetic: Abyssal Bioluminescence. Obsidian canvas `#05080D`, elevated
  panels `#0A1019`, 1px specular top borders `rgba(130,220,255,0.14)`. Depth
  comes from luminance steps, not heavy shadows.
- Strict semantic colour: bioluminescent cyan `#38BDF8` and teal `#5EEAD4`
  only for healthy read-only sensor heartbeats (initialize, tools/list).
  Amber `#F59E0B` and coral `#FB7185` only when an anomaly trips (CLAUDE.md
  hash drift, unauthenticated MCP exposure, decoy key touch). General text
  and controls use neutral ice and slate, not the semantic colours.
- Fonts: two self-hosted variable `.woff2` files, latin subset, with
  `@font-face`, `font-display: swap` and preload. Space Grotesk (OFL 1.1) is
  the interface and headline face with tight tracking `-0.03em`. Geist Mono
  (OFL 1.1) is the ligature-free engineering mono with `tabular-nums` for
  numbers and SHA-256 hashes. Licence files sit beside the fonts in
  `web/fonts/`. Keep the system stack as fallback. No external font host and
  no third-party CDN.

## Website and docs type

photophore.dev and docs.photophore.dev use Space Grotesk for text and Geist
Mono for code. Both are OFL fonts, served from the site itself in the Latin
subset. The console and the vector art keep system fonts.
