# Hound brand

The official logo and key visual are the ones supplied by the project owner
(`hound-hero.jpg`). The SVG files below are vector traces of that logo — same
shapes, same proportions, same "Hound" wordmark — so it stays sharp at every
size and works on any background. Checked against the original by a pixel
overlay: 0.947 intersection-over-union, with the remaining difference made up
of JPEG edge softness.

Rules:
* Use the logo exactly as supplied: mark above the "Hound" wordmark, the mark
  alone, or the wordmark alone. Do not redraw, recolour with gradients, add
  effects, or add a slogan, tagline or any other text.
* White on dark backgrounds (default); Obsidian `#111318` on light backgrounds.
* Minimum size: mark 16 px; full logo 96 px wide.

| File | Use |
|---|---|
| `hound-hero.jpg` | Key visual (welcome screen, README, release page) |
| `hound-logo.svg` / `hound-logo-dark.svg` | Full logo (mark + wordmark), white / obsidian |
| `hound-mark.svg` / `hound-mark-dark.svg` | Mark only (app icon, sidebar, favicon) |
| `hound-wordmark.svg` / `hound-wordmark-dark.svg` | Wordmark only |
| `preview.html` | Local visual check of all variants |

The SVGs use `currentColor`, so in the app a single `color` CSS value
recolours them.

## Palette (taken from the key visual)

| Token | Hex | Role |
|---|---|---|
| Obsidian | `#111318` | App background |
| Surface 1 / 2 | `#171A21` / `#1E222B` | Panels, cards |
| Border | `#262A35` | Dividers |
| Text / muted | `#E6E8EE` / `#9097A6` | |
| Logo white | `#FFFFFF` | Logo only |
| Deep Violet | `#8B5CF6` | Primary actions, selection |
| Electric Cyan | `#00D9FF` | Live activity, focus, "allowed" |
| Neon Magenta | `#FF2DBD` | Accent, sparingly |
| Amber | `#FF9F43` | Warnings, review required (the hound's warm rim light) |
| Red | `#FF4D5E` | Blocked, errors |
