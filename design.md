# Design — Muster

The design system for the Muster web app. Every page change reads this file first.
Extend it here; do not pick colours or fonts per page.

## Genre
modern-minimal (app shell). Calm, technical, information-dense. The screen reads like an instrument panel.

## Macrostructure family
- App pages: Workbench. Page header (title, one-line description, actions on the right), then a readout strip or a filter bar, then hairline-bordered panels and tables. No hero, no enrichment.
- Sign-in: two columns. Product statement on the left, sign-in panel on the right. Stacks on mobile.

## Theme (dark graphite + cobalt signal)
Source of truth: `frontend/src/styles/tokens.css`. Tailwind's `slate-*` and `indigo-*` scales are remapped onto these tokens in `frontend/src/index.css`, so utility classes stay inside the system.

- `--color-paper`   oklch(16.5% 0.014 260)
- `--color-paper-2` oklch(21% 0.016 260)
- `--color-rule`    oklch(28.5% 0.016 258)
- `--color-muted`   oklch(70% 0.014 258)
- `--color-ink`     oklch(94.5% 0.006 258)
- `--color-accent`  oklch(63% 0.18 256) (cobalt)
- `--color-focus`   oklch(74% 0.15 256)

Colour has a meaning or it isn't used:
- Cobalt: the primary action, the active nav item, the active tab, focus rings, links.
- Red / amber / emerald: severity, KEV, overdue, SLA health and success only. Never decoration.
- Section icons are neutral (`slate-500`).

## Typography
- Display: Space Grotesk Variable 600 (h1–h3), upright, tracking -0.015em
- Body: Inter Variable 400/500
- Mono: JetBrains Mono Variable for CVE IDs, versions, commits and uppercase labels (0.06em tracking)
- All fonts are self-hosted through `@fontsource-variable/*`. No CDN.

## Surfaces
- 1px hairline borders do the work. No glassmorphism, no backdrop blur, no glow shadows, no gradients.
- Radii: 6px on controls, 10px on panels.

## Motion
- 120–200ms colour transitions only, with a 1px press on buttons.
- `prefers-reduced-motion` turns transitions off.
- Focus rings show instantly and are never animated.

## Navigation
- Desktop (≥ 1024px): a sticky 240px side rail with the wordmark, nav, and account plus sign-out.
- Below 1024px: a sticky top bar with a menu button that opens a full-height sheet. Esc closes it, and so does navigating.
- Labels: Overview · Repositories · Findings · Team reports · Settings.

## What every page must share
The `PageHeader` primitive, the token palette, the button voice (solid cobalt primary, outline secondary), mono labels, and no horizontal overflow at 320–1440px. The e2e suite checks overflow.
