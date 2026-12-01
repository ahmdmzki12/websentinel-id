# WebSentinel ID — Case File Design System

> Visual language and UI engineering specification for the WebSentinel ID forensic workbench (`web/`). Built for analysts spending hours triaging domains, inspecting raw HTML evidence, and assembling regulatory dossiers.

---

## 1. Philosophy

**Metaphor: Archival Case File.** Solid surfaces, 1px hairline dividers, restrained semantic color, and typographic hierarchy—never floating glass cards, decorative neon glows, or repetitive metric tiles.

1. **Flat surfaces, hairline depth**: Hierarchy comes from surface contrast (`--canvas` -> `--panel` -> `--panel-raised`) and `1px` rules (`--line`), not blur or shadows. Elevation is reserved strictly for modals and popovers.
2. **Color encodes meaning**: Neutrals carry 90%+ of the viewport. Semantic colors (`likely`, `suspected`, `clear`, `info`) appear only on verdicts, status dots, and risk meters.
3. **One primary action per view**: Primary buttons use inverted high-contrast ink (`#ECEDEF` on dark, `#141518` on light) rather than saturated brand gradients.
4. **High-density, keyboard-first**: Desktop controls standardize on `32px` height (`h-8`), `6px` radius, `40px` table rows, tabular monospace numbers, and first-class shortcuts (`⌘K`, `J`/`K`, `A`, `R`).
5. **Dual-theme parity**: First-class Dark (*Forensic Slate*) and Light (*Archival Paper*) themes powered exclusively by semantic CSS tokens in [`web/src/index.css`](../web/src/index.css).

---

## 2. Color Tokens

| Token | Dark (`.dark`) | Light (`.light`) | Role |
|---|---|---|---|
| `--canvas` | `#0C0D0F` | `#F6F6F4` | Page background |
| `--panel` | `#131417` | `#FFFFFF` | Primary surface, sidebar, tables |
| `--panel-raised` | `#191B1F` | `#EFEFEC` | Hover rows, active tabs, selected items |
| `--panel-subtle` | `#101114` | `#F1F1EE` | Table headers, code blocks, segmented tracks |
| `--line` | `#25272C` | `#E2E3DF` | Default 1px hairline divider |
| `--line-strong` | `#34373D` | `#C8CAC4` | Input borders, button outlines, popovers |
| `--ink` | `#ECEDEF` | `#141518` | Primary text, headings, tabular metrics |
| `--ink-2` | `#A1A5AD` | `#4B4F58` | Secondary labels, descriptions |
| `--ink-3` | `#7A7F88` | `#666B75` | Captions, eyebrows, timestamps (contrast >= 4.5:1) |
| `--brand` | `#7C9CFF` | `#3B5BDB` | Focus rings, active rail bar, links, brand notch |
| `--primary-bg` / `--primary-fg` | `#ECEDEF` / `#0C0D0F` | `#141518` / `#F6F6F4` | Primary button fill & label |
| `--v-likely` | `#F06A6A` | `#C92A2A` | High-risk verdict, destructive actions, errors |
| `--v-suspected` | `#E5A94C` | `#B45309` | Medium-risk verdict, warnings |
| `--v-clear` | `#4EC48E` | `#18794E` | Confirmed/healthy status, benign verdict |
| `--v-info` | `#7C9CFF` | `#3B5BDB` | Reported status, informational cues |

---

## 3. Typography & Brand Mark

- **UI Typeface**: `Geist Variable` (self-hosted via `@fontsource-variable/geist`).
- **Technical / Data Typeface**: `Geist Mono Variable` (`@fontsource-variable/geist-mono`) with `tabular-nums` for scores, hostnames, SHA-256 digests, timestamps, and keyboard hints.
- **Brand Mark**: Custom notched forensic dossier monogram (`BrandIcon` in `web/src/components/icons.tsx`, static vector at [`docs/assets/brand-mark.svg`](assets/brand-mark.svg), adaptive favicon at [`web/public/favicon.svg`](../web/public/favicon.svg)).
- **Iconography**: Single consistent set (`lucide-react`, `16px`, `1.6px` stroke).

---

## 4. Core Primitives

| Component | File | Purpose |
|---|---|---|
| `Button` | `web/src/components/ui/button.tsx` | 32px default (`sm` 28px, `lg` 40px), `6px` radius, optional inline `shortcut` hint |
| `VerdictTag` | `web/src/components/ui/primitives.tsx` | Compact `4px`-radius filled tag reserved strictly for risk verdicts |
| `StatusDot` | `web/src/components/ui/primitives.tsx` | `6px` semantic dot + plain text for pipeline/liveness/source statuses |
| `ScoreMeter` | `web/src/components/ui/primitives.tsx` | `48x4px` precision bar + tabular mono score |
| `SegmentedControl` | `web/src/components/ui/primitives.tsx` | Recessed switcher for date ranges, stage filters, and view tabs |
| `PageHeader` | `web/src/components/ui/primitives.tsx` | Mono eyebrow + 24px title + description + right-aligned action cluster |
| `Select` | `web/src/components/ui/select.tsx` | Radix Select matching 32px control height and popover elevation |

---

## 5. Quality Gate Checklist

- Zero decorative gradients, aurora backdrops, noise overlays, or nested glass blur.
- Zero hardcoded hex color classes in page components (semantic tokens only).
- Maximum one primary button per viewport section.
- Every data table uses `ScoreMeter`, `StatusDot`, and at most one `VerdictTag` per row.
- Both Light and Dark themes verified for readability (`>= 4.5:1`) and zero flash on initial load.
