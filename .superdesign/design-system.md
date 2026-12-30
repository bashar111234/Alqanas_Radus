# ALQANAS RADIUS UI Design System (ALQANAS UI)

## Aesthetic Direction
- **Identity**: High-craft network operations control center in Arabic RTL (`القناص RADIUS`) — crisp technical glassmorphism by default, engineered for zero external dependencies (100% offline SVG icons, system typography, local QR generator).
- **Default Dark Glass Palette**:
  - Canvas: `#06070a`
  - Ambient Glow: subtle top-right radial cyan haze `rgba(14, 165, 233, 0.08)`
  - Glass Panel Surface: `rgba(20, 24, 34, 0.82)` with `backdrop-filter: blur(16px)`
  - Elevated Glass Surface: `rgba(26, 31, 44, 0.92)`
  - Subtle Surface / Input: `rgba(255, 255, 255, 0.045)`
  - Border: `rgba(255, 255, 255, 0.14)`, Strong Border: `rgba(255, 255, 255, 0.24)`
  - Primary Ink: `#F8FAFC`, Secondary Ink: `#94A3B8`, Muted Ink: `#64748B`
  - Primary Accent: `#0EA5E9` (`--accent`), Hover `#0284C7`, Tint `rgba(14, 165, 233, 0.16)`
- **Light Mode (`[data-theme="light"]`)**:
  - Canvas `#F1F5F9`, Surface `rgba(255, 255, 255, 0.92)`, Subtle `#F8FAFC`, Border `rgba(15, 23, 42, 0.12)`, Ink `#0F172A`.

## Craft & Geometry (`make-interfaces-feel-better`)
- Concentric border radii: `.panel` `14px` (padding `18px`), nested `.card` `10px`, `.btn` / inputs `8px`, `.badge` `6px`.
- Interactive hit areas >= `40px` height (`34px` compact icon buttons with adequate click padding).
- Numeric typography: `.num` / `.mono` enforce `font-variant-numeric: tabular-nums`, with global Arabic vs English numeral formatter (`ui_numerals`).
- Explicit `transition-property` (`background-color, border-color, color, opacity, transform`) — never `transition: all`.
- Uploaded card asset previews framed with `outline: 1px solid var(--img-outline); outline-offset: -1px`.
- Fixed Footer (`position: fixed; bottom: 0`): `تنفيذ مكتب القناص للبرمجيات وشبكات المايكروتيك - للتواصل 772432226` with `padding-bottom: 64px` on `.main-content`.
- Mobile-First Responsive (`< 860px`): single-line top bar + slide-over drawer + tables collapsing cleanly into card rows (`td[data-label]::before`) without horizontal overflow.
