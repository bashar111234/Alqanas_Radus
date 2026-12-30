---
name: superdesign
description: >-
  Local offline frontend UI design workflow adapted from superdesigndev/superdesign-skill.
  Use when the user asks to design, redesign, or plan pages, dashboards, flows, design systems,
  reusable components, presentations, or visual variants in this workspace without using the
  Superdesign cloud CLI or external login.
---

# Superdesign (Local Offline Mode)

This skill adapts the design methodology from `superdesigndev/superdesign-skill` strictly for **local offline authoring** inside this workspace. Do **not** run `npx @superdesign/cli`, do **not** prompt for `superdesign login`, and do **not** upload repository files to external services.

## Local Reference Library

Read only the reference relevant to the current task:

- [INIT.md](references/INIT.md) — Analyzing an existing codebase and capturing UI context (tokens, layouts, routes, components, page dependency trees) into `.superdesign/init/`.
- [SUPERDESIGN.md](references/SUPERDESIGN.md) — Core UI workflow: target routing, design-system fidelity, reproduction-before-redesign, iteration discipline (`replace` vs `branch`), and component reuse rules. *(Ignore CLI-only flags and cloud canvas URL steps in offline mode.)*
- [COMPONENTS.md](references/COMPONENTS.md) — Extracting reusable UI/layout components cleanly.
- [PRESENTATION.md](references/PRESENTATION.md) — Planning and authoring slide decks with approved outlines before layout work.
- [GRAPHIC.md](references/GRAPHIC.md) — Fixed-canvas posters, covers, banners, and marketing graphics briefs.
- [WEBSITE.md](references/WEBSITE.md) — Applying reference design DNA when provided by the user.
- [DESIGN.md](references/DESIGN.md) — Superdesign design notes and system conventions.
- [SKILL.original.md](references/SKILL.original.md) — Full upstream reference copy (archived for completeness).

## Offline Workflow Rules

1. **Detect Codebase & Read Real Render Branch First**
   - Before proposing or redesigning any existing screen (for example `panel/templates/*.html`), inspect the actual rendered markup, CSS tokens, and JS state branches instead of guessing.
   - For multi-page or recurring design work, capture shared tokens, layouts, routes, and components under `.superdesign/init/` and `.superdesign/design-system.md` (see [INIT.md](references/INIT.md)).

2. **Target Routing**
   - **Existing screen redesign**: Faithfully preserve existing structure, data, and working controls first; separate structural changes from pure visual variations.
   - **New screen in existing codebase**: Anchor directly on the existing app shell, color tokens, typography, and RTL/LTR rules.
   - **Brand new mockup**: Gather product purpose, audience, platform, visual direction, and constraints conversationally before writing markup.

3. **Design System Fidelity (Critical)**
   - Treat existing project fonts, colors, spacing, radii, and offline constraints (zero external CDN URLs/fonts for LAN-only deployments like ALQANAS) as hard constraints unless the user explicitly asks for a new visual direction.
   - Explicitly state what stays the same vs. what changes in every redesign or variant.
   - Never introduce random fonts, neon/purple gradients, or a second styling framework when the project uses plain CSS.

4. **Iteration Discipline**
   - When the user picks a direction or gives concrete feedback, refine that direction in place (`replace` mindset) instead of generating unrelated alternatives.
   - When the user asks for options or comparisons, produce distinct, clearly labeled directions (default: 2 variants) — each exploring one clear layout/hierarchy thesis.
   - For deterministic fixes (copy, spacing, alignment, overflow, colors), edit the target HTML/CSS directly.

5. **Logo & Offline Asset Rules**
   - Never invent fake logos, substitute emojis where real identity marks exist, or emit broken local paths; inline clean SVGs or `data:` URLs when offline self-contained templates are required.
   - Pair with the workspace skill `make-interfaces-feel-better` for final polish across typography, surfaces, elevation, icons, hit areas, and motion restraint.

6. **Validation Before Concluding**
   - Verify no external CDN links were introduced for offline templates.
   - Confirm RTL/Arabic alignment, `tabular-nums` for live telemetry numbers, and that existing backend endpoints/event handlers remain intact.
