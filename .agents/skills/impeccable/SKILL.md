---
name: impeccable
description: "Finance AI design guidance for classifying the surface and designing dense product interfaces. Use within the UI or UX design brief."
---

# impeccable

Use the [platform rules](../interface-design/SKILL.md) first. Apply these criteria only where relevant.

- **Operate:** the visitor completes a task (apps, dashboards, tools); scanability, consistency, and the real usage scene lead.
- **Read:** the visitor understands something (docs, articles, docs index); structure for comprehension first.

## The product slop test

Familiarity is often a feature here. The test is whether a category-fluent user can trust the interface immediately or must pause at every subtly-off component.

Product UI's failure mode isn't flatness, it's strangeness without purpose: over-decorated buttons, mismatched form controls, gratuitous motion, display fonts where labels should be, invented affordances for standard tasks. The bar is earned familiarity. The tool should disappear into the task.

## Typography

- **One family is often right.** Product UIs don't need display/body pairing. A well-tuned sans carries headings, buttons, labels, body, data.

## Color

- State-rich semantic vocabulary: hover, focus, active, disabled, selected, loading, error, warning, success, info. Standardize these.
- Accent color used for primary actions, current selection, and state indicators only, not decoration.
- A second neutral layer for sidebars, toolbars, and panels (slightly cooler or warmer than the content surface).

## Components

- Skeleton states for loading, not spinners in the middle of content.
- Empty states that teach the interface, not "nothing here."
- Consistent affordances across the surface. Same button shape. Same form-control vocabulary. Same icon style.

## Motion

- Motion conveys state, not decoration. State change, feedback, loading, reveal: nothing else.
- No orchestrated page-load sequences. Product loads into a task; users don't want to watch it load.

## Source

Adapted from work by pbakaus ([pinned source](https://github.com/pbakaus/impeccable/tree/98b3a9d307d5e2477bac5fba66b557c8728bf3ad)). See [LICENSE](LICENSE). This local edition omits upstream automation.
