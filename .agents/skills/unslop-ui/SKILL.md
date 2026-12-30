---
name: unslop-ui
description: "Finance AI design guidance for reviewing existing dashboards, KPI labels and chart clutter. Use within the UI or UX design brief."
---

# unslop-ui

Use the [platform rules](../interface-design/SKILL.md) first. Apply these criteria only where relevant.

## Layout and behavior

- **U31. No clear focus.** Everything equally loud, or two filled buttons. **Fix:** one dominant element, what the screen exists to show or do, and one filled primary button per view. Other actions use the project's secondary style. If the code doesn't show it, make it a task.
- **U32. Weak grouping.** The same gap everywhere, or a control far from what it changes. **Fix:** small gaps inside a group, clearly larger ones between groups, and each control next to its target.
- **U34. Loading, empty and moving states.** Chained spinners and skeletons, an empty state that flashes before data arrives, a section with nothing for this user, content that shifts on load, hover or selection. **Fix:** one skeleton shaped like the final layout, the empty state only after loading, when no data matches. Reserve the space in every state, and keep selection visible.

## Charts and KPIs

Keep the chart type, the data and the series colors.
- **U12. Titles that name the chart.** "Bar chart of monthly revenue". **Fix:** "Monthly revenue", or nothing if a heading says it.
- **U14. Saying it twice.** A value on every point plus an axis, or a KPI with an arrow, a percentage and a sentence. **Fix:** one encoding per quantity. A KPI keeps its label, its figure and one line of context ("▲ 12% vs last month"). Percentages, remainders and bars derived from the same figure go.
- **U15. Scaffolding.** Frame box, dark or dense gridlines, thick axes, 3D, shadows, plot backgrounds. **Fix:** delete, or a light gray hairline for the few lines that must stay.
- **U23. Equal stat cards.** Identical cards, each with a big number. **Fix:** give the figure the screen exists for the most weight. If the code doesn't show which, leave the cards and make it a task.

## Source

Adapted from work by felipebasurto ([pinned source](https://github.com/felipebasurto/unslop-ui/tree/073666a5afcfdf64d9ad890cbc4ed2d7681a3594)). See [LICENSE](LICENSE). This local edition omits upstream automation.
