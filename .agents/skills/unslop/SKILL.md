---
name: unslop
description: "Finance AI design guidance for spacing, palette, typography and chart hierarchy. Use within the UI or UX design brief."
---

# unslop

Use the [platform rules](../interface-design/SKILL.md) first. Apply these criteria only where relevant.

## Spacing

- Same thing, same size. All rows in a list share one height and one gap, all cards in a row share one padding.
- Space shows grouping. Space inside a group is smaller than space between groups, so a list reads as one block and sections read as separate ones.
- Things line up. Icons sit in one column, labels start on one line, numbers align right in one column. Nothing is nudged off the line with a stray translate or odd margin.

## Color

- Three text roles, primary, secondary and muted. Not ten slightly different lavenders.
- Accent with text on it reaches 4.5 to 1 contrast. If it does not, darken it or put dark text on it. Accent used as text or ink on a light surface needs the same contrast, so use a darker shade of it there.
- Semantic colors only carry meaning, like green for a good change and red for an error, and they are toned down to sit inside the palette.
- Borders are quiet hairlines, the text color of the ramp at 6 to 10% opacity.
- On dark themes depth comes from surface steps and hairlines, not from shadows. A window or object floating over an image may keep a soft neutral shadow. On light themes shadows are neutral, soft and small.

## Icons

- Drop icons that add nothing, like an emoji in every card title or before every section label. Categories that need color get a small status dot.

## Copy

- A change says what it compares to, like `+12% vs last month` or `3 fewer vs last month`.
- No hype words like supercharge, seamless, unlock, magic, revolutionize or game-changing, and no `AI-powered` on everything.

## Type

- A few sizes from a scale and two weights, 400 and 500, with 600 at most for rare emphasis. No 700 to 900 headings, no gradient text.
- Hierarchy comes from size and color, not from weight.
- Small text never gets negative letter spacing. Readability on small text means bigger, a bit bolder or slightly looser. Tight tracking is only for large display text.

## Details

- Charts have a hierarchy, like text. One main chart is clearly the biggest thing on the screen, drawn with care, like smooth lines or a mirrored comparison. Anything else that shows data is smaller and different in kind, like a ranked list with thin bars or a short table, never a second chart of the same size.
- One accent per chart. The thing that matters, like the current month, the line you are tracking or the plan that grew, gets the accent, and everything else sits in neutral steps of the ramp. Several hues only when the chart really has to tell series apart, and even then one leads and the rest are quiet.
- Hover and focus states exist and stay inside the palette. A visible focus ring for keyboard users.

## Source

Adapted from work by heydamir ([pinned source](https://github.com/heydamir/unslop/tree/86c7e48a902b3ebab404a79489efdf16ae068773)). See [LICENSE](LICENSE). Adapted under CC BY 4.0. This local edition omits upstream automation.
