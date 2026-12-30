---
name: signs-of-ai-design
description: "Finance AI design guidance for identifying clusters of generic design choices. Use within the UI or UX design brief."
---

# signs-of-ai-design

Use the [platform rules](../interface-design/SKILL.md) first. Apply these criteria only where relevant.

## Color

- Do not default to an indigo or purple gradient (the Tailwind `indigo-500` / `violet-500` reflex). Pick a palette from the actual brand. If there is no brand, choose one committed accent and justify it, rather than a gradient of two adjacent hues.
- Avoid neon-on-near-black with colored glow shadows unless the product genuinely calls for a dark developer aesthetic.
- Use one dominant color with a real accent, not four muted colors at equal weight.

## Typography

- Do not crush letter spacing on display type or set body copy in a monospace font for "hacker" flavor.

## Components and surfaces

- Do not apply one large border radius (`rounded-2xl`) to every card, input, button, and image. Vary radius by element.
- Do not pair a hairline border with a wide diffuse shadow on the same card. Commit to one edge treatment.
- Do not put a decorative colored strip on the left border of ordinary cards. That treatment belongs to semantic alerts.
- Avoid frosted glassmorphism where there is no real layering problem to solve.

## Motion

- Avoid bounce and elastic easing. Keep transitions coherent across the interface instead of animating each element in isolation.

## The one rule

No single item above matters on its own. The AI look is the co-occurrence of many of these defaults at once with no deliberate choice anywhere. Ship a design where the important decisions were made on purpose, and it will not read as generated even if it happens to use a rounded card or a sans-serif font.

## Source

Adapted from work by febbhav ([pinned source](https://github.com/febbhav/signs-of-ai-design/tree/854b46f18dee5cc174d45cec8cd4f3142fe46984)). See [LICENSE](LICENSE). This adaptation is distributed under CC BY-SA 4.0. This local edition omits upstream automation.
