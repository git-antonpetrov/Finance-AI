---
name: deslop-ui
description: "Finance AI design guidance for simplifying forms, repeated text and control states. Use within the UI or UX design brief."
---

# deslop-ui

Use the [platform rules](../interface-design/SKILL.md) first. Apply these criteria only where relevant.

## Text

- Use words customers understand, with one term per concept on every surface. Don't leak codebase details or tech jargon into the UI unless the tech jargon is important to the product.
- Show each fact once per page.
- Write plain, literal copy. No slogans, cute headings, or "X, not Y" phrasing.
- Buttons name the exact action ("Create X", not "Submit").
- Don't use decorative or unusual characters such as `¶` or `§` in headings or lists.

## Less UI

- Use the fewest borders possible, and never nest them.
- Use a badge only for an exception the user must notice, never for the default case or plain metadata.
- Use color only for meaning. Build hierarchy with type size and weight first.
- An empty state says what the user will get from the feature.

## Layout

- Use the proximity principle in all designs: related items sit close together, and larger gaps between groups give the page visual breaks.
- Put each control next to the thing it changes.
- Pick one alignment per section.
- Align items exactly, and give sibling controls the same size.
- Size table columns to their content and give the leftover width to one column. Don't spread cells so far apart that a row's action sits far from the value it changes.
- No layout shift: reserve space for loading, hover, and selected states, and never change font weight on selection.

## Behavior

- Show a summary first, and cap long lists with "Show more".
- Use one skeleton that matches the final layout. Never chain skeletons or flash an empty state while loading.
- Never nest modals. Find or propose a different mechanism.

## Consistency

- Reuse the existing component, and apply each change to all sibling pages.

## Source

Adapted from work by gwevans ([pinned source](https://github.com/gwevans/skills/tree/2eed0ee47cc1e4589e5b97510f3ddd85b7001b61)). See [LICENSE](LICENSE). This local edition omits upstream automation.
