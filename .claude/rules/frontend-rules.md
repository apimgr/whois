# Frontend Rules (PART 16)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Ship a server page that contradicts IDEA.md.
- Render unescaped untrusted content.

## CRITICAL - ALWAYS DO
- Keep all server-rendered pages complete, accessible, localized, and responsive.
- Keep page metadata, navigation, and behavior aligned with shipped routes.
- Use the four permitted viewport breakpoints: 640, 768, 1024, and 1280 px; build core forms and navigation to work without JavaScript.
- Translate legal page bodies as well as their headings and controls.
- Keep the shared header on one non-wrapping row at every width; the mobile menu control stays in the navigation zone, while its checkbox, drawer and scrim stay outside the header.
- Use only classes listed in the AI.md component catalog, and use the cataloged primary/secondary button variants in the cookie banner.
- Keep HTML language and direction tied to the resolved request locale; never hardcode English document metadata.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What defines page behavior? | IDEA.md plus AI.md requirements | PART 16 |
| Are server pages in scope? | Yes | PART 16 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Server page | HTML rendered by the application |
| A11Y | Accessibility requirements |

## QUICK REFERENCE
Review every page route, template, static asset, translation, and integration behavior. Keep install instructions and the event-triggered install action only on Help; consent and update notices share one bottom banner dock. Verify every new visible string in every embedded locale.


AI.md sync: refreshed 2026-12-22; AI.md remains normative for complete requirements.

---
For complete details, see AI.md PART 16
