# Pactra UI design brief

## Product

Pactra is a control room where a human decides what AI agents may do. It should feel calm,
precise and trustworthy. Every screen answers three questions:

1. What needs me?
2. What happens if I approve?
3. Can I trust the record?

## Look

Reference: `docs/design/mockup/*.dc.html`. Use it for styling only; its data is fake.

### Colour

| Role | Dark theme |
|---|---|
| Background | `#09090b` |
| Surfaces | `#111113`, `#17171a` |
| Borders | `#1c1c1f`, `#27272a` |
| Brand gradient | violet `#a78bfa` → magenta `#c026fc` |
| Success | green `#39ff6a` |
| Warning | amber `#f59e0b` |
| Danger | red `#f87171` |

- Keep the light theme, with its own accessible values. No neon green text on white.
- Glow and gradient only on brand and primary actions. Data stays quiet.

### Type

Loaded with `next/font`:

- Bricolage Grotesque: headings and the wordmark
- Inter: UI text
- JetBrains Mono: IDs, hashes, payloads

### Wordmark

Text-only "PACTRA" in the brand gradient. No logo beside it.

## Rules

- **Real data only.** Read the gateway route before showing a field. If the API doesn't provide
  it, leave it out and say so.
- **Accessibility:** WCAG AA, full keyboard use, visible focus, respect
  `prefers-reduced-motion`, and never show status by colour alone.
- **States:** every view has loading (skeleton), empty, error and gateway-unreachable states.
- **Loader:** the branded full-screen loader is only for first load, sign in, sign out and page
  changes. Data fetches use skeletons.
- **No security behaviour changes:** payload-hash binding, origin check, sessions,
  type-to-confirm.
- **No new dependencies or gateway changes without asking.**
- **Existing tests keep passing.**

## Already in place (keep these)

- Every `app/api` route outside `/api/auth` checks the session itself (`requireSession`).
- Queue and History show an error with Retry, and a banner over stale rows. A failed load never
  shows an empty state.
- Optional rejection note on reject.
- Every run state and reason must read clearly, including `outcome_unknown` and `NOT_EXECUTED`.

## Known gap

The blocked-tools banner never shows: the approver catalog response has no `resourceAllowlist`.
