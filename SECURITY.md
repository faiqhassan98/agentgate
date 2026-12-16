# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Email **faiqhassan670@gmail.com** with:

- A description of the vulnerability and its impact
- Steps to reproduce or a proof-of-concept
- The affected version(s)

You will receive an acknowledgement within 48 hours and a resolution timeline within 7 days.

## Security Design

See [docs/threat-model.md](docs/threat-model.md) for the full threat model and security invariants.

Key invariants (non-negotiable):

- `actor_id` and `approved_by` are read **only** from the authenticated identity, never from the request body.
- Every audit-log append happens **inside the same database transaction** as the state change it records.
- All state transitions are validated by the pure state machine (`src/state-machine/machine.ts`) before any I/O.
- Payload fields are encrypted at rest with AES-256-GCM. HMAC keys are rotatable.
- Tokens are stored as HMAC-SHA-256 digests; a constant-time comparison guards lookup.
- Production secrets that still match their `.env.example` placeholder values cause the process to refuse to start.
