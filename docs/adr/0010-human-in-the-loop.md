# ADR-0010: Human approval before publishing critical findings or "request changes" (EU AI Act Art. 14)

- Status: accepted

## Decision
When the gate proposes a critical finding or a REQUEST_CHANGES review - this is not configurable per repository - the
graph sets the Check Run to
`action_required` with three buttons (Publish, Publish as comment, Discard) and pauses with `interrupt()`.
Maintainers can also comment `/ai-review approve|comment-only|downgrade|discard`. Approvals are accepted only from users
with write/maintain/admin permission (never `ghost` or bots), are audited, and resume the exact interrupt id stored for
that run; stale or replayed answers are rejected before resuming. Before publishing, the head SHA is re-checked
(newer commits supersede the review) and kill switches are honoured; it is checked again right after publishing and a
blocking review that raced with a new push is dismissed.

## Consequences
Critical verdicts are never published automatically; the bot never approves pull requests.
