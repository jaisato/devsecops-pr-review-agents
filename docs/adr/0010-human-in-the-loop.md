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

GitHub keeps a "changes requested" review blocking until it is dismissed, whatever is reviewed afterwards. A published
review of the current head therefore dismisses this app's earlier blocking reviews of the pull request
(`review_dismissed` in the audit log), but only when it reports no finding at all and its results are complete.
Any finding keeps them, whatever its severity: what backed the earlier review may still be there in a weaker form.
Results are not complete after non-fatal errors, coverage gaps, suspected prompt injection, a generated test that
could not be run to a conclusion, or static analysis only because the LLM budget ran out. In those cases the earlier
reviews stay, the new review says why, and a maintainer can dismiss them. Reviews by people or by other apps are
never touched.

## Consequences
Critical verdicts are never published automatically; the bot never approves pull requests. It withdraws only its own
change requests, and only on the strength of a complete review of the current head that found nothing.
