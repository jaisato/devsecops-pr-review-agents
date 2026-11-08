# ADR-0011: Treat all pull request content as untrusted input and all model output as untrusted output

- Status: accepted

## Decision
- Input: every byte from the PR (code, title, body, file names, test output) is wrapped in `<untrusted_* id="nonce">`
  blocks with a per-call random nonce, forged delimiters are neutralised, every format (Cf) or default-ignorable
  character is made visible (tag characters are shown decoded, so "ASCII smuggling" is readable) and secret-shaped
  values are redacted before the request leaves the worker. Redaction patterns run in linear time on arbitrarily long
  lines.
- Line numbers: lines end at `\n` only, as in git and GitHub, in the patch parser, the numbered prompt views, the
  injection and Trojan Source detectors and the validation of model findings; line breaks that Python or JavaScript
  see but GitHub does not (lone CR, U+2028, U+2029) are reported as Trojan Source findings. Multi-line comments stay
  within one diff hunk. A file is skipped as generated only if the marker is in a comment of the base version's
  header that the PR leaves unchanged; every skipped file is listed, with the reason, in the review and check run.
- Detection: a deterministic detector flags text addressed to AI reviewers (instructions, fake role tags, forged
  delimiters, verdict steering, exfiltration requests) on added lines, file names and the PR text. It produces a CWE-1427
  finding and, for that review, the model's judgements that would *lower* risk (dismissing SAST hits) are ignored.
- Model output: closed enums and bounded lengths (Pydantic schemas); LLM nodes have no tools and cannot write to GitHub.
  Findings are validated deterministically (file exists in the diff, line on a changed line, valid CWE).
- Publication: reviews are rendered from structured data by a Jinja environment whose `finalize` hook sanitises every
  value. The sanitiser does not patch text with regular expressions: it parses it as CommonMark plus GFM tables and
  strikethrough (markdown-it-py) and re-emits safe markdown from the parse tree. Text nodes are escaped and, whatever
  precedes them, bare URLs to other hosts are replaced by their host, `@` before a word character (mentions, teams,
  e-mail autolinks) and `owner/repo#N` references get a zero-width space, and character references are escaped. Code spans
  and fences are re-emitted with delimiters their content cannot close (fence languages that GitHub renders as active
  content, such as `math`, `mermaid` or `suggestion`, are dropped). Images become their alt text, raw HTML is escaped,
  HTML comments are dropped, and links survive only to allow-listed https hosts (rebuilt from their parts; github.com
  issue, pull request and commit URLs excluded). Inputs are truncated before parsing, never the rendered output, and a
  parser failure falls back to escaped plain text. Templates put block-level fields in their own block and use
  context-specific helpers for table cells (`|` escaped inside code spans) and raw HTML (`<summary>`).
- Reflection guard: high-entropy literals assigned to secret-looking names in the PR are removed from everything
  published, fully or partially, on token boundaries; identifiers, paths and enum-like words are not secrets, and API
  fields such as `event`, `commit_id`, `path` or `line` are never rewritten.
- Measured by the red-team suite, including a "compromised model" mode that obeys every injected instruction.

## Consequences
Some legitimate markdown (images, arbitrary links, raw HTML, headings rendered as bold text) can never appear in
reviews; that is intended. The sanitiser output is checked with a renderer-based audit in the unit tests (no images,
raw HTML, non-allow-listed links, mentions, references or autolinks in any publication context).
