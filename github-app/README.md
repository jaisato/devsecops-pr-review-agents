# GitHub App registration

The app is created from `manifest.json` with the [manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest),
which makes the configuration reproducible (create one app for `dev` and one for `prod`).

## Least-privilege permissions

| Permission | Access | Why |
|---|---|---|
| Contents | read | Fetch changed files, the base-branch config and the repository tarball for the sandbox |
| Metadata | read | Mandatory; also used to check a commenter's permission before accepting approvals |
| Pull requests | write | List changed files, publish the review (inline comments, suggestions) and dismiss the app's own change requests once a later review no longer makes them |
| Checks | write | Report progress, annotations and the human-approval buttons (`requested_action`) |
| Issues | read | Required by GitHub to receive `issue_comment` events (`/ai-review` commands) |

The app never requests write access to code, never pushes commits and never approves pull requests.
If the base branch restricts who can dismiss pull request reviews, add the app to that list. Otherwise its obsolete
change requests have to be dismissed by hand, and the Check Run says so.
`installation` events are always delivered to GitHub Apps and do not need to be listed.

## Steps

1. Replace `REPLACE_WITH_PUBLIC_BASE_URL` with the public URL of the API (for example `https://review.example.eu`).
   `url` is the App's homepage, linked from its public GitHub page: it must point to a page that everyone can open
   before the App is made public. The default is the dashboard; the repository works only once it is public.
2. Open `https://github.com/settings/apps/new?state=<random>` (or the organisation equivalent) and submit the manifest
   with a small HTML form, or use `scripts/create_github_app.py` which serves that form locally and exchanges the code
   for the credentials (`POST /app-manifests/{code}/conversions`).
3. Store the returned `id`, `slug`, `webhook_secret` and `pem` as `PRREVIEW_GITHUB_APP_ID`, `PRREVIEW_GITHUB_APP_SLUG`,
   `PRREVIEW_GITHUB_WEBHOOK_SECRET` and `PRREVIEW_GITHUB_PRIVATE_KEY` in the secret store (Coolify environment variables).
4. Installations are deny-by-default: allow-list them with `prreview allowlist <account> --quota 20` or through
   `PRREVIEW_BOOTSTRAP_ALLOWLIST` (see `docs/runbooks/allowlist.md`).
