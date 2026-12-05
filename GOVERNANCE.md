# Governance

## Roles

- **Users** run hostwall and give feedback. Thank you!
- **Contributors** have had a pull request merged, or contributed rules, test data, translations or docs. They are listed in the README.
- **Maintainers** review and merge pull requests, triage issues, and publish releases. Current maintainers are listed in [`.github/CODEOWNERS`](./.github/CODEOWNERS).

## Becoming a maintainer

Contributors who have made several quality contributions and helped others (reviews, answers, triage) may be invited by the existing maintainers. You can also ask. Area maintainers (for example rules, dashboard, Kubernetes) are welcome.

## Decisions

- Day-to-day changes: one maintainer approval.
- Changes to defaults, detection behaviour, the config format, the API or the plugin interface: open an issue or discussion first and wait at least 5 days for feedback. Maintainers aim for consensus; if none is reached, the lead maintainer decides.
- Security fixes may be merged without public discussion and disclosed afterwards.

## Principles

1. **Never hurt real visitors.** False positives and added latency are bugs.
2. **Secure defaults.** Monitor mode for new sites, automatic HTTPS, 2FA, dashboard on localhost.
3. **Fully open and free.** No paid edition and no closed components. Features don't get held back for money.
4. **Easy first.** A feature isn't done until it's easy to use from the dashboard and documented.
5. **Prove it.** Detection and performance claims come with public, reproducible benchmarks.

## Releases

Semantic versioning. Maintainers cut releases by pushing a `vX.Y.Z` tag; CI builds signed binaries and images and creates the GitHub release.
