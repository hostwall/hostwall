# Getting support

HostWall is a community project. Here's where to go.

| You want to… | Go to |
| --- | --- |
| Ask how to do something | [GitHub Discussions → Q&A](https://github.com/hostwall/hostwall/discussions/categories/q-a) |
| Share an idea | [GitHub Discussions → Ideas](https://github.com/hostwall/hostwall/discussions/categories/ideas) |
| Show your setup | [GitHub Discussions → Show and tell](https://github.com/hostwall/hostwall/discussions/categories/show-and-tell) |
| Report a bug | [Open an issue](https://github.com/hostwall/hostwall/issues/new/choose) |
| Report a false positive or missed attack | [False positive issue](https://github.com/hostwall/hostwall/issues/new?template=false-positive.yml) |
| Report a security problem | [Private security report](https://github.com/hostwall/hostwall/security/advisories/new). Never in a public issue. |
| Add or fix a bot | [Open an issue](https://github.com/hostwall/hostwall/issues/new/choose) |

## Before you ask

1. Check [Troubleshooting](./troubleshooting.md) and the [FAQ](./faq.md).
2. Look at the log: `sudo journalctl -u hostwall -n 100 --no-pager`.
3. Search [Discussions](https://github.com/hostwall/hostwall/discussions) and [issues](https://github.com/hostwall/hostwall/issues) for the same problem.

## What to include

- The output of `hostwall version`.
- How you installed HostWall (install script, Docker, manual, from source) and your OS.
- What you did, what you expected, and what happened instead.
- The relevant log lines and the relevant part of your config.

Remove passwords, the contents of `initial-admin.txt`, cookies, tokens and private domains first.

## Response times

Maintainers are volunteers and answer as time allows. [Sponsoring](https://github.com/sponsors/ckgiri) helps keep HostWall free and maintained.
