# Launch plan

HostWall launches four times, once per phase. The **soft launch** comes first, with a small, friendly audience, to find problems before the big launch.

| Launch | When | Version | Audience | Goal |
| --- | --- | --- | --- | --- |
| **Soft launch** | end of Phase 1 (~month 3) | v0.1 | r/selfhosted, homelab users, early testers | 300–500 stars, 20+ real installs, first feedback |
| **Big launch** | end of Phase 2 (~month 6) | v0.2 | Hacker News, Product Hunt, Reddit, dev.to | 1,000–3,000 stars, first contributors and sponsors |
| **Benchmark launch** | end of Phase 3 (~month 9) | v0.3 | security community, developers | 5,000+ stars, credibility on detection |
| **v1.0 launch** | end of Phase 4 (~month 12) | v1.0 | businesses, hosting providers | 10,000+ stars, company sponsors |

Star counts are ambitious targets, not predictions.

---

## Soft launch (end of Phase 1)

### Ready before launch

**Product**
- [ ] v0.1 tagged; signed binaries for Linux (x86, ARM), Windows, macOS; Docker image on GHCR
- [ ] Install script works on Ubuntu, Debian, Fedora, Raspberry Pi OS; tested from a clean VPS
- [x] First sign-in, Overview, Sites, Attacks pages work end to end
- [ ] Protects a default WordPress, Nextcloud and a static site in monitor mode with zero false positives
- [ ] `hostwall upgrade` tested from a pre-release to v0.1

**Repository**
- [ ] `hostwall` GitHub org created; repo public; Discussions on; labels and 10+ good first issues
- [ ] README with a 30-second demo animation (install → first sign-in → blocked attack) and screenshots
- [ ] CHANGELOG entry, SECURITY policy with private reporting enabled
- [ ] GitHub Sponsors button working

**Website**
- [ ] www.hostwall.io: one landing page (pitch, demo animation, install command, comparison table, GitHub link)
- [ ] Docs: quickstart, install methods, config reference, FAQ, "running behind Cloudflare"
- [ ] Email signup for release news

**Community**
- [ ] Discord server or GitHub Discussions categories set up (Q&A, Ideas, Show and tell)
- [ ] 5–10 early testers recruited privately (friends, Magento/WordPress contacts) who have installed it

### Launch day
1. Publish the release and changelog.
2. Post to **r/selfhosted** as "I built …" with the demo animation, honest status (early, monitor mode recommended), and what's next. Ask for feedback, not stars.
3. Share on X / LinkedIn / Mastodon; post in your existing project communities (ai-bot-guard and cloud-ip-ranges READMEs link to HostWall).
4. Stay online for the day and **reply to every comment** within an hour.

### First two weeks after
- Fix the top reported problems; release v0.1.1, v0.1.2 quickly. Visible fixes earn trust.
- Turn every question into a docs FAQ entry.
- Submit to **awesome-selfhosted**, **awesome-go**, **awesome-security** (once their criteria are met, e.g. a release history).
- Write "What I learned from launching HostWall" as a short post; it brings a second wave.
- Collect testimonials and real-world setups for the big launch.

### Measure
| Metric | Soft-launch target |
| --- | --- |
| GitHub stars | 300–500 |
| Installs (opt-in anonymous ping, off by default, or Docker pulls) | 100+ |
| Issues / discussions opened | 30+ |
| External pull requests | 3+ |
| Newsletter signups | 100+ |

---

## Big launch (end of Phase 2)

- **Show HN** on a weekday morning US time: "Show HN: HostWall – open-source WAF in one binary, everything free".
- **Product Hunt** the same week, with polished screenshots and a 60-second video.
- Reddit: r/selfhosted (update post), r/homelab, r/sysadmin, r/netsec (only with technical content), r/webdev.
- dev.to and Medium article: "How we built a WAF that installs in 2 minutes".
- Comparison pages on www.hostwall.io: HostWall vs SafeLine, vs BunkerWeb, vs Cloudflare.
- Reach out to homelab YouTube creators with a ready-made demo setup.
- Apply for hosting-provider credits and one-click images.

## Benchmark launch (end of Phase 3)

- Publish the open benchmark: "We tested 5 open-source WAFs against N attacks and M clean requests". Include all scripts so anyone can rerun and challenge the results.
- Be fair: report where HostWall loses. Credibility is the goal.
- Submit grant applications (NLnet / NGI Zero, Sovereign Tech Agency, OpenSSF Alpha-Omega) with the benchmark as evidence.

## v1.0 launch (end of Phase 4)

- Security audit report published.
- Launch posts, conference talk submissions (OWASP chapters, FOSDEM, KubeCon), OWASP project application.
- Listings on G2, Capterra, AlternativeTo, SourceForge; ask business users for reviews.

---

## Growing stars, contributors and sponsors

### Stars
- The README is the landing page: one-line pitch, demo animation, one-command install, comparison table.
- Release every 2 weeks with a short changelog post; visible progress brings stars.
- Benchmark and "how we built it" posts get shared widely.
- **Never buy stars.** GitHub detects it, and it destroys trust in a security product.

### Contributors
- One-command dev setup (`make check`), so a newcomer is running tests in 5 minutes.
- Easy entry points: rule packs, benchmark data, translations, docs, install guides.
- Always 10+ open "good first issue" and "help wanted" issues.
- Review pull requests within 48 hours; thank contributors by name in release notes; all-contributors list in the README.
- Hacktoberfest every October.
- A clear path from contributor to maintainer ([GOVERNANCE.md](../GOVERNANCE.md)).

### Sponsors and funding
| Source | Action |
| --- | --- |
| GitHub Sponsors | Tiers: $5, $25, $100, $500 per month; logos on README and www.hostwall.io for company tiers |
| Open Collective | Transparent spending; companies prefer invoices |
| Hosting companies | Credits or sponsorship in exchange for one-click images |
| Grants | NLnet / NGI Zero, Sovereign Tech Agency, OpenSSF Alpha-Omega, GitHub Secure Open Source Fund |
| Security audit | OSTIF or OpenSSF can fund audits for open-source projects |
| OWASP | Becoming an OWASP project adds credibility |

Sponsor recognition stays ethical: logos in the README, on the website and on the dashboard's About page. Never ads or limits in the product.
