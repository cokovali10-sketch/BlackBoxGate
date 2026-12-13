# Launch checklist (manual steps — accounts required)

The code, CI, demo script and article are ready. These steps need your
accounts and ~30 minutes total.

## 1. Hacker News (highest leverage for this topic)

- [ ] Post the article text (`docs/ARTICLE.md`) as a **text submission**,
      or as a link to the repo with the article as the first comment
- [ ] Title (≤80 chars): `BlackBoxGate: flight recorder + trust gateway for AI agents`
- [ ] Best window: Tue–Thu, 8–10am US Eastern
- [ ] First comment under the post: the two practitioner questions from the
      article end + "happy to answer questions on the trajectory rules"
- [ ] Stay near the thread for the first 2 hours; answer with measurements,
      admit the smoke-benchmark scope before anyone calls it out

## 2. dev.to

- [ ] New article: paste `docs/ARTICLE.md`, title =
      `Your AI agent has your credentials. One poisoned log line is all an attacker needs`
- [ ] Tags: `security`, `ai`, `opensource`, `mcp` (adjust to dev.to equivalents)
- [ ] Cover: terminal screenshot from `docs/DEMO.md` section 1 (no secrets involved)
- [ ] Canonical URL → GitHub repo README/demos are fine to cross-post later

## 3. X / LinkedIn (one post each, link the repo)

Short version:

> I built BlackBoxGate: a trust gateway + flight recorder that sits between
> your AI agent and its tools (MCP). Capability tokens instead of master
> keys, canary credentials, tool pinning, hash-chained audit log.
> 61/61 prompt-injection scenarios blocked in our public suite, 0% false
> positives. MIT, Python + Go. https://github.com/cokovali10-sketch/BlackBoxGate

## 4. Product Hunt (optional, later)

- [ ] Only after the HN/dev.to feedback round — gather the objections first,
      fix the top one, then list with the fix as a headline feature

## 5. After any launch traffic

- [ ] Pin the repo on the GitHub profile (`cokovali10-sketch`) for a week
- [ ] Watch issues: label `attack-scenario-request` for new scenarios
      people propose — each accepted scenario becomes a bench case
- [ ] Update README numbers only via `python -m blackboxgate bench` output

## 6. PyPI (needs your account — manual)

- [ ] Create/verify account at pypi.org, enable 2FA, create an API token
      scoped to this project (or use trusted publishing from GitHub Actions later)
- [ ] `pip install build twine`
- [ ] `python -m build` → `dist/` (wheel + sdist from the existing pyproject)
- [ ] `twine check dist/*`
- [ ] `TWINE_PASSWORD=<token> twine upload dist/*` (username `__token__`)
- [ ] Verify from a clean env: `pipx run blackboxgate bench` or
      `pip install blackboxgate && blackboxgate wrap -- <your server>`
- [ ] Add the PyPI badge to README once live
