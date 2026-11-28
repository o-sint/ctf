# OSINT CTF (GitHub Pages + Cloudflare Worker + D1)

Static frontend on GitHub Pages, all logic in one Cloudflare Worker backed by D1 (SQLite).
No accounts, no third-party DB. Answers are graded server-side and never shipped to players.

```
index.html, index.js   player page (leaderboard, chart, challenges)   [GitHub Pages root]
admin.html, admin.js   admin page (event, join code, challenges, icons, players, export, token)
CNAME                  ctf.mishaal.us
worker.js              API, grading, admin (Cloudflare Worker)
schema.sql             D1 tables
wrangler.toml          Worker + D1 + route
```
Challenge files (with answers) are **not** kept in this repo. GitHub Pages publishes every file here, so a committed answer file can be downloaded from the event site. `.gitignore` blocks `*challenges*.json`.

## Architecture
- **Identity:** client UUID in `localStorage` is the real identity; username is a mutable label. Clear site data => lose your seat (by design).
- **Answers:** stored as editable plaintext on the challenge row (one accepted answer per line), returned only by `GET /api/admin/challenges` behind the bearer token. Grading is server-side, so players never receive answers. See **Answer exposure** below.
- **Scoring:** flat step -- the first solver gets `initial`; each later solver gets the previous solver's points minus `decay`, never below `minimum`. Points are fixed at solve time and never drop for earlier solvers.
- **Gate:** before `start`, `/challenges` is empty and `/submit` refused. After `end`, players who joined before the end can still submit for practice (0 points), read hints for free, and use Reveal to see the `solution` text. Anyone who joins after the end only sees titles.
- **Anti-brute:** per-user `attempts_max` (default 10) + `holdoff_ms` cooldown after each wrong answer, per challenge. Players can't remove themselves while the event is live, because removal resets their attempt counters (an admin still can). Add Cloudflare rate-limiting on top (below).

## Answer exposure (read this)
Answers are plaintext in D1, so **the answer key is exactly as secret as your admin token.** Anyone with the token -- or who can read it from a machine where you've opened `admin.html` (it's in `sessionStorage` until the tab closes or you press Lock) -- can call `GET /api/admin/challenges` and read all answers. Players hitting the site/devtools/network still see nothing; only the admin endpoint exposes them. Practices: use a strong token, rotate it after class, and never open admin on machines students use. (Hashing would have kept a leaked token from revealing answers; you chose editable plaintext, which trades that wall for in-place editing.)

## Deploy -- Cloudflare
```bash
npm i -g wrangler && wrangler login
wrangler d1 create osint_ctf          # copy database_id into wrangler.toml
wrangler d1 execute osint_ctf --file=./schema.sql --remote
wrangler secret put BOOTSTRAP_KEY     # random string; admin-token recovery (openssl rand -hex 32)
# edit wrangler.toml: set routes pattern + zone_name to your subdomain
wrangler deploy
```
(No `ANSWER_PEPPER` -- answers aren't hashed anymore.)

## Deploy -- GitHub Pages
1. Repo Settings -> Pages -> Source: **Deploy from a branch**, branch `main`, folder **/ (root)**.
2. `CNAME` holds your subdomain.
3. Cloudflare DNS: proxied (orange-cloud) `CNAME ctf -> o-sint.github.io`. The Worker route `ctf.mishaal.us/api/*` intercepts the API; everything else falls through to Pages. No CORS.

> CORS is off (same origin). If you ever call the API from another origin, set the `ALLOWED_ORIGIN` var in `wrangler.toml` to that origin.

## First run
1. Open `admin.html`. Under the gate, enter `BOOTSTRAP_KEY` + a new admin token (>=20 chars; use Generate) -> **Set token via bootstrap**, then unlock with it.
2. **Bulk load challenges** -> pick your challenges JSON (schema below; keep it outside this repo) -> Upload.
3. **Event** -> name + start/end -> Save.

## Admin ops
- **Start/stop:** adjust start/end in the Event panel.
- **Edit answers:** load a challenge (edit), answers show one per line, change and Save.
- **Export:** Export panel -> Leaderboard CSV (rank, name, score, solves, last solve) or Full JSON (adds every solve + timestamps).
- **Reset scoreboard:** Danger zone (keeps challenges + event).
- **Rename/remove player, rotate token:** as labelled. Lost token -> re-set via bootstrap key on the gate.

## Cloudflare dashboard (not in code)
- **Access** (Zero Trust, free): protect `/admin.html` and `/api/admin/*` with your email.
- **WAF rate limits, coarse only** (a class shares one NAT IP): `/api/*` > 300 req/10 s/IP; `/api/admin/*` > 20 req/10 s/IP. Per-player limits are `attempts_max` + `holdoff_ms`, enforced atomically in the Worker.
- **Transform Rule** (response headers): `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`. Enable HSTS under SSL/TLS -> Edge Certificates.
- The page CSP (`script-src 'self'`, `connect-src 'self'`, `default-src 'none'`) ships in a `<meta>` tag; `style-src` keeps `'unsafe-inline'`.
- Optional: `[observability] enabled = true` in `wrangler.toml` to keep the Worker's JSON audit logs.

**Deploy order does not matter:** old and new Worker/page combinations were tested both ways. No schema change.

## Threat model
No auth, but no forged solves (grading is server-side). A determined student can multi-account via fresh UUIDs -- acceptable for a class, but it multiplies guesses (`MAX_USERS` x `attempts_max` per challenge), so avoid short numeric answers. Anyone with the join code can also script sign-ups to fill all `MAX_USERS` seats; a class behind one NAT IP makes per-IP limits weak here, so don't publish the code before class. Attempt caps + cooldown + rate limiting bound guessing of low-entropy answers. Classroom trainer, not a hardened public CTF.

## Challenge JSON schema
```json
{
  "id": "p3-02",
  "category": "GEO",
  "title": "What does it say",
  "prompt": "question text; include any target URL",
  "initial": 150, "minimum": 75, "decay": 5,
  "attempts_max": 10, "holdoff_ms": 30000,
  "hint": "optional", "hint_cost": 30,
  "answers": ["accepted", "variants"],
  "solution": "shown after the event ends"
}
```
Matching normalization: NFKC -> trim -> lowercase -> collapse whitespace -> strip `flag{...}` -> drop trailing dots/spaces. Add variants (e.g. a trailing `?`) to `answers` as needed. Answers that rely on live third-party sites rot; spot-check them before each class.
