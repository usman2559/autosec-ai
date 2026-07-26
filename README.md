# AutoSec AI
**Developed by Hadi_X_Hacker | Powered by AutoSec AI Core**

Autonomous vulnerability scanning (SAST via Semgrep + SCA via Trivy), AI-assisted
patch proposals, and an Enterprise FAIR-based financial risk score — served
behind a cyberpunk command console with **real multi-user accounts**.

## v2 — this is now a real multi-tenant app, not a single-player demo

- **Real accounts:** signup/login, PBKDF2-hashed passwords, signed httpOnly
  session cookies (`core/auth.py`) — every visitor gets their own account.
- **Real database:** SQLite (`autosec.db`), every scan and finding is scoped
  to `user_id` — verified with an isolation test (User A cannot read User
  B's findings, checked at the database layer, not just hidden in the UI).
- **Real AI patching:** the dashboard's "AI PATCH" button calls a live
  endpoint that runs `core/patcher.py` against Claude and stores the diff.
- **Real billing:** Stripe Checkout + webhook (`core/billing.py`) — upgrades
  a user's tier only after a signature-verified webhook confirms payment,
  never from a client-side claim.

## What "real" does NOT mean here — read this before telling people to use it

I built and unit-tested the **code**. I did not, and cannot, do the
following for you — these require your own accounts/infrastructure:
- Deploy it to a live public URL (needs your hosting account)
- Create the Stripe product/keys (needs your Stripe account)
- Provision an Anthropic API key (needs your Anthropic account, costs money per use)
- Handle real customer support, uptime monitoring, backups, GDPR/ToS/Privacy
  Policy paperwork if you're actually charging strangers money

Once you deploy this yourself (steps below), it will genuinely work for
multiple real users signing up independently. Getting people to trust it
enough to pay, and running it reliably 24/7, is the actual "building a
company" part — no code can do that for you.

## What was actually verified in this build

Being upfront about what "tested" means here: I don't have live internet
access in the environment that generated this code, so I could not run a
live `semgrep scan` against a real repo, hit the Anthropic API, or deploy to
a live URL for you. What I *did* verify locally before handing this to you:

- ✅ Every Python file compiles cleanly (`python -m py_compile`).
- ✅ `enterprise/risk_engine.py` runs end-to-end on synthetic findings and
  produces correct FAIR-structured output (tested: `$6,541,200` total risk
  across 2 synthetic findings, split correctly by GDPR/PCI-DSS).
- ✅ `core/patcher.py`'s prompt-injection sanitizer correctly neutralizes an
  "ignore previous instructions" payload embedded in scanned source code.
- ⚠️ Not verified here: a real Semgrep/Trivy scan (needs those binaries +
  network), a real Claude API patch call (needs `ANTHROPIC_API_KEY`), and a
  live deployment (needs your accounts). Steps below get you there in
  under 15 minutes.

## Folder structure

```
autosec-ai/
├── core/                  # FREE tier
│   ├── branding.py        # credit line + tamper-evidence fingerprint
│   ├── scanner.py         # Semgrep + Trivy runner & normalizer
│   └── patcher.py         # LLM patch proposal engine
├── enterprise/            # PAID tier
│   └── risk_engine.py     # FAIR-based financial risk scoring
├── web/
│   ├── app.py              # FastAPI backend
│   └── templates/dashboard.html  # cyberpunk UI
├── requirements.txt
├── Dockerfile
└── LICENSE.md
```

## Setup

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# edit .env: at minimum, set AUTOSEC_SESSION_SECRET
#   generate one with: openssl rand -hex 32
```

Trivy is a Go binary, not pip-installable:
```bash
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
```

Run it:
```bash
uvicorn web.app:app --reload
# open http://localhost:8000 — you'll be prompted to sign up
```

First run auto-creates `autosec.db` (SQLite) with the users/scans/findings
tables. Sign up with a real email+password on the login screen — every
account is fully separate; two different browsers/people signing up will
each only ever see their own scans.

### Enabling each optional feature

| Feature | Env var(s) needed | Without it |
|---|---|---|
| AI patch button | `ANTHROPIC_API_KEY` | Button returns a clear "not configured" error, doesn't crash |
| Stripe upgrades | `STRIPE_SECRET_KEY`, `STRIPE_PRICE_ID`, `STRIPE_WEBHOOK_SECRET` | Upgrade button returns a clear "not configured" error |
| Real SAST scan | `semgrep` installed (`pip install semgrep`) | Scanner just logs a warning and returns 0 SAST findings |
| Real SCA scan | `trivy` binary on PATH | Scanner just logs a warning and returns 0 SCA findings |

### Setting up real Stripe billing (5-10 min)

1. Create a free account: https://dashboard.stripe.com/register
2. Products → Add product → e.g. "AutoSec AI Enterprise", $49/month recurring.
   Copy the **Price ID** (`price_...`).
3. Developers → API keys → copy your **test** Secret key (`sk_test_...`).
4. Developers → Webhooks → Add endpoint → URL = `https://your-domain.com/api/billing/webhook`,
   events = `checkout.session.completed`, `customer.subscription.deleted`.
   Copy the **Signing secret** (`whsec_...`).
5. Put all three into `.env` (or your host's env var settings).
6. Test with Stripe's test card `4242 4242 4242 4242`, any future expiry, any CVC.
7. Only switch `sk_test_...` → `sk_live_...` once you've verified the whole
   flow works in test mode.

## Free deployment options (pick one)

**Option A — Render.com (free web service tier)**
1. Push this folder to a GitHub repo.
2. In Render: New → Web Service → connect the repo.
3. Environment: Docker (it will detect the `Dockerfile`).
4. Add env var `ANTHROPIC_API_KEY` if you want AI patching live.
5. Deploy — Render's free tier sleeps after inactivity but costs $0.

**Option B — Fly.io (free allowance)**
```bash
flyctl launch    # detects the Dockerfile automatically
flyctl secrets set ANTHROPIC_API_KEY=sk-ant-...
flyctl deploy
```

**Option C — Railway.app**
Connect the GitHub repo, Railway auto-detects the Dockerfile, add the same
env var in the dashboard, deploy.

All three have a genuinely free tier suitable for a demo/MVP; none of them
are "unlimited forever free" for a production SaaS with real traffic — budget
for a paid tier once you have paying customers.

⚠️ **SQLite + free hosting tiers = data loss risk.** Render/Railway/Fly's
free/hobby tiers often use an ephemeral filesystem — `autosec.db` can be
wiped on every redeploy or restart. Fine for testing signup/login/scan
flows. Before you let real paying users store real data, either (a) mount
a persistent volume for `autosec.db` (most of these hosts support this on
paid plans), or (b) migrate to a managed Postgres (Render/Railway both offer
a free Postgres tier) — the SQL in `core/database.py` is close enough to
standard SQL that porting it is a small, mechanical change.

## Honest gaps you should still close before selling this

**Now real (as of v2):** signup/login/sessions, per-user database isolation,
Stripe checkout + webhook-verified upgrades, the AI-patch button actually
calls the model and stores the result. Verified locally: password
hashing/verification, session token tampering rejection, and cross-user
data isolation (see the test scripts referenced in commit history / ask me
to re-run them).

**Still open:**
1. **Sandboxed scanning** — `/api/scan` currently scans a server-side fixed
   `AUTOSEC_SCAN_ROOT`, the same folder for every user. It does NOT let
   users submit arbitrary repo URLs yet (that's a bigger feature: cloning
   untrusted code needs an isolated, resource-capped sandbox per job, or
   scanning your API host becomes attackable). Treat this as "scan one
   fixed codebase, multiple people can view/patch its findings" until you
   build per-user repo submission properly.
2. **`apply_patch()` in `core/patcher.py` is still intentionally
   unimplemented** — the dashboard shows you the AI-proposed diff, but
   nothing auto-writes it into a real repo. Wiring `git apply --check` +
   your test suite as a gate is a deliberate follow-up, not a template default.
3. **Risk constants in `RiskConfig`** (`enterprise/risk_engine.py`) are
   illustrative — replace with real breach-cost benchmark data before
   quoting dollar figures to paying customers.
4. **No rate limiting / brute-force protection** on `/auth/login` yet — put
   this behind Cloudflare or add an in-app attempt-throttle before going public.
5. **No password reset flow** — if a user forgets their password there's
   currently no "forgot password" email flow. Needs an email-sending
   service (e.g. Resend, Postmark) wired in.
