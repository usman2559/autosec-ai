"""
=================================================================================
 AutoSec AI — core/billing.py
 Developed by Hadi_X_Hacker | Powered by AutoSec AI Core
 License: MIT — see LICENSE.md
=================================================================================

DEEP LOGIC
----------
This is the module that turns AutoSec AI from a free tool into an actual
income-generating product. Two Stripe primitives do all the work:

  1. Checkout Session — a hosted Stripe page (you never touch card numbers,
     never need PCI-DSS compliance yourself — Stripe carries that burden).
     We create a session tied to the logged-in user's email, redirect them
     to Stripe, they pay, Stripe redirects back to your success URL.
  2. Webhook — Stripe calls YOUR server when the payment actually succeeds
     (or a subscription is cancelled/renewed). This is the ONLY trustworthy
     signal that someone paid — never upgrade a user's tier just because
     they hit your "success" redirect URL, because a user can hit that URL
     directly without paying. The webhook is signature-verified
     (`stripe.Webhook.construct_event`) so you know it genuinely came from
     Stripe and wasn't spoofed by a client forging a fake "payment succeeded"
     request at your `/api/billing/webhook` endpoint.

WHAT YOU MUST DO YOURSELF (I cannot do this part for you):
  1. Create a free Stripe account: https://dashboard.stripe.com/register
  2. Create a Product + recurring Price in the Stripe dashboard (e.g.
     "AutoSec AI Enterprise" — $49/month) → copy its Price ID (price_...).
  3. Get your API keys from the dashboard: STRIPE_SECRET_KEY (sk_...).
  4. Set up a webhook endpoint in the Stripe dashboard pointing at
     `https://your-deployed-domain.com/api/billing/webhook`, subscribed to
     `checkout.session.completed` and `customer.subscription.deleted`.
     Copy the signing secret (whsec_...) into STRIPE_WEBHOOK_SECRET.
  5. Use Stripe TEST mode keys first and test with card 4242 4242 4242 4242
     before ever switching to live keys.
"""

from __future__ import annotations

import os

STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY")
STRIPE_PRICE_ID = os.environ.get("STRIPE_PRICE_ID")
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET")
PUBLIC_BASE_URL = os.environ.get("AUTOSEC_PUBLIC_URL", "http://localhost:8000")


def _get_stripe():
    """Lazy import — the app must run fine even if `stripe` isn't installed
    or billing isn't configured yet (free-tier-only deployments)."""
    import stripe
    stripe.api_key = STRIPE_SECRET_KEY
    return stripe


def billing_configured() -> bool:
    return bool(STRIPE_SECRET_KEY and STRIPE_PRICE_ID)


def create_checkout_session(user_email: str, user_id: str) -> str:
    """Returns a Stripe-hosted checkout URL to redirect the user to."""
    if not billing_configured():
        raise RuntimeError(
            "Billing isn't configured. Set STRIPE_SECRET_KEY and STRIPE_PRICE_ID "
            "environment variables (see core/billing.py docstring for setup steps)."
        )
    stripe = _get_stripe()

    session = stripe.checkout.Session.create(
        mode="subscription",
        line_items=[{"price": STRIPE_PRICE_ID, "quantity": 1}],
        customer_email=user_email,
        client_reference_id=user_id,  # ties the Stripe session back to our user row
        success_url=f"{PUBLIC_BASE_URL}/?upgraded=1",
        cancel_url=f"{PUBLIC_BASE_URL}/?upgrade_cancelled=1",
    )
    return session.url


def verify_and_parse_webhook(payload: bytes, signature_header: str) -> dict:
    """
    Verifies the webhook actually came from Stripe (signature check) before
    trusting anything in it. Raises on failure — callers must return 400.
    """
    if not STRIPE_WEBHOOK_SECRET:
        raise RuntimeError("STRIPE_WEBHOOK_SECRET is not set.")
    stripe = _get_stripe()
    event = stripe.Webhook.construct_event(payload, signature_header, STRIPE_WEBHOOK_SECRET)
    return event
