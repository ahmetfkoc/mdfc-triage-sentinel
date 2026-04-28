"""
Production subscription name registry.

The agent uses this list to classify Azure subscriptions as PROD, DEV, or IGNORED
when determining alert severity and patch priority.

Classification rules (applied in order):
  1. Subscription name contains "eu" (case-insensitive) → IGNORED
  2. Subscription tag  psec-sensitivity=high             → PROD
  3. Subscription tag  psec-sensitivity=low              → DEV
  4. Subscription name in PROD_SUBSCRIPTION_NAMES        → PROD
  5. Azure metadata lookup fails                         → PROD (fail-safe)
  6. Anything else                                       → DEV

HOW TO CONFIGURE:
  Add the lowercase names of your organization's production Azure subscriptions
  to the set below. You can find subscription names in:
    Azure Portal → Subscriptions → Name column
  or via CLI:
    az account list --query "[].name" -o tsv

  Re-deploy the container (or restart the service) after any changes.
"""

PROD_SUBSCRIPTION_NAMES: frozenset = frozenset({
    # ── Add your production subscription names here (lowercase) ───────────────
    # Examples:
    # "prod-platform-east",
    # "saas-core-prod",
    # "customer-data-prod",
    # ─────────────────────────────────────────────────────────────────────────
})
