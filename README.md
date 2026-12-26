# SitePulse — Website Performance, SEO & Accessibility Audit Micro-SaaS

SitePulse is a zero-dependency, Stripe-ready Micro-SaaS web app that audits websites for **Core Web Vitals (LCP / CLS / TTFB)**, **SEO**, **WCAG Accessibility**, and **HTTP Security**, translates technical flaws into **estimated monthly revenue loss**, and converts free users into **Pro ($29/mo)** and **Agency ($79/mo)** subscribers.

## Run Locally

Requires only **Python 3.10+** (no `npm install` or `pip install` required):

```bash
python3 server.py
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080).

## How Monetization Works Out of the Box

1. **Product-Led Free Tier (Starter — $0)**: Users get 3 audits/month, full category scores, revenue impact calculator, and the top 3 prioritized issues.
2. **Paywall & Upgrade Triggers**: Remaining issues, copy-paste code fixes, side-by-side competitor comparison, and printable/JSON client reports lock cleanly behind **Pro ($29/mo or $23/mo billed annually)**.
3. **Agency Tier ($79/mo or $63/mo billed annually)**: Unlocks white-label client report branding (custom agency name & tagline) and a built-in lead-capture inbox for prospects who request emailed reports.
4. **Demo Checkout Mode (Default)**: Works immediately without API keys so you can test the entire Free → Pro → Agency funnel locally.

## Go Live with Real Stripe Payments

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```
2. In your Stripe Dashboard, create two recurring subscription products:
   - **SitePulse Pro**: $29/month (and optional $276/year)
   - **SitePulse Agency**: $79/month (and optional $756/year)
3. Paste `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, and your `STRIPE_PRICE_ID_*` values into `.env`.
4. Point a Stripe webhook to `https://yourdomain.com/api/webhooks/stripe` listening for:
   - `checkout.session.completed`
   - `customer.subscription.deleted`
   - `customer.subscription.paused`
5. Restart `python3 server.py` — SitePulse automatically switches from Demo Mode to **Stripe Live Checkout** with HMAC-SHA256 webhook signature verification and Stripe Customer Billing Portal support.

## Deploy to a Public HTTPS URL (Render / Railway / Docker)

SitePulse includes `render.yaml`, `Dockerfile`, and `Procfile` for fast cloud deployment:

### Option 1: Render (Free HTTPS URL in ~2 minutes)
1. Push this folder to a GitHub repository.
2. In [Render](https://render.com), click **New → Blueprint** and select your repo (`render.yaml` is detected automatically).
3. Render assigns a public URL like `https://sitepulse-xxxx.onrender.com` — paste that URL into Stripe onboarding, and add your Stripe environment variables under **Environment** in Render when ready for live billing.

### Option 2: Docker (Railway, Fly.io, Cloud Run, VPS)
```bash
docker build -t sitepulse .
docker run -p 8080:8080 --env-file .env sitepulse
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```
