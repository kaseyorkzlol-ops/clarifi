# ClariFi

ClariFi is a Chrome extension plus landing page focused on pre-click and sensitive-input protection. The product is intentionally narrow: it tries to stop risky links, credential entry, identity entry, and payment actions before the user does something irreversible.

## MVP Product Spine

- Pre-click link scoring on hover and click.
- High-risk click interstitial with concrete reasons and a safe override log.
- Credential, identity, and payment input shield on untrusted pages.
- Brand impersonation checks for major banks, government portals, delivery flows, and large account platforms.
- Scam-pattern labels such as phishing login, delivery scam, investment fraud, support scam, and impersonation page.
- Local audit log plus safe/scam feedback buttons.

## Deliberately Deferred

- Email scanning.
- QR scanning.
- Generic chatbot inside the extension.
- Scam news feed or broad security dashboard.
- Large settings surface before the core shield proves useful.

## What Lives Where

- `app/` is the Next.js site for `clarifihq.com`.
- `app/api/` contains the Vercel backend routes.
- `clarifi-extension/` is the Chrome MV3 extension package.
- `supabase/schema.sql` creates the MVP database tables.

## Local Setup

1. Install dependencies:

```bash
npm install
```

2. Copy `.env.example` to `.env.local` and fill in the values you have.

3. Run the site:

```bash
npm run dev
```

4. Open `http://localhost:3000`.

## Vercel Deployment

1. Create a new Vercel project.
2. Connect this folder or its GitHub repo.
3. Add the environment variables from `.env.example`.
4. Deploy.
5. When ready, move `clarifihq.com` from the old Bias Buster project to this Vercel project.

## Supabase

1. Create a Supabase project.
2. Run `supabase/schema.sql` in the Supabase SQL editor.
3. Add these values to Vercel:
   - `NEXT_PUBLIC_SUPABASE_URL`
   - `NEXT_PUBLIC_SUPABASE_ANON_KEY`
   - `SUPABASE_SERVICE_ROLE_KEY`

## Stripe

1. Create a $4.99/month recurring price in Stripe.
2. Add the price id as `NEXT_PUBLIC_STRIPE_PRO_PRICE_ID`.
3. Add `STRIPE_SECRET_KEY`.
4. Add a webhook endpoint pointing to:

```text
https://clarifihq.com/api/stripe/webhook
```

5. Listen for:
   - `checkout.session.completed`
   - `customer.subscription.deleted`

## Extension Testing

Package the extension:

```powershell
npm run package:extension
```

Manual tester install:

1. Unzip `clarifi-extension.zip`.
2. Open `chrome://extensions`.
3. Turn on Developer Mode.
4. Click Load unpacked.
5. Select the unzipped `clarifi-extension` folder.

Public users should install from the Chrome Web Store once the listing is approved.
