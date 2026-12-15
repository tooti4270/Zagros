# Sales panel (پنل فروش)

Separate service + separate SQLite DB, paired with the main Zagros panel
through a scoped bridge API key (`sales-bridge` admin, explicit limited
permission matrix). Spec: `../SALES-PANEL-SPEC.md` (§1.5 install model,
§9 build order). Ledger: `../SALES-LEDGER.md`.

## Section 9 (this build)

- Financial reports (`/reports`, spec §6): sales by day / plan /
  reseller / payment method / kind / channel, gross vs net revenue
  (refunds subtracted), wallet liability, pending/settled/reversed
  commissions, refunds, trial conversion (cohort window), Jalali +
  Gregorian dates, configurable ranges/presets, CSV + real .xlsx
  export (multi-sheet, stdlib OOXML), and a reconciliation block that
  proves the numbers against the append-only wallet ledger.
- Full backup/restore (`/backup`, spec §5): one-click
  passphrase-encrypted backup (scrypt + encrypt-then-MAC) of DB +
  receipts + ticket attachments + bot config + local secret; scheduled
  daily backup at a configured time with retention (count + days);
  restore in place (pre-restore snapshot, sessions revoked) or onto a
  fresh directory (`--restore-backup`, passphrase via env). Wrong
  passphrase / corrupt file fails clean and changes nothing. The old
  raw unencrypted DB download is removed.
- Hardening (spec §5): rate limits on every public route (auth /
  customer / app / mini-app / upload / public / operator buckets, all
  configurable), security headers (CSP, HSTS on HTTPS, frame/
  permissions/COOP/CORP, no-store), Secure cookies on HTTPS,
  configurable operator session lifetime + idle timeout +
  revoke-others, operator roles owner / support (no money) /
  accountant (read-only finance) enforced centrally, audit-log page
  with filters + CSV (secrets scrubbed), account deletion + customer
  data export (spec §3.11; hashed Gmail/device trial defence survives
  deletion), delete-complete sales panel from the main tab (spec
  §1.5: summary + typed confirmation + final-backup acknowledgement;
  main-panel customers untouched).

## Section 8

- App API + encrypted config delivery (spec §1.3/§3.9/§9.8): versioned
  contract under `/api/app/v1` on the SAME records — Gmail register
  (system username, own password), device-bound short-lived access +
  rotating refresh tokens (reuse = revoke all), profile/usage/expiry,
  plans with compare + transparent pricing preview, buy/renew/receipt/
  order status, wallet + ledger, invite, device-bound trial, tickets
  with image attachment + auto connection code, devices
  list/remove/replace/logout-all.
- **Expired/limited users are NOT locked out**: login, profile, usage,
  plans, wallet, tickets and buying keep working; only config delivery
  is withheld, with a clear Persian status (feasibility G2 closed).
- Server-locked delivery (V2Box model): configs live only on the main
  panel; the sales panel fetches them through the bridge and delivers
  them ONLY inside a one-time-grant (default 60 s), device-bound
  envelope — X25519 ephemeral key agreement, HKDF-SHA256,
  HMAC-SHA256-CTR stream, encrypt-then-MAC tag, customer/device/grant/
  revision as AAD. No configs in the app bundle or push (push/poll only
  says "changed"). `decrypt_app_envelope` in `app.py` is the reference
  client the native app implements.
- Server list metadata (no secrets): protocol, host/port, ping from
  the sales panel, load, plan name, short connection code per
  device/server, learning-auto recommendation (last successful route
  per device, reported by the app). Protocol registry flags
  mobile-feasible vs windows-only (PPTP/L2TP/SoftEther/SSTP/GRE) with
  the plain-Persian reason.
- MTProto `tg://proxy` + telegram web-proxy `tg://webproxy`:
  per-customer secret delivered only inside the envelope, usage-counted
  on the main panel, withheld on expiry, rotated on app-password
  rotation. Separate app password: timed reveal (default 30 s);
  rotate revokes app tokens + subscription link + proxy secrets
  (each leg configurable). Operator page `/app` (devices, sessions,
  deliveries, revoke device); every knob in settings group «اپ موبایل».
- Bridge prerequisite (spec §1.4.2): the main-panel `Admin` model now
  carries its legacy `id`, so the non-sudo sales bridge passes the
  ownership gate on devices / subscription-token / app-credentials /
  core-credentials / statistics for its OWN users (foreign users still
  404). Regression-pinned with the real model, not a mock.
- Honest limit: the native mobile app itself is a later product; this
  section is its API + delivery, proven end-to-end with a reference
  client (register → trial → buy → encrypted delivery → real connect).

## Section 7

- Telegram bot + mini-app + operator alerts (spec §7/§5). Operator page
  `/bot`: **one-click install** (bot token + admin Telegram id; the token
  is verified with `getMe` first — an invalid token is refused in Persian
  and never stored — then encrypted at rest and never logged), status,
  bot name/username + open-in-Telegram, trial/order/receipt/ticket/alert
  counters, start/stop/restart/delete, bot-config backup/restore (token
  only inside a passphrase-encrypted backup), mandatory channel +
  support username, separate operator-alert bot/chat.
- The bot is **only a channel on the same records** (polling, no webhook
  plumbing): `/start` register with Gmail or link the existing account
  (password messages auto-deleted), free trial with the same
  once-per-phone rule bound to the Telegram account + mini-app device,
  buy/renew plans + receipt photo upload, usage/expiry inquiry, wallet,
  self-deleting app-password display (rotate revokes the subscription
  link), support ticket entry with operator reply back into the bot.
  Approve/reject results are pushed to the customer in the bot.
- Mini-app at `/miniapp` on the sales panel's own domain, same customer
  account: Telegram WebApp `initData` HMAC validation (forged/stale
  refused), register/login linking, status, trial, buy + receipt,
  app password, ticket. Device id binds the trial to the phone.
- Operator alerts are separate from the customer bot (own token/chat
  optional): new order, new receipt, main-panel disconnect/reconnect,
  final outbox error, daily summary at a configurable time, new ticket,
  optional trial alerts — each toggleable, queued with retries and
  dedupe; nothing is queued before an alert destination exists.
- Every bot/mini-app/alert behaviour is a settings knob (groups
  «ربات تلگرام», «مینی‌اپ», «هشدار اپراتور»). Real-bot proof needs the
  operator to enter a real BotFather token on the bot page; the engine
  is proven end-to-end against a mock Telegram Bot API server.

## Section 6


- Invite & earn (spec §3.7): **every account** has an invite code/link
  (`/register?invite=INV-…`, customer page `/customer/invite`, operator
  page `/invites`). Registration accepts the code (web form prefilled
  from the link, API `invite_code` + optional `device_id`/`fingerprint`;
  only HMAC hashes stored).
- Tiered commission **10/14/18%** by number of invitees who bought
  (tiers configurable) on the invitee's **first purchase + renewals**;
  top-up/plan-change earn nothing unless the operator enables them
  (also configurable: reseller bulk/linked payment, base = net paid or
  list price, per-order cap, min order, renewal count cap).
- Commission is born **pending** on confirmed payment and settles to
  the wallet ledger (`kind=commission`) after the configurable period
  (default **7 days**), gated by the configurable min payout
  (default 0 = no minimum); operator can settle-now or cancel.
- **Self-invite defence**: same canonical Gmail, same device, or same
  fingerprint (optionally same IP) registers without the link and earns
  nothing; **invite-loop defence** on operator assignment; every
  attempt is recorded and shown. Commission-time re-check catches a
  shared trial device.
- **Refund reverses commission** proportionally: pending shrinks/
  cancels, settled posts a reversal ledger entry; money already spent
  becomes clawback debt offset from future settlements (wallet never
  goes negative).
- Transparent pages: who came, who bought, earned/pending/settled/
  reversed per invitee and per commission, for customer and operator;
  dashboard + account cards. API: `/api/customer/invite`
  (+ regenerate), `/api/invites`, `/api/invites/<customer>`,
  settle/cancel/assign/disable/regenerate operator actions. Every
  knob in settings.

## Section 5

- Resellers (spec §3.6): a reseller is the **same customer account +
  role** — own login/page (`/customer/reseller`), one wallet. The
  operator assigns **plans only** (never an inbound list; the owner
  alone changes a plan's service/composition) plus caps: max
  customers, volume/duration range, per-invoice bulk max, and an
  optional reseller discount percent (stacks with loyalty unless the
  operator turns stacking off). Empty plan assignment sells nothing
  unless the operator explicitly allows all plans.
- **Bulk purchase**: 1–50 accounts of one assigned plan on **one
  invoice**, paid from the reseller balance (card remainder only if
  enabled); each account gets its own username/password + subscription
  on the plan's main-panel service, activated through the outbox; the
  reseller keeps the username/password list on their page (passwords
  encrypted at rest, reveal configurable). Caps, allowed plan, range
  and balance are checked in the purchase transaction — concurrent
  bulk buys cannot pass the cap or double-spend.
- **Linked customers**: an existing customer keeps identity/app; the
  reseller pays/renews/tops-up/changes plan from own balance (payer vs
  beneficiary recorded on the order; loyalty spend counts for the
  payer by default, configurable; refunds return to the payer).
  Customer can unlink anytime (configurable); optional
  customer-approval linking.
- **Restricted reseller**: new sales (bulk, linked payment, new links)
  close immediately; **existing customers are never cut** — their
  subscriptions keep working and they can still buy directly.
- Operator `/resellers` list + detail (assign/edit caps and plans,
  restrict/reactivate, linked/bulk customers, invoices), dashboard
  card, customer-detail reseller card. API: `/api/resellers`,
  `/api/customer/reseller` (+ bulk/link/pay/unlink/unlink-self/
  link-decide). Every knob in settings.

## Section 4

- Free trial, **once per phone/device forever — not per Gmail** (spec
  §3.2). Amount is operator-configurable and kept small by default
  (2 GiB / 2 days / 1 GiB daily cap / chosen main-panel service /
  1 device); changing it only affects new trials.
- Device-bound trial ledger: the app/bot sends Android ID / iOS vendor
  id / app device id + app fingerprint + attestation signals (Play
  Integrity / App Attest verdict, emulator/rooted flags) via
  `POST /api/customer/trial`. Only HMAC hashes are stored — never raw
  identifiers, IPs, or attestation tokens. Every attempt, granted or
  rejected, is a ledger row with abuse flags (same phone many accounts,
  fingerprint with fresh Android ID, rapid attempts, attestation fail…).
- A second Gmail on the same phone (or same fingerprint after a factory
  reset) is auto-rejected with a plain message + buy suggestion. The
  only way past is a recorded operator exception (reason, optional
  device binding, validity, use count), consumed atomically. Operators
  can also block/unblock a phone; a block beats an exception.
- Abuse page `/trials`: stats + conversion %, flagged phones/accounts,
  exceptions, blocks, full ledger with filters; customer detail carries
  the same trial card. Customer `/customer/trial` + shop/account cards;
  web claiming is off by default (app/bot only) and operator-switchable
  (browser fingerprint).
- Trial activation on the main panel through the outbox (reset+modify),
  daily-cap suspend/release, trial-end notice + plan suggestion, no
  grace unless the operator enables it, and trial→paid conversion
  counting. A failed activation does not burn the phone's one trial.
- Honest limit: attestation verdicts are recorded as reported by the
  app; server-side Play Integrity / App Attest verification needs the
  app + store keys (section 8). `trial_attestation_mode=require_pass`
  already enforces a reported pass.

## Section 3

- Wallet + append-only money ledger: every Toman movement is a ledger
  row (charge, charge bonus, purchase, wallet release, refund, operator
  adjustment, reversal) with balance-after; DB triggers forbid update/
  delete. Balance moves only inside the same transaction via a
  conditional debit — double-spend and negative balance are impossible.
- Wallet charge by card-to-card receipt (operator approve credits the
  balance); configurable bonus percent/min/max, charge min/max/presets.
- Buy/renew/top-up/plan-change pricing is transparent: list − loyalty −
  discount code − wallet share = card payable. Wallet share is debited
  (held) at order creation and released if the order expires/cancels;
  fully covered orders approve + activate instantly with no receipt.
  Customer can reduce the wallet share; auto-apply is configurable.
- Loyalty percent tiers on cumulative net spend, automatic on purchase
  and renewal (top-up/plan-change configurable), current tier + distance
  to next shown to the customer; refunds unwind cumulative spend.
- Discount codes: percent or fixed Toman, max discount, min order,
  total + per-customer usage limits, start/expiry, applies-to kinds,
  plan restriction, first-purchase-only. Usage is reserved at order
  creation so limits hold under concurrency.
- Operator refund to wallet (default) or recorded card refund, partial
  or full, never more than paid, with proportional/immediate/no
  subscription shortening; operator wallet adjustment and ledger
  reversal with mandatory reasons. Everything operator-configurable in
  settings; no personal data in code.

## Section 2

- Customer registration with Gmail (canonical duplicate defence),
  system-assigned fixed username, customer-chosen password; optional
  email verification + password recovery when the operator configures
  SMTP (password stored encrypted).
- Plans: duration/volume/daily cap/device cap, Toman price, linked to a
  main-panel service; subscription plans and volume top-up plans;
  per-plan grace override. Price/terms snapshot at order creation.
- Card-to-card orders: customer sees card + tracking code, uploads a
  receipt image (magic-byte type check, size cap, SHA-256 fingerprint);
  duplicate receipts warn (explicit operator override) or block, per
  settings. Operator approve/reject with reason; re-upload after reject;
  unpaid orders expire after the configured window.
- Auto-activation on the main panel through the outbox (one recorded
  `apply_subscription` command; create or reset+modify; a stranger's
  same-name main user is never adopted).
- Renewal (extend from current expiry; add-to-remaining or reset),
  volume top-up (expiry untouched), plan change (next period by default,
  operator-immediate optional, no proration — stated to the customer).
- Daily-cap enforcement (suspend/release by operator timezone day),
  grace after expiry/volume end, expiry + volume warnings as customer
  notices (+ email when SMTP configured). All operator-configurable.
- Customer pages at `/shop`, `/register`, `/customer/account`,
  `/customer/order/<id>` and JSON API under `/api/customer/*`
  (register/login/plans/orders/receipt/status; cookie or Bearer).
  No subscription links/configs are exposed to customers (server-locked
  model; app delivery is section 8).

## Section 1

- Operator login + mandatory TOTP 2FA for the owner (first visit = setup).
- Connection page: pairing state, main-panel fingerprint, last sync,
  services from sync, command queue (outbox) with retry.
- Outbox: every command to the main panel is recorded first, then sent;
  network errors retry with backoff, logic errors fail + operator retry.
  User creation is idempotent via deterministic username (409 → fetch).
- Sync: services + tracked users' usage/expiry/online, interval configurable.
- Settings page: **every** operator knob from the spec exists from day one
  with sane defaults (grace, payment methods, invite settlement days,
  plan durations/daily caps, trial, loyalty, warnings, …).
- Test-user page: create a user on a main-panel service from here and read
  its usage back — the section-1 proof surface.


## Run

Stdlib-only Python 3.10+ — no pip step.

```bash
python3 app.py --port 8643 --data-dir ./data
# or with a config file written by pairing/install:
python3 app.py --config /var/lib/sales-panel/config.json
```

Config keys: `port`, `bind`, `data_dir`, `main_panel_url`, `api_key`
(consumed once into the encrypted DB store), `fingerprint`, `domain`,
`tls_cert`, `tls_key`, `pairing_secret`.

## Install paths

1. **Same server**: enable from the main panel's «پنل فروش» tab — the main
   panel bundles this source, creates the bridge admin + scoped key, writes
   the config and supervises this service as a separate process with its
   own port/DB under the panel data dir.
2. **Other server**: the tab asks port/domain/email + services, then gives
   a one-command installer (`install.sh`, one-time 30-min token +
   fingerprint). It downloads the package from the main panel, pairs,
   optionally gets a Let's Encrypt cert, and installs a systemd unit.

The canonical source lives here; `scripts/sync-to-main-panel.sh` copies it
into the main panel repo bundle (`app/sales_bundle/`) so fresh main-panel
installs carry it. Keep the two identical (a test checks the hashes).

No personal data or secrets in this repo. Nothing is pushed anywhere
without the operator's explicit order.
