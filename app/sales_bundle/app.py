#!/usr/bin/env python3
"""Sales panel — sections 1+2+3+4+5+6 (separate service, separate DB).

Stdlib-only on purpose: the same artifact installs on the main panel's
server (supervised subprocess) and on any other server (systemd unit from
install.sh) with no pip step. Section 1: install + pairing + operator
login/2FA + command queue (outbox) + sync + the full operator-configurable
settings model. Section 2: Gmail customer registration (system-assigned
username, customer-chosen password), plans linked to a main-panel service,
card-to-card orders with receipt upload, operator approve/reject,
auto-activation on the main panel via the outbox, renewal / volume top-up /
plan-change rules (spec §3.4), daily-cap + grace + expiry-warning engine,
and minimal customer pages/API. Section 3: wallet + append-only money
ledger (atomic conditional debit — double-spend impossible, negative
balance impossible, every Toman traceable), wallet charge by card receipt
with configurable bonus, buy/renew from balance (instant when covered),
loyalty percent tiers on cumulative spend, discount codes (percent/fixed,
limits, expiry, reservation), operator refund to wallet + adjustment +
reversal entries (spec §3.3/§3.5/§3.10, §4). Section 4: free trial
once per phone/device forever (not per Gmail) — device-bound trial ledger
(Android ID / vendor id / fingerprint + attestation signals via API, all
identifiers HMAC-hashed at rest), rejected attempts recorded, operator
exception + device block, abuse-flags page, trial activation on the main
panel via the outbox, daily cap, trial-end notice and conversion counting
(spec §3.2). Section 5: resellers (spec §3.6) — a reseller is the same
customer account + role (own login/page, one wallet), assigned PLANS only
(never an inbound list; the owner alone changes a plan's service), caps
(max customers, volume/duration range, allowed plans), bulk purchase
1-50 accounts on ONE invoice from the reseller balance (each account its
own username/password), linking an existing customer (reseller pays from
own balance, customer keeps identity and can unlink), restricted =
no new sales while existing customers are NEVER cut. Section 6: invite
& earn (spec §3.7) — every account has an invite code/link, tiered
commission (default 10-18% by buyer count) on the invitee's first
purchase + renewals (top-up/plan-change off by default), pending after
payment confirmation, settled to the wallet ledger after a configurable
period (default 7 days, min-payout gate configurable), self-invite
(same Gmail/device/fingerprint) and invite-loop defence, refund reverses
commission (pending cancels/reduces, settled posts a reversal entry,
clawback debt if already spent), transparent inviter/invitee pages.
Section 8: app API + encrypted config delivery (spec §1.3/§3.9/§9.8) —
versioned /api/app/v1 contract on the SAME customer/plan/order/wallet/
trial/invite/ticket records: Gmail register (system username, own
password), device-bound short-lived access + rotating refresh tokens,
expired users are NOT locked out (login/profile/buy work, configs are
withheld with a clear status), plans/compare, buy/renew/receipt/order
status, wallet+ledger, invite, device-bound trial, tickets with image
attachment + connection code, devices list/remove/logout-all, separate
app password (timed reveal; rotate revokes app tokens + subscription
link + MTProto/web-proxy secrets), and server-locked config delivery:
the sales panel fetches configs from the main panel through the bridge
and delivers them ONLY inside a one-time-grant, device-bound X25519
envelope (no configs in the app bundle or push). Server list carries
ping/load/plan/short connection code; learning auto mode remembers the
last successful route per device; tg://proxy + tg://webproxy secrets
are per-customer, usage-counted on the main panel and withheld/revoked
on expiry/rotation. Protocol registry flags mobile-feasible vs
windows-only. The native mobile app is a later product; this is its
API + delivery, proven with a reference client.
Section 7: Telegram bot + mini-app + operator alerts (spec §7/§5) —
one-click bot install from the sales panel (token encrypted at rest,
never logged), the bot is only a channel on the SAME customer/plan/
order/trial records (register/link, trial bound to the Telegram
account + mini-app device, buy + receipt photo, usage/expiry, renewal,
self-deleting app password, support ticket), mini-app pages served by
the sales panel with Telegram WebApp initData HMAC validation, and
separate operator alerts (new order/receipt, main-panel disconnect,
outbox error, daily summary). App API 8.

Section 9: financial reports + full encrypted backup/restore +
security hardening (spec §5/§6/§9.9) — sales by day/plan/reseller/
payment method with net revenue, wallet liability, pending/settled
commissions, refunds and trial conversion, CSV + real XLSX export
(Jalali + Gregorian, configurable ranges); one-click passphrase-
encrypted full backup (DB + receipts + ticket attachments + bot
config + local secret) with scheduled daily backups + retention and
a proven restore (fresh dir or in place, wrong passphrase/corrupt
file fails clean with nothing touched); rate limits on every public
route, security headers, operator roles owner / support (no money) /
accountant (read-only finance) with an audit-log page, session/token
hygiene (Secure cookies, configurable lifetimes, idle timeout,
revoke-others), account deletion + customer data export (spec
§3.11, hashed trial defence survives deletion).

No personal data, no secrets in code: the bridge API key arrives at pairing
time and is stored encrypted with a local key file (0600) in the data dir.
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as _dt
import io
import hashlib
import hmac
import html
import json
import math
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import struct
import tarfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from email.message import EmailMessage
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from zoneinfo import ZoneInfo

VERSION = "1.3.6-updaterange"
GIB = 1024 ** 3

# ---------------------------------------------------------------- settings
# Every operator knob from the spec, from day one (the operator ruling: EVERYTHING
# configurable in sales settings with sane defaults). type: bool/int/float/
# str/list_int/json. Later sections read these; section 1 stores+validates.
SETTINGS_SCHEMA: dict[str, dict] = {
    # grace after expiry / volume end (spec §3.8, decision §12.1)
    "grace_enabled": {"type": "bool", "default": False, "group": "مهلت پس از انقضا",
                      "label": "مهلت فعال باشد"},
    "grace_days": {"type": "float", "default": 1, "group": "مهلت پس از انقضا",
                   "label": "مهلت زمانی (روز)", "min": 0, "max": 30},
    "grace_gb": {"type": "float", "default": 1, "group": "مهلت پس از انقضا",
                 "label": "مهلت حجمی (گیگ)", "min": 0, "max": 100},
    "grace_per_plan_override": {"type": "bool", "default": True,
                                "group": "مهلت پس از انقضا",
                                "label": "هر پلن بتواند مهلت خودش را داشته باشد"},
    # payment methods (spec §8, decision §12.2)
    "pay_card_to_card": {"type": "bool", "default": True, "group": "روش‌های پرداخت",
                         "label": "کارت‌به‌کارت با تأیید اپراتور"},
    "pay_wallet": {"type": "bool", "default": True, "group": "روش‌های پرداخت",
                   "label": "کیف پول"},
    "pay_crypto": {"type": "bool", "default": False, "group": "روش‌های پرداخت",
                   "label": "کریپتو"},
    "pay_bank_gateway": {"type": "bool", "default": False, "group": "روش‌های پرداخت",
                         "label": "درگاه بانکی"},
    "card_number": {"type": "str", "default": "", "group": "روش‌های پرداخت",
                    "label": "شماره کارت (نمایش به مشتری)"},
    "card_holder": {"type": "str", "default": "", "group": "روش‌های پرداخت",
                    "label": "نام صاحب کارت"},
    "crypto_bonus_percent": {"type": "float", "default": 5, "group": "روش‌های پرداخت",
                             "label": "پاداش شارژ کریپتو (٪)", "min": 0, "max": 100},
    "order_expiry_hours": {"type": "int", "default": 24, "group": "روش‌های پرداخت",
                           "label": "انقضای سفارش بدون رسید (ساعت)", "min": 1, "max": 720},
    "refund_to_wallet": {"type": "bool", "default": True, "group": "روش‌های پرداخت",
                         "label": "بازپرداخت به کیف پول (نه کارت)"},
    # invite / referral (spec §3.7, decision §12.3)
    "invite_enabled": {"type": "bool", "default": True, "group": "دعوت و درآمد",
                       "label": "دعوت فعال باشد"},
    "invite_settlement_days": {"type": "int", "default": 7, "group": "دعوت و درآمد",
                               "label": "دوره تسویه کمیسیون (روز)", "min": 0, "max": 90},
    "invite_commission_tiers": {"type": "json", "group": "دعوت و درآمد",
                                "label": "پله‌های کمیسیون (خریدار:٪)",
                                "default": [{"buyers": 1, "percent": 10},
                                            {"buyers": 10, "percent": 14},
                                            {"buyers": 50, "percent": 18}]},
    "invite_commission_on_renewal": {"type": "bool", "default": True,
                                     "group": "دعوت و درآمد",
                                     "label": "کمیسیون روی تمدید هم باشد"},
    "invite_min_payout_toman": {"type": "int", "default": 0, "group": "دعوت و درآمد",
                                "label": "حداقل برداشت (تومان، ۰=بدون حداقل)",
                                "min": 0, "max": 100000000},
    # section 6: invite & earn (spec §3.7); every knob configurable
    "invite_commission_on_first_purchase": {"type": "bool", "default": True,
        "group": "دعوت و درآمد", "label": "کمیسیون روی خرید اول دعوت‌شده باشد"},
    "invite_commission_on_topup": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "کمیسیون روی افزودن حجم هم باشد (پیش‌فرض طبق مشخصات: نه)"},
    "invite_commission_on_plan_change": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "کمیسیون روی تغییر پلن هم باشد (پیش‌فرض طبق مشخصات: نه)"},
    "invite_commission_on_reseller_bulk": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "کمیسیون روی خرید گروهی نماینده‌ای که دعوت شده باشد"},
    "invite_commission_on_reseller_payment": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "وقتی نماینده برای مشتری دعوت‌شده پرداخت می‌کند هم کمیسیون باشد (اگر پرداخت‌کننده خود دعوت‌کننده باشد هرگز)"},
    "invite_commission_base": {"type": "str", "default": "net_paid",
        "group": "دعوت و درآمد",
        "label": "مبنای کمیسیون: net_paid=مبلغ واقعاً پرداخت‌شده، list_amount=قیمت لیست پلن",
        "choices": ["net_paid", "list_amount"]},
    "invite_max_commission_toman": {"type": "int", "default": 0,
        "group": "دعوت و درآمد",
        "label": "سقف کمیسیون هر سفارش (تومان، ۰=بدون سقف)",
        "min": 0, "max": 1000000000},
    "invite_min_order_toman": {"type": "int", "default": 0,
        "group": "دعوت و درآمد",
        "label": "حداقل مبلغ سفارش برای کمیسیون (تومان، ۰=بدون حداقل)",
        "min": 0, "max": 1000000000},
    "invite_renewal_max_count": {"type": "int", "default": 0,
        "group": "دعوت و درآمد",
        "label": "کمیسیون تمدید حداکثر چند بار برای هر دعوت‌شده (۰=همیشه)",
        "min": 0, "max": 10000},
    "invite_code_prefix": {"type": "str", "default": "INV-",
        "group": "دعوت و درآمد", "label": "پیشوند کد دعوت"},
    "invite_code_length": {"type": "int", "default": 8,
        "group": "دعوت و درآمد", "label": "طول بخش تصادفی کد دعوت",
        "min": 4, "max": 24},
    "invite_customer_can_regenerate": {"type": "bool", "default": True,
        "group": "دعوت و درآمد",
        "label": "مشتری بتواند کد دعوت خودش را عوض کند (کد قبلی باطل می‌شود)"},
    "invite_invalid_code_action": {"type": "str", "default": "ignore",
        "group": "دعوت و درآمد",
        "label": "کد دعوت اشتباه هنگام ثبت‌نام: ignore=ثبت‌نام بدون دعوت، reject=ثبت‌نام رد شود",
        "choices": ["ignore", "reject"]},
    "invite_block_same_device": {"type": "bool", "default": True,
        "group": "دعوت و درآمد",
        "label": "دعوت از خود با همان گوشی/دستگاه کمیسیون نگیرد"},
    "invite_block_same_fingerprint": {"type": "bool", "default": True,
        "group": "دعوت و درآمد",
        "label": "دعوت از خود با همان اثر انگشت دستگاه کمیسیون نگیرد"},
    "invite_block_same_ip": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "دعوت از همان آی‌پی هم کمیسیون نگیرد (پیش‌فرض خاموش: آی‌پی مشترک خانواده/شرکت)"},
    "invite_loop_defence": {"type": "bool", "default": True,
        "group": "دعوت و درآمد",
        "label": "دفاع حلقه دعوت (کسی نمی‌تواند زیرمجموعه زیرمجموعه خودش شود)"},
    "invite_max_invitees_per_inviter": {"type": "int", "default": 0,
        "group": "دعوت و درآمد",
        "label": "حداکثر دعوت‌شده هر حساب (۰=بدون سقف)",
        "min": 0, "max": 1000000},
    "invite_require_invitee_email_verified": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "کمیسیون فقط وقتی ایمیل دعوت‌شده تأیید شده باشد"},
    "invite_notify_inviter": {"type": "bool", "default": True,
        "group": "دعوت و درآمد",
        "label": "به دعوت‌کننده آمدن/خرید/تسویه کمیسیون اعلان داده شود"},
    "invite_show_invitee_email": {"type": "bool", "default": False,
        "group": "دعوت و درآمد",
        "label": "ایمیل دعوت‌شده در صفحه دعوت‌کننده دیده شود (پیش‌فرض: فقط یوزرنیم)"},
    "invite_operator_can_assign": {"type": "bool", "default": True,
        "group": "دعوت و درآمد",
        "label": "اپراتور بتواند دعوت‌کننده یک حساب را دستی ثبت/اصلاح کند (با دفاع حلقه)"},
    # plans (spec §2/§11.13, decision §12.4)
    "plan_durations_days": {"type": "list_int", "default": [30, 90, 180, 365],
                            "group": "پلن‌ها",
                            "label": "مدت‌های مجاز پلن (روز، با کاما)"},
    "plan_daily_cap_enabled": {"type": "bool", "default": False, "group": "پلن‌ها",
                               "label": "سقف روزانه برای پلن‌های پولی"},
    "plan_daily_cap_default_gb": {"type": "float", "default": 0, "group": "پلن‌ها",
                                  "label": "سقف روزانه پیش‌فرض (گیگ، ۰=بدون سقف)",
                                  "min": 0, "max": 1000},
    "renewal_reset_default": {"type": "str", "default": "add", "group": "پلن‌ها",
                              "label": "تمدید پیش‌فرض: add=افزودن به باقی‌مانده، reset=ریست مصرف",
                              "choices": ["add", "reset"]},
    "plan_change_immediate_allowed": {"type": "bool", "default": False,
                                      "group": "پلن‌ها",
                                      "label": "تغییر پلن فوری (وسط دوره) مجاز باشد"},
    # free trial (spec §3.2)
    "trial_enabled": {"type": "bool", "default": True, "group": "تست رایگان",
                      "label": "تست رایگان فعال باشد"},
    "trial_gb": {"type": "float", "default": 2, "group": "تست رایگان",
                 "label": "حجم تست (گیگ)", "min": 0, "max": 100},
    "trial_days": {"type": "float", "default": 2, "group": "تست رایگان",
                   "label": "مدت تست (روز)", "min": 0, "max": 30},
    "trial_daily_cap_gb": {"type": "float", "default": 1, "group": "تست رایگان",
                           "label": "سقف روزانه تست (گیگ)", "min": 0, "max": 100},
    "trial_service_id": {"type": "int", "default": 0, "group": "تست رایگان",
                         "label": "سرویس مقصد تست (شناسه در پنل اصلی، ۰=اولین سرویس همگام‌شده)",
                         "min": 0, "max": 1000000},
    "trial_once_per_device": {"type": "bool", "default": True, "group": "تست رایگان",
                              "label": "فقط یک تست برای هر گوشی برای همیشه (نه هر جیمیل)"},
    # section 4: trial ledger / device binding / abuse (spec §3.2)
    "trial_device_limit": {"type": "int", "default": 1, "group": "تست رایگان",
                           "label": "سقف دستگاه اشتراک تست", "min": 1, "max": 100},
    "trial_once_per_customer": {"type": "bool", "default": True,
                                "group": "تست رایگان",
                                "label": "هر حساب هم فقط یک تست بگیرد (حتی با گوشی دیگر)"},
    "trial_fingerprint_block": {"type": "bool", "default": True,
                                "group": "تست رایگان",
                                "label": "اثر انگشت دستگاه تکراری هم تست دوم را ببندد (ریست کارخانه/آیدی تازه)"},
    "trial_require_device_id": {"type": "bool", "default": True,
                                "group": "تست رایگان",
                                "label": "شناسه دستگاه یا اثر انگشت برای تست اجباری باشد"},
    "trial_app_enabled": {"type": "bool", "default": True, "group": "تست رایگان",
                          "label": "تست از داخل اپ ممکن باشد"},
    "trial_bot_enabled": {"type": "bool", "default": True, "group": "تست رایگان",
                          "label": "تست از ربات تلگرام ممکن باشد"},
    "trial_web_enabled": {"type": "bool", "default": False, "group": "تست رایگان",
                          "label": "تست از وب فروشگاه هم ممکن باشد (پیش‌فرض خاموش: فقط اپ و ربات)"},
    "trial_attestation_mode": {"type": "str", "default": "record",
                               "group": "تست رایگان",
                               "label": "گواهی دستگاه (Play Integrity/App Attest): off=نادیده، record=ثبت و پرچم، require_pass=فقط با نتیجه قبول",
                               "choices": ["off", "record", "require_pass"]},
    "trial_allow_emulator": {"type": "bool", "default": False,
                             "group": "تست رایگان",
                             "label": "شبیه‌ساز (امولاتور) هم تست بگیرد"},
    "trial_allow_rooted": {"type": "bool", "default": True, "group": "تست رایگان",
                           "label": "گوشی روت‌شده هم تست بگیرد (در دفتر پرچم می‌خورد)"},
    "trial_require_email_verified": {"type": "bool", "default": True,
                                     "group": "تست رایگان",
                                     "label": "تست فقط برای حساب با ایمیل تأییدشده"},
    "trial_allow_active_subscription": {"type": "bool", "default": False,
                                        "group": "تست رایگان",
                                        "label": "کسی که اشتراک فعال دارد هم تست بگیرد"},
    "trial_only_new_customers": {"type": "bool", "default": False,
                                 "group": "تست رایگان",
                                 "label": "تست فقط برای مشتری تازه (بدون خرید قبلی)"},
    "trial_grace_enabled": {"type": "bool", "default": False,
                            "group": "تست رایگان",
                            "label": "بعد از پایان تست هم مهلت اضافه (grace) داده شود"},
    "trial_warning_hours": {"type": "int", "default": 12, "group": "تست رایگان",
                            "label": "هشدار پایان تست چند ساعت قبل (۰=خاموش)",
                            "min": 0, "max": 720},
    "trial_exception_requires_reason": {"type": "bool", "default": True,
                                        "group": "تست رایگان",
                                        "label": "دلیل استثنای اپراتور برای تست اجباری باشد"},
    "trial_exception_valid_days": {"type": "int", "default": 30,
                                   "group": "تست رایگان",
                                   "label": "اعتبار استثنای تست (روز، ۰=بدون انقضا)",
                                   "min": 0, "max": 3650},
    "trial_abuse_reject_threshold": {"type": "int", "default": 3,
                                     "group": "تست رایگان",
                                     "label": "پرچم سوءاستفاده از چند تلاش ردشده به بالا",
                                     "min": 1, "max": 1000},
    "trial_abuse_window_hours": {"type": "int", "default": 24,
                                 "group": "تست رایگان",
                                 "label": "پنجره تلاش‌های پی‌درپی برای پرچم سوءاستفاده (ساعت)",
                                 "min": 1, "max": 8760},
    "trial_max_attempts_per_day": {"type": "int", "default": 20,
                                   "group": "تست رایگان",
                                   "label": "حداکثر تلاش تست هر حساب/گوشی در روز (۰=بدون سقف)",
                                   "min": 0, "max": 10000},
    # wallet / loyalty (spec §3.5)
    "loyalty_enabled": {"type": "bool", "default": True, "group": "کیف پول و وفاداری",
                        "label": "تخفیف وفاداری فعال باشد"},
    "loyalty_tiers": {"type": "json", "group": "کیف پول و وفاداری",
                      "label": "پله‌های وفاداری (مجموع خرید تومان:٪)",
                      "default": [{"spent_toman": 0, "percent": 5},
                                  {"spent_toman": 1000000, "percent": 10},
                                  {"spent_toman": 5000000, "percent": 15},
                                  {"spent_toman": 20000000, "percent": 20}]},
    "wallet_topup_bonus_percent": {"type": "float", "default": 0,
                                   "group": "کیف پول و وفاداری",
                                   "label": "پاداش شارژ کیف پول (٪)", "min": 0, "max": 100},
    # section 3: wallet / loyalty / discount codes (spec §3.3/§3.5/§3.10)
    "wallet_charge_enabled": {"type": "bool", "default": True,
                              "group": "کیف پول و وفاداری",
                              "label": "شارژ کیف پول با کارت‌به‌کارت فعال باشد"},
    "wallet_charge_min_toman": {"type": "int", "default": 10000,
                                "group": "کیف پول و وفاداری",
                                "label": "حداقل شارژ کیف پول (تومان، ۰=بدون حداقل)",
                                "min": 0, "max": 1000000000},
    "wallet_charge_max_toman": {"type": "int", "default": 0,
                                "group": "کیف پول و وفاداری",
                                "label": "حداکثر شارژ در یک سفارش (تومان، ۰=بدون سقف)",
                                "min": 0, "max": 1000000000},
    "wallet_charge_presets": {"type": "list_int", "item_min": 0,
                              "item_max": 1000000000,
                              "default": [50000, 100000, 200000, 500000],
                              "group": "کیف پول و وفاداری",
                              "label": "مبلغ‌های پیشنهادی شارژ (تومان، با کاما)"},
    "wallet_bonus_min_charge_toman": {"type": "int", "default": 0,
                                      "group": "کیف پول و وفاداری",
                                      "label": "پاداش شارژ فقط برای شارژ حداقل این مبلغ (۰=همه)",
                                      "min": 0, "max": 1000000000},
    "wallet_bonus_max_toman": {"type": "int", "default": 0,
                               "group": "کیف پول و وفاداری",
                               "label": "سقف پاداش هر شارژ (تومان، ۰=بدون سقف)",
                               "min": 0, "max": 1000000000},
    "wallet_auto_apply": {"type": "bool", "default": True,
                          "group": "کیف پول و وفاداری",
                          "label": "موجودی کیف پول خودکار از قیمت کم شود (مشتری می‌تواند سهمش را کم کند)"},
    "loyalty_apply_to_topup": {"type": "bool", "default": False,
                               "group": "کیف پول و وفاداری",
                               "label": "تخفیف وفاداری روی افزودن حجم هم باشد"},
    "loyalty_apply_to_plan_change": {"type": "bool", "default": True,
                                     "group": "کیف پول و وفاداری",
                                     "label": "تخفیف وفاداری روی تغییر پلن هم باشد"},
    "loyalty_max_discount_toman": {"type": "int", "default": 0,
                                   "group": "کیف پول و وفاداری",
                                   "label": "سقف تخفیف وفاداری هر سفارش (تومان، ۰=بدون سقف)",
                                   "min": 0, "max": 1000000000},
    "discount_rounding": {"type": "str", "default": "floor",
                          "group": "کیف پول و وفاداری",
                          "label": "گردکردن تخفیف درصدی: floor=به پایین، round=نزدیک‌ترین، ceil=به بالا",
                          "choices": ["floor", "round", "ceil"]},
    "discount_codes_enabled": {"type": "bool", "default": True,
                               "group": "کد تخفیف",
                               "label": "کد تخفیف فعال باشد"},
    "discount_stack_with_loyalty": {"type": "bool", "default": True,
                                    "group": "کد تخفیف",
                                    "label": "کد تخفیف با وفاداری جمع شود (خاموش=فقط بزرگ‌تر اعمال می‌شود)"},
    "discount_release_on_refund": {"type": "bool", "default": False,
                                   "group": "کد تخفیف",
                                   "label": "با بازپرداخت کامل، مصرف کد تخفیف آزاد شود"},
    "refund_requires_reason": {"type": "bool", "default": True,
                               "group": "کیف پول و وفاداری",
                               "label": "دلیل بازپرداخت اجباری باشد"},
    "refund_allow_card": {"type": "bool", "default": True,
                          "group": "کیف پول و وفاداری",
                          "label": "بازپرداخت به کارت (ثبت دستی اپراتور) هم ممکن باشد"},
    "refund_cut_default": {"type": "str", "default": "proportional",
                           "group": "کیف پول و وفاداری",
                           "label": "کوتاه‌کردن اشتراک هنگام بازپرداخت: none=نه، proportional=متناسب، cut_now=قطع فوری",
                           "choices": ["none", "proportional", "cut_now"]},
    "wallet_adjustment_enabled": {"type": "bool", "default": True,
                                  "group": "کیف پول و وفاداری",
                                  "label": "اصلاح موجودی کیف پول توسط اپراتور (با دلیل و دفتر) ممکن باشد"},
    # expiry warnings / customer notices (spec §3.8)
    "expiry_warning_days": {"type": "list_int", "default": [3, 1, 0],
                            "group": "اعلان‌ها",
                            "label": "هشدار انقضا چند روز قبل (با کاما)"},
    "notify_via_app": {"type": "bool", "default": True, "group": "اعلان‌ها",
                       "label": "اعلان داخل اپ"},
    "notify_via_bot": {"type": "bool", "default": True, "group": "اعلان‌ها",
                       "label": "اعلان ربات تلگرام"},
    "notify_via_email": {"type": "bool", "default": True, "group": "اعلان‌ها",
                         "label": "اعلان ایمیل"},
    "operator_alert_telegram": {"type": "bool", "default": True, "group": "اعلان‌ها",
                                "label": "هشدار اپراتور در تلگرام (جدا از ربات مشتری)"},
    # resellers (spec §3.6)
    "reseller_enabled": {"type": "bool", "default": True, "group": "نماینده‌ها",
                         "label": "نماینده فعال باشد"},
    "reseller_group_buy_max": {"type": "int", "default": 50, "group": "نماینده‌ها",
                               "label": "حداکثر خرید گروهی در یک فاکتور",
                               "min": 1, "max": 500},
    "reseller_restricted_keeps_customers": {"type": "bool", "default": True,
                                            "group": "نماینده‌ها",
                                            "label": "محدودشدن نماینده مشتری‌های موجود را قطع نکند"},
    # section 5: reseller caps / pricing / linking (spec §3.6); every
    # knob operator-configurable, per-reseller caps override defaults
    "reseller_default_max_customers": {"type": "int", "default": 0,
                                       "group": "نماینده‌ها",
                                       "label": "سقف پیش‌فرض مشتری هر نماینده (۰=بدون سقف؛ سقف خود نماینده مقدم است)",
                                       "min": 0, "max": 100000},
    "reseller_default_min_volume_gb": {"type": "float", "default": 0,
                                       "group": "نماینده‌ها",
                                       "label": "حداقل حجم پلن مجاز نماینده پیش‌فرض (گیگ، ۰=بدون حد)",
                                       "min": 0, "max": 100000},
    "reseller_default_max_volume_gb": {"type": "float", "default": 0,
                                       "group": "نماینده‌ها",
                                       "label": "حداکثر حجم پلن مجاز نماینده پیش‌فرض (گیگ، ۰=بدون سقف)",
                                       "min": 0, "max": 100000},
    "reseller_default_min_duration_days": {"type": "int", "default": 0,
                                           "group": "نماینده‌ها",
                                           "label": "حداقل مدت پلن مجاز نماینده پیش‌فرض (روز، ۰=بدون حد)",
                                           "min": 0, "max": 3650},
    "reseller_default_max_duration_days": {"type": "int", "default": 0,
                                           "group": "نماینده‌ها",
                                           "label": "حداکثر مدت پلن مجاز نماینده پیش‌فرض (روز، ۰=بدون سقف)",
                                           "min": 0, "max": 3650},
    "reseller_default_discount_percent": {"type": "float", "default": 0,
                                          "group": "نماینده‌ها",
                                          "label": "تخفیف خرید نماینده پیش‌فرض (٪، جدا از وفاداری؛ برای هر نماینده قابل تغییر)",
                                          "min": 0, "max": 100},
    "reseller_discount_stack_with_loyalty": {"type": "bool", "default": True,
                                             "group": "نماینده‌ها",
                                             "label": "تخفیف نماینده با وفاداری جمع شود (خاموش=فقط بزرگ‌تر)"},
    "reseller_allow_discount_codes": {"type": "bool", "default": False,
                                      "group": "نماینده‌ها",
                                      "label": "نماینده در خرید گروهی/مشتری لینک‌شده کد تخفیف هم بزند"},
    "reseller_allow_card_remainder": {"type": "bool", "default": False,
                                      "group": "نماینده‌ها",
                                      "label": "اگر موجودی نماینده کافی نبود، باقی با کارت‌به‌کارت پرداخت شود (خاموش=فقط از موجودی)"},
    "reseller_bulk_min": {"type": "int", "default": 1, "group": "نماینده‌ها",
                          "label": "حداقل خرید گروهی در یک فاکتور",
                          "min": 1, "max": 500},
    "reseller_bulk_username_prefix": {"type": "str", "default": "r",
                                      "group": "نماینده‌ها",
                                      "label": "پیشوند یوزرنیم حساب‌های گروهی"},
    "reseller_bulk_password_length": {"type": "int", "default": 12,
                                      "group": "نماینده‌ها",
                                      "label": "طول رمز حساب‌های گروهی",
                                      "min": 8, "max": 64},
    "reseller_bulk_password_reveal": {"type": "bool", "default": True,
                                      "group": "نماینده‌ها",
                                      "label": "نماینده فهرست یوزرنیم/رمز حساب‌های گروهی را در صفحه‌اش ببیند"},
    "reseller_link_requires_approval": {"type": "bool", "default": False,
                                        "group": "نماینده‌ها",
                                        "label": "لینک مشتری به نماینده نیازمند تأیید خود مشتری باشد"},
    "reseller_customer_can_unlink": {"type": "bool", "default": True,
                                     "group": "نماینده‌ها",
                                     "label": "مشتری بتواند خودش لینک نماینده را قطع کند"},
    "reseller_allow_link_reseller": {"type": "bool", "default": False,
                                     "group": "نماینده‌ها",
                                     "label": "یک نماینده بتواند مشتری نماینده دیگر شود"},
    "reseller_allow_topup": {"type": "bool", "default": True,
                             "group": "نماینده‌ها",
                             "label": "نماینده برای مشتری لینک‌شده افزودن حجم هم بخرد"},
    "reseller_allow_plan_change": {"type": "bool", "default": True,
                                   "group": "نماینده‌ها",
                                   "label": "نماینده برای مشتری لینک‌شده تغییر پلن هم بخرد"},
    "reseller_spend_counts_for": {"type": "str", "default": "payer",
                                  "group": "نماینده‌ها",
                                  "label": "خرید نماینده در وفاداری چه کسی حساب شود: payer=نماینده، beneficiary=مشتری، both=هر دو",
                                  "choices": ["payer", "beneficiary", "both"]},
    "reseller_empty_plans_means_all": {"type": "bool", "default": False,
                                       "group": "نماینده‌ها",
                                       "label": "نماینده بدون پلن واگذارشده همه پلن‌ها را بفروشد (خاموش=هیچ پلنی؛ پیش‌فرض امن)"},
    "reseller_restricted_blocks_personal": {"type": "bool", "default": False,
                                            "group": "نماینده‌ها",
                                            "label": "نماینده محدود خرید شخصی خودش را هم نتواند انجام دهد"},
    "reseller_notify_customer_on_payment": {"type": "bool", "default": True,
                                            "group": "نماینده‌ها",
                                            "label": "وقتی نماینده برای مشتری لینک‌شده پرداخت کرد به مشتری اعلان برود"},
    # registration / account (spec §3.1/§3.9)
    "registration_open": {"type": "bool", "default": True, "group": "حساب مشتری",
                          "label": "ثبت‌نام باز باشد"},
    "password_min_length": {"type": "int", "default": 8, "group": "حساب مشتری",
                            "label": "حداقل طول رمز مشتری", "min": 6, "max": 64},
    "app_password_reveal_seconds": {"type": "int", "default": 30, "group": "حساب مشتری",
                                    "label": "نمایش رمز اپ (ثانیه)", "min": 5, "max": 300},
    "default_device_limit": {"type": "int", "default": 2, "group": "حساب مشتری",
                             "label": "سقف دستگاه پیش‌فرض", "min": 1, "max": 100},
    # connection / sync / queue (spec §1.2)
    "sync_interval_seconds": {"type": "int", "default": 300, "group": "اتصال و همگام‌سازی",
                              "label": "فاصله همگام‌سازی با پنل اصلی (ثانیه)",
                              "min": 30, "max": 86400},
    "outbox_max_attempts": {"type": "int", "default": 12, "group": "اتصال و همگام‌سازی",
                            "label": "حداکثر تلاش صف فرمان", "min": 1, "max": 100},
    "outbox_alert_after_minutes": {"type": "int", "default": 15,
                                   "group": "اتصال و همگام‌سازی",
                                   "label": "هشدار اپراتور اگر فرمان این‌قدر دقیقه ماند",
                                   "min": 1, "max": 1440},
    "timezone": {"type": "str", "default": "Asia/Tehran", "group": "اتصال و همگام‌سازی",
                 "label": "منطقه زمانی نمایش"},
    "currency_label": {"type": "str", "default": "تومان", "group": "اتصال و همگام‌سازی",
                       "label": "واحد پول"},
    "shop_name": {"type": "str", "default": "", "group": "اتصال و همگام‌سازی",
                  "label": "نام فروشگاه (نمایش به مشتری)"},
    "support_username": {"type": "str", "default": "", "group": "اتصال و همگام‌سازی",
                         "label": "یوزرنیم پشتیبانی تلگرام"},
    "forced_channel": {"type": "str", "default": "", "group": "اتصال و همگام‌سازی",
                       "label": "کانال اجباری تلگرام (خالی=ندارد)"},
    # section 2: registration / orders / receipts (spec §3.1/§3.3/§3.4/§4)
    "gmail_only_registration": {"type": "bool", "default": True,
                                "group": "حساب مشتری",
                                "label": "ثبت‌نام فقط با جیمیل"},
    "email_verification_required": {"type": "bool", "default": False,
                                    "group": "حساب مشتری",
                                    "label": "تأیید ایمیل با کد قبل از خرید (نیازمند SMTP)"},
    "google_oauth_client_id": {"type": "str", "default": "",
                               "group": "حساب مشتری",
                               "label": "شناسه ورود با گوگل (OAuth، خالی=غیرفعال)"},
    "customer_session_days": {"type": "int", "default": 30,
                              "group": "حساب مشتری",
                              "label": "مدت نشست مشتری (روز)", "min": 1, "max": 365},
    "customer_login_max_attempts": {"type": "int", "default": 10,
                                    "group": "حساب مشتری",
                                    "label": "حداکثر تلاش ورود مشتری در ۱۰ دقیقه",
                                    "min": 3, "max": 100},
    "receipt_max_mb": {"type": "int", "default": 5, "group": "سفارش و رسید",
                       "label": "حداکثر حجم عکس رسید (مگابایت)",
                       "min": 1, "max": 20},
    "duplicate_receipt_action": {"type": "str", "default": "warn",
                                 "group": "سفارش و رسید",
                                 "label": "رسید تکراری: warn=هشدار و تأیید با عبور صریح اپراتور، block=مسدود",
                                 "choices": ["warn", "block"]},
    "require_reject_reason": {"type": "bool", "default": True,
                              "group": "سفارش و رسید",
                              "label": "دلیل رد سفارش اجباری باشد"},
    "receipt_reupload_extend_hours": {"type": "int", "default": 24,
                                      "group": "سفارش و رسید",
                                      "label": "تمدید مهلت سفارش پس از رد و ارسال رسید تازه (ساعت)",
                                      "min": 1, "max": 720},
    "order_code_prefix": {"type": "str", "default": "ORD",
                          "group": "سفارش و رسید",
                          "label": "پیشوند کد پیگیری سفارش"},
    "renewal_enabled": {"type": "bool", "default": True,
                        "group": "سفارش و رسید", "label": "تمدید فعال باشد"},
    "topup_enabled": {"type": "bool", "default": True,
                      "group": "سفارش و رسید",
                      "label": "افزودن حجم فوری فعال باشد"},
    "plan_change_enabled": {"type": "bool", "default": True,
                            "group": "سفارش و رسید",
                            "label": "تغییر پلن فعال باشد"},
    "volume_warning_percent": {"type": "int", "default": 90,
                               "group": "اعلان‌ها",
                               "label": "هشدار اتمام حجم در چند درصد مصرف (۰=خاموش)",
                               "min": 0, "max": 100},
    # outgoing mail for verification / recovery / expiry warnings; the SMTP
    # password is stored encrypted separately, never in settings plaintext.
    "smtp_host": {"type": "str", "default": "", "group": "ایمیل خروجی",
                  "label": "سرور SMTP (خالی=ایمیل غیرفعال)"},
    "smtp_port": {"type": "int", "default": 587, "group": "ایمیل خروجی",
                  "label": "پورت SMTP", "min": 1, "max": 65535},
    "smtp_username": {"type": "str", "default": "", "group": "ایمیل خروجی",
                      "label": "نام کاربری SMTP"},
    "smtp_from": {"type": "str", "default": "", "group": "ایمیل خروجی",
                  "label": "فرستنده ایمیل"},
    "smtp_use_tls": {"type": "bool", "default": True, "group": "ایمیل خروجی",
                     "label": "STARTTLS برای SMTP"},
    # section 7: Telegram bot + mini-app + operator alerts (spec §7/§5).
    # The bot token / alert token are NOT settings: they live encrypted
    # in bot_config, entered on the bot page, never logged.
    "bot_enabled": {"type": "bool", "default": True, "group": "ربات تلگرام",
                    "label": "ربات تلگرام فعال باشد (نصب از صفحه ربات)"},
    "bot_autostart": {"type": "bool", "default": True, "group": "ربات تلگرام",
                      "label": "بعد از نصب/ری‌استارت پنل، ربات خودکار روشن شود"},
    "bot_api_base_url": {"type": "str", "default": "https://api.telegram.org",
                         "group": "ربات تلگرام",
                         "label": "آدرس API تلگرام (پیشرفته؛ پیش‌فرض رسمی)"},
    "bot_poll_timeout_seconds": {"type": "int", "default": 25,
                                 "group": "ربات تلگرام",
                                 "label": "مهلت دریافت پیام ربات (ثانیه)",
                                 "min": 0, "max": 60},
    "bot_welcome_text": {"type": "str", "default": "",
                         "group": "ربات تلگرام",
                         "label": "متن خوش‌آمد ربات (خالی=متن پیش‌فرض)"},
    "bot_help_text": {"type": "str", "default": "", "group": "ربات تلگرام",
                      "label": "متن راهنمای ربات (خالی=متن پیش‌فرض)"},
    "bot_require_channel_join": {"type": "bool", "default": True,
                                 "group": "ربات تلگرام",
                                 "label": "عضویت در کانال اجباری برای استفاده از ربات (ربات باید ادمین کانال باشد)"},
    "bot_channel_check_fail_open": {"type": "bool", "default": False,
                                    "group": "ربات تلگرام",
                                    "label": "اگر بررسی عضویت کانال خطا داد، مشتری رد شود (روشن) یا بسته بماند (خاموش)"},
    "bot_allow_register": {"type": "bool", "default": True,
                           "group": "ربات تلگرام",
                           "label": "ثبت‌نام حساب تازه داخل ربات"},
    "bot_allow_login_link": {"type": "bool", "default": True,
                             "group": "ربات تلگرام",
                             "label": "ورود و وصل‌کردن حساب موجود به ربات"},
    "bot_allow_unlink": {"type": "bool", "default": True,
                         "group": "ربات تلگرام",
                         "label": "مشتری بتواند حسابش را از ربات جدا کند"},
    "bot_delete_password_messages": {"type": "bool", "default": True,
                                     "group": "ربات تلگرام",
                                     "label": "پیام رمز مشتری در ربات بلافاصله حذف شود"},
    "bot_buy_enabled": {"type": "bool", "default": True,
                        "group": "ربات تلگرام", "label": "خرید پلن داخل ربات"},
    "bot_renew_enabled": {"type": "bool", "default": True,
                          "group": "ربات تلگرام", "label": "تمدید داخل ربات"},
    "bot_receipt_upload_enabled": {"type": "bool", "default": True,
                                   "group": "ربات تلگرام",
                                   "label": "ارسال عکس رسید داخل ربات"},
    "bot_app_password_enabled": {"type": "bool", "default": True,
                                 "group": "ربات تلگرام",
                                 "label": "نمایش رمز اپ در ربات (خودحذف‌شونده)"},
    "bot_app_password_delete_seconds": {"type": "int", "default": 30,
                                        "group": "ربات تلگرام",
                                        "label": "پیام رمز اپ بعد از چند ثانیه حذف شود",
                                        "min": 5, "max": 600},
    "app_password_length": {"type": "int", "default": 12,
                            "group": "حساب مشتری",
                            "label": "طول رمز اپ ساخته‌شده",
                            "min": 8, "max": 64},
    "app_password_rotate_revokes_sub": {"type": "bool", "default": True,
                                        "group": "حساب مشتری",
                                        "label": "ساخت رمز اپ تازه، لینک اشتراک قبلی را باطل کند"},
    "bot_support_enabled": {"type": "bool", "default": True,
                            "group": "ربات تلگرام",
                            "label": "پشتیبانی و تیکت داخل ربات"},
    "bot_miniapp_button_enabled": {"type": "bool", "default": True,
                                   "group": "ربات تلگرام",
                                   "label": "دکمه مینی‌اپ در منوی ربات"},
    "bot_session_timeout_minutes": {"type": "int", "default": 30,
                                    "group": "ربات تلگرام",
                                    "label": "مهلت نیمه‌کاره ماندن گفت‌وگوی ربات (دقیقه)",
                                    "min": 1, "max": 1440},
    "bot_rate_limit_per_minute": {"type": "int", "default": 30,
                                  "group": "ربات تلگرام",
                                  "label": "حداکثر پیام هر کاربر ربات در دقیقه (۰=بدون حد)",
                                  "min": 0, "max": 1000},
    "miniapp_enabled": {"type": "bool", "default": True, "group": "مینی‌اپ",
                        "label": "مینی‌اپ تلگرام فعال باشد"},
    "miniapp_public_url": {"type": "str", "default": "", "group": "مینی‌اپ",
                           "label": "آدرس عمومی مینی‌اپ (خالی=دامنه همین پنل فروش + /miniapp)"},
    "miniapp_initdata_max_age_seconds": {"type": "int", "default": 86400,
                                         "group": "مینی‌اپ",
                                         "label": "حداکثر عمر امضای ورود مینی‌اپ (ثانیه)",
                                         "min": 60, "max": 604800},
    "miniapp_trial_enabled": {"type": "bool", "default": True,
                              "group": "مینی‌اپ",
                              "label": "تست رایگان داخل مینی‌اپ"},
    "miniapp_buy_enabled": {"type": "bool", "default": True,
                            "group": "مینی‌اپ", "label": "خرید و رسید داخل مینی‌اپ"},
    "alert_new_order": {"type": "bool", "default": True,
                        "group": "هشدار اپراتور",
                        "label": "هشدار سفارش تازه"},
    "alert_new_receipt": {"type": "bool", "default": True,
                          "group": "هشدار اپراتور",
                          "label": "هشدار رسید تازه (در انتظار تأیید)"},
    "alert_main_disconnect": {"type": "bool", "default": True,
                              "group": "هشدار اپراتور",
                              "label": "هشدار قطع اتصال به پنل اصلی و وصل‌شدن دوباره"},
    "alert_outbox_error": {"type": "bool", "default": True,
                           "group": "هشدار اپراتور",
                           "label": "هشدار خطای نهایی صف فرمان"},
    "alert_daily_summary": {"type": "bool", "default": True,
                            "group": "هشدار اپراتور",
                            "label": "خلاصه روزانه فروش و انقضاها"},
    "alert_daily_summary_time": {"type": "str", "default": "09:00",
                                 "group": "هشدار اپراتور",
                                 "label": "ساعت خلاصه روزانه (HH:MM، منطقه زمانی تنظیمات)"},
    "alert_trial_claimed": {"type": "bool", "default": False,
                            "group": "هشدار اپراتور",
                            "label": "هشدار تست رایگان تازه"},
    "alert_new_ticket": {"type": "bool", "default": True,
                         "group": "هشدار اپراتور",
                         "label": "هشدار تیکت پشتیبانی تازه"},
    "alert_retry_max": {"type": "int", "default": 5,
                        "group": "هشدار اپراتور",
                        "label": "حداکثر تلاش ارسال هر هشدار",
                        "min": 1, "max": 50},
    # section 8: app API + config delivery (spec §1.3/§3.9/§9.8).
    # the operator ruling: EVERY knob configurable here, sane defaults.
    "app_api_enabled": {"type": "bool", "default": True,
                        "group": "اپ موبایل",
                        "label": "API اپ موبایل فعال باشد"},
    "app_min_client_version": {"type": "str", "default": "1.0.0",
                               "group": "اپ موبایل",
                               "label": "حداقل نسخه اپ (اپ قدیمی‌تر پیام «به‌روزرسانی کن» می‌گیرد)"},
    "app_latest_version": {"type": "str", "default": "1.5.0",
                           "group": "اپ موبایل",
                           "label": "آخرین نسخه اپ اندروید (به‌روزرسانی داخل اپ)"},
    "app_latest_code": {"type": "int", "default": 23,
                        "group": "اپ موبایل",
                        "label": "کد آخرین نسخه اپ (versionCode)",
                        "min": 1, "max": 100000},
    "app_update_url": {"type": "str", "default": "",
                       "group": "اپ موبایل",
                       "label": "لینک دانلود APK (خالی = فایل app-update.apk کنار داده‌های پنل فروش)"},
    "app_update_changelog_fa": {"type": "str",
        "default": "اصلاح عمیق پایداری گیمینگ: مسیر UDP، استک تونل و تنظیمات پروتکل‌ها؛ به‌روزرسانی داخل اپ فعال شد.",
        "group": "اپ موبایل",
        "label": "تغییرات آخرین نسخه اپ (فارسی، برای نمایش در اپ)"},
    "app_update_forced": {"type": "bool", "default": False,
                          "group": "اپ موبایل",
                          "label": "به‌روزرسانی اجباری باشد"},
    "app_register_enabled": {"type": "bool", "default": True,
                             "group": "اپ موبایل",
                             "label": "ثبت‌نام با جیمیل داخل اپ"},
    "app_expired_can_login": {"type": "bool", "default": True,
                              "group": "اپ موبایل",
                              "label": "کاربر منقضی/تمام‌شده قفل نشود: ورود و دیدن مصرف و خرید آزاد، فقط کانفیگ ممنوع (قانون مشخصات)"},
    "app_access_token_minutes": {"type": "int", "default": 15,
                                 "group": "اپ موبایل",
                                 "label": "عمر توکن دسترسی اپ (دقیقه)",
                                 "min": 1, "max": 1440},
    "app_refresh_token_days": {"type": "int", "default": 30,
                               "group": "اپ موبایل",
                               "label": "عمر توکن تمدید اپ (روز، چرخشی و مقید به دستگاه)",
                               "min": 1, "max": 365},
    "app_refresh_reuse_revokes_all": {"type": "bool", "default": True,
                                      "group": "اپ موبایل",
                                      "label": "استفاده دوباره از توکن تمدید قدیمی = ابطال همه نشست‌های اپ (کشف سرقت)"},
    "app_config_grant_seconds": {"type": "int", "default": 60,
                                 "group": "اپ موبایل",
                                 "label": "عمر بلیت یک‌بارمصرف تحویل کانفیگ (ثانیه)",
                                 "min": 10, "max": 3600},
    "app_config_cache_seconds": {"type": "int", "default": 3600,
                                 "group": "اپ موبایل",
                                 "label": "اپ کانفیگ تحویل‌شده را حداکثر چند ثانیه نگه دارد",
                                 "min": 60, "max": 86400},
    "app_device_cap_default": {"type": "int", "default": 0,
                               "group": "اپ موبایل",
                               "label": "سقف دستگاه اپ (۰=از پلن/اشتراک، وگرنه سقف پیش‌فرض حساب)",
                               "min": 0, "max": 100},
    "app_device_hard_cap": {"type": "int", "default": 10,
                            "group": "اپ موبایل",
                            "label": "سقف سخت دستگاه اپ برای هر حساب",
                            "min": 1, "max": 100},
    "app_device_replace_allowed": {"type": "bool", "default": True,
                                   "group": "اپ موبایل",
                                   "label": "هنگام پر بودن سقف دستگاه، ورود با حذف یک دستگاه قدیمی ممکن باشد"},
    "app_trial_enabled": {"type": "bool", "default": True,
                          "group": "اپ موبایل",
                          "label": "تست رایگان داخل اپ (یک‌بار برای هر گوشی)"},
    "app_buy_enabled": {"type": "bool", "default": True,
                        "group": "اپ موبایل",
                        "label": "خرید/تمدید و آپلود رسید داخل اپ"},
    "app_wallet_enabled": {"type": "bool", "default": True,
                           "group": "اپ موبایل",
                           "label": "کیف پول و دفتر تراکنش داخل اپ"},
    "app_invite_enabled": {"type": "bool", "default": True,
                           "group": "اپ موبایل",
                           "label": "دعوت و درآمد داخل اپ"},
    "app_ticket_enabled": {"type": "bool", "default": True,
                           "group": "اپ موبایل",
                           "label": "تیکت پشتیبانی داخل اپ"},
    "app_ticket_attachment_max_mb": {"type": "int", "default": 5,
                                     "group": "اپ موبایل",
                                     "label": "حداکثر حجم عکس پیوست تیکت (مگابایت)",
                                     "min": 1, "max": 20},
    "app_app_password_enabled": {"type": "bool", "default": True,
                                 "group": "اپ موبایل",
                                 "label": "رمز اپ جدا داخل اپ (نمایش زمان‌دار)"},
    "app_password_rotate_revokes_tokens": {"type": "bool", "default": True,
                                           "group": "اپ موبایل",
                                           "label": "ساخت رمز اپ تازه، همه توکن‌های اپ را باطل کند"},
    "app_password_rotate_keep_current": {"type": "bool", "default": False,
                                         "group": "اپ موبایل",
                                         "label": "هنگام چرخش رمز اپ، نشست فعلی زنده بماند"},
    "app_password_rotate_revokes_proxy": {"type": "bool", "default": True,
                                          "group": "اپ موبایل",
                                          "label": "ساخت رمز اپ تازه، سکرت پروکسی تلگرام/وب‌پروکسی را هم عوض کند"},
    "app_server_ping_enabled": {"type": "bool", "default": True,
                                "group": "اپ موبایل",
                                "label": "پینگ سرورها در فهرست اپ اندازه‌گیری شود (از پنل فروش)"},
    "app_server_ping_timeout_ms": {"type": "int", "default": 1500,
                                   "group": "اپ موبایل",
                                   "label": "مهلت اندازه‌گیری پینگ هر سرور (میلی‌ثانیه)",
                                   "min": 100, "max": 10000},
    "app_server_ping_cache_seconds": {"type": "int", "default": 120,
                                      "group": "اپ موبایل",
                                      "label": "کش پینگ سرورها (ثانیه)",
                                      "min": 0, "max": 3600},
    "app_learning_auto_enabled": {"type": "bool", "default": True,
                                  "group": "اپ موبایل",
                                  "label": "حالت خودکار یادگیرنده: آخرین مسیر موفق هر گوشی اول پیشنهاد شود"},
    "app_connection_code_enabled": {"type": "bool", "default": True,
                                    "group": "اپ موبایل",
                                    "label": "کد اتصال کوتاه برای هر دستگاه/سرور و ضمیمه خودکار به تیکت"},
    "app_connection_code_length": {"type": "int", "default": 8,
                                   "group": "اپ موبایل",
                                   "label": "طول کد اتصال کوتاه",
                                   "min": 4, "max": 16},
    "app_mtproto_enabled": {"type": "bool", "default": True,
                            "group": "اپ موبایل",
                            "label": "پروکسی تلگرام (tg://proxy) با سکرت مخصوص مشتری در اپ"},
    "app_webproxy_enabled": {"type": "bool", "default": True,
                             "group": "اپ موبایل",
                             "label": "وب‌پروکسی تلگرام (tg://webproxy) با سکرت مخصوص مشتری در اپ"},
    "app_windows_protocols_visible": {"type": "bool", "default": True,
                                      "group": "اپ موبایل",
                                      "label": "پروتکل‌های فقط-ویندوز در اپ با برچسب روشن دیده شوند (خاموش=پنهان)"},
    "app_expired_show_servers": {"type": "bool", "default": False,
                                 "group": "اپ موبایل",
                                 "label": "کاربر منقضی فهرست سرورها را خاکستری ببیند (بدون هیچ کانفیگ/سکرت)"},
    "app_withhold_daily_capped": {"type": "bool", "default": True,
                                  "group": "اپ موبایل",
                                  "label": "با تمام‌شدن سقف روزانه، کانفیگ تا فردا تحویل داده نشود"},
    "app_profile_live_sync": {"type": "bool", "default": True,
                              "group": "اپ موبایل",
                              "label": "پروفایل اپ هنگام بازشدن، مصرف را زنده از پنل اصلی بخواند"},
    "app_config_poll_seconds": {"type": "int", "default": 300,
                                "group": "اپ موبایل",
                                "label": "اپ هر چند ثانیه تغییر کانفیگ را چک کند (push فقط «عوض شد» می‌گوید، نه کانفیگ)",
                                "min": 30, "max": 86400},
    # section 9: financial reports (spec §6/§9.9). the operator ruling: every
    # knob configurable, sane defaults.
    "report_default_range_days": {"type": "int", "default": 30,
        "group": "گزارش مالی", "label": "بازه پیش‌فرض گزارش (روز)",
        "min": 1, "max": 3650},
    "report_max_range_days": {"type": "int", "default": 366,
        "group": "گزارش مالی", "label": "حداکثر بازه گزارش (روز)",
        "min": 1, "max": 3650},
    "report_date_basis": {"type": "str", "default": "reviewed_at",
        "group": "گزارش مالی",
        "label": "مبنای تاریخ فروش: reviewed_at=زمان تأیید پرداخت، created_at=زمان ساخت سفارش",
        "choices": ["reviewed_at", "created_at"]},
    "report_count_wallet_charge_as_revenue": {"type": "bool",
        "default": False, "group": "گزارش مالی",
        "label": "شارژ کیف پول هم فروش حساب شود (پیش‌فرض نه: پول ورودی است، فروش وقتی خرج شود حساب می‌شود تا یک تومان دو بار شمرده نشود)"},
    "report_net_subtract_refunds": {"type": "bool", "default": True,
        "group": "گزارش مالی",
        "label": "درآمد خالص = فروش تأییدشده منهای بازپرداخت‌های همان بازه"},
    "report_trial_conversion_window_days": {"type": "int", "default": 30,
        "group": "گزارش مالی",
        "label": "پنجره تبدیل تست به خرید برای نرخ تبدیل هم‌گروه (روز)",
        "min": 1, "max": 3650},
    "report_export_max_rows": {"type": "int", "default": 10000,
        "group": "گزارش مالی", "label": "حداکثر ردیف خروجی اکسل/CSV",
        "min": 100, "max": 1000000},
    "report_export_include_customer_email": {"type": "bool",
        "default": False, "group": "گزارش مالی",
        "label": "ایمیل مشتری در خروجی گزارش بیاید (پیش‌فرض نه: فقط یوزرنیم)"},
    # section 9: full backup / restore (spec §5/§9.9)
    "backup_enabled": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی",
        "label": "بکاپ کامل رمزنگاری‌شده فعال باشد (دیتابیس + رسیدها + تنظیمات ربات)"},
    "backup_schedule_enabled": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی",
        "label": "بکاپ خودکار روزانه (رمز بکاپ زمان‌بندی‌شده را در صفحه بکاپ یک‌بار تنظیم کن؛ رمزنگاری‌شده نگه داشته می‌شود)"},
    "backup_schedule_time": {"type": "str", "default": "03:30",
        "group": "بکاپ و بازیابی",
        "label": "ساعت بکاپ روزانه (HH:MM، منطقه زمانی تنظیمات)"},
    "backup_retention_count": {"type": "int", "default": 14,
        "group": "بکاپ و بازیابی",
        "label": "چند بکاپ زمان‌بندی‌شده نگه داشته شود (۰=بدون سقف تعداد)",
        "min": 0, "max": 1000},
    "backup_retention_days": {"type": "int", "default": 30,
        "group": "بکاپ و بازیابی",
        "label": "بکاپ زمان‌بندی‌شده قدیمی‌تر از چند روز پاک شود (۰=بدون سقف سن)",
        "min": 0, "max": 3650},
    "backup_include_receipts": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی", "label": "عکس رسیدها داخل بکاپ باشد"},
    "backup_include_ticket_attachments": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی", "label": "پیوست تیکت‌ها داخل بکاپ باشد"},
    "backup_include_bot_config": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی",
        "label": "تنظیمات و توکن ربات داخل بکاپ باشد (فقط داخل بکاپ رمزنگاری‌شده)"},
    "backup_include_local_secret": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی",
        "label": "کلید محلی رمزنگاری داخل بکاپ باشد (بدون آن توکن ربات و کلید اتصال بعد از بازیابی خوانا نیست)"},
    "backup_include_sessions": {"type": "bool", "default": False,
        "group": "بکاپ و بازیابی",
        "label": "نشست‌های ورود داخل بکاپ بماند (پیش‌فرض نه: بعد از بازیابی همه دوباره وارد می‌شوند)"},
    "backup_min_passphrase_length": {"type": "int", "default": 10,
        "group": "بکاپ و بازیابی", "label": "حداقل طول رمز بکاپ",
        "min": 6, "max": 128},
    "backup_verify_after_create": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی",
        "label": "بعد از ساخت، بکاپ با همان رمز باز و سلامت دیتابیسش بررسی شود"},
    "backup_restore_max_mb": {"type": "int", "default": 200,
        "group": "بکاپ و بازیابی", "label": "حداکثر حجم فایل بکاپ برای بازیابی (مگابایت)",
        "min": 1, "max": 4096},
    "backup_pre_restore_snapshot": {"type": "bool", "default": True,
        "group": "بکاپ و بازیابی",
        "label": "قبل از بازیابی درجا، از وضعیت فعلی بکاپ گرفته شود"},
    "alert_backup_failed": {"type": "bool", "default": True,
        "group": "هشدار اپراتور", "label": "هشدار شکست بکاپ زمان‌بندی‌شده"},
    "alert_backup_done": {"type": "bool", "default": False,
        "group": "هشدار اپراتور", "label": "هشدار انجام بکاپ زمان‌بندی‌شده"},
    # section 9: roles, sessions, rate limits, headers (spec §5)
    "operator_session_days": {"type": "int", "default": 7,
        "group": "امنیت و نقش‌ها", "label": "عمر نشست اپراتور (روز)",
        "min": 1, "max": 365},
    "operator_session_idle_minutes": {"type": "int", "default": 0,
        "group": "امنیت و نقش‌ها",
        "label": "خروج خودکار اپراتور بعد از چند دقیقه بی‌کاری (۰=خاموش)",
        "min": 0, "max": 100000},
    "operator_login_max_attempts": {"type": "int", "default": 10,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر تلاش ورود اپراتور در پنجره محدودیت",
        "min": 3, "max": 1000},
    "operator_password_min_length": {"type": "int", "default": 10,
        "group": "امنیت و نقش‌ها", "label": "حداقل طول رمز اپراتور",
        "min": 8, "max": 128},
    "operator_support_require_2fa": {"type": "bool", "default": False,
        "group": "امنیت و نقش‌ها",
        "label": "ورود دومرحله‌ای برای نقش پشتیبانی اجباری باشد (مالک همیشه اجباری است)"},
    "operator_accountant_require_2fa": {"type": "bool", "default": True,
        "group": "امنیت و نقش‌ها",
        "label": "ورود دومرحله‌ای برای نقش حسابدار اجباری باشد"},
    "operator_revoke_others_on_login": {"type": "bool", "default": False,
        "group": "امنیت و نقش‌ها",
        "label": "با ورود تازه اپراتور، نشست‌های قبلی همان اپراتور باطل شوند"},
    "security_cookie_secure_mode": {"type": "str", "default": "auto",
        "group": "امنیت و نقش‌ها",
        "label": "پرچم Secure کوکی: auto=فقط روی HTTPS، always=همیشه، never=هرگز",
        "choices": ["auto", "always", "never"]},
    "security_trust_proxy_headers": {"type": "bool", "default": False,
        "group": "امنیت و نقش‌ها",
        "label": "به هدرهای پروکسی (X-Forwarded-For/Proto) اعتماد شود (فقط وقتی پشت پروکسی خودت است)"},
    "security_headers_enabled": {"type": "bool", "default": True,
        "group": "امنیت و نقش‌ها",
        "label": "هدرهای امنیتی وب (CSP و مانند آن) فرستاده شوند"},
    "security_hsts_enabled": {"type": "bool", "default": True,
        "group": "امنیت و نقش‌ها",
        "label": "HSTS روی HTTPS فعال باشد"},
    "security_hsts_max_age_seconds": {"type": "int", "default": 31536000,
        "group": "امنیت و نقش‌ها", "label": "مدت HSTS (ثانیه)",
        "min": 0, "max": 63072000},
    "rate_limit_enabled": {"type": "bool", "default": True,
        "group": "امنیت و نقش‌ها",
        "label": "محدودیت نرخ روی همه مسیرهای عمومی فعال باشد"},
    "rate_limit_window_seconds": {"type": "int", "default": 60,
        "group": "امنیت و نقش‌ها", "label": "پنجره محدودیت نرخ (ثانیه)",
        "min": 5, "max": 86400},
    "rate_public_per_window": {"type": "int", "default": 300,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر درخواست عمومی هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_auth_per_window": {"type": "int", "default": 30,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر تلاش ورود/ثبت‌نام/بازیابی هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_customer_api_per_window": {"type": "int", "default": 300,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر درخواست API مشتری/وب هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_app_api_per_window": {"type": "int", "default": 600,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر درخواست API اپ هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_miniapp_per_window": {"type": "int", "default": 300,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر درخواست مینی‌اپ هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_upload_per_window": {"type": "int", "default": 30,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر آپلود رسید/پیوست هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_operator_per_window": {"type": "int", "default": 1200,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر درخواست اپراتور واردشده هر آی‌پی در پنجره (۰=بدون حد)",
        "min": 0, "max": 1000000},
    "rate_healthz_exempt": {"type": "bool", "default": True,
        "group": "امنیت و نقش‌ها",
        "label": "مسیر سلامت (/healthz) از محدودیت نرخ معاف باشد"},
    "security_max_body_mb": {"type": "int", "default": 1,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر حجم بدنه درخواست معمولی (مگابایت)",
        "min": 1, "max": 100},
    "security_max_upload_mb": {"type": "int", "default": 25,
        "group": "امنیت و نقش‌ها",
        "label": "حداکثر حجم آپلود (رسید/پیوست/بکاپ، مگابایت)",
        "min": 1, "max": 4096},
    "audit_retention_days": {"type": "int", "default": 0,
        "group": "امنیت و نقش‌ها",
        "label": "لاگ ممیزی قدیمی‌تر از چند روز در نگهداری دوره‌ای پاک شود (۰=برای همیشه بماند)",
        "min": 0, "max": 36500},
    # section 9: privacy (spec §3.11)
    "account_deletion_enabled": {"type": "bool", "default": True,
        "group": "حریم خصوصی", "label": "مشتری بتواند حذف حساب بخواهد"},
    "account_deletion_requires_password": {"type": "bool", "default": True,
        "group": "حریم خصوصی", "label": "حذف حساب با واردکردن رمز تأیید شود"},
    "account_deletion_block_if_wallet_balance": {"type": "bool",
        "default": True, "group": "حریم خصوصی",
        "label": "اگر موجودی کیف پول دارد حذف حساب بسته باشد تا اول تکلیف پول روشن شود"},
    "account_deletion_block_if_pending_order": {"type": "bool",
        "default": True, "group": "حریم خصوصی",
        "label": "اگر سفارش در انتظار بررسی دارد حذف حساب بسته باشد"},
    "account_deletion_delete_receipt_files": {"type": "bool",
        "default": True, "group": "حریم خصوصی",
        "label": "عکس رسیدها هنگام حذف حساب پاک شوند (هش رسید برای دفاع می‌ماند)"},
    "account_deletion_delete_ticket_content": {"type": "bool",
        "default": True, "group": "حریم خصوصی",
        "label": "متن و پیوست تیکت‌ها هنگام حذف حساب پاک شوند"},
    "account_deletion_trial_block_scope": {"type": "str",
        "default": "if_trial_used", "group": "حریم خصوصی",
        "label": "دفاع تست بعد از حذف حساب: if_trial_used=فقط اگر تست گرفته بود، always=همیشه، never=هرگز (هش جیمیل/دستگاه نگه داشته می‌شود)",
        "choices": ["if_trial_used", "always", "never"]},
    "account_deletion_allow_reregister": {"type": "bool", "default": True,
        "group": "حریم خصوصی",
        "label": "با همان جیمیل بعد از حذف، حساب تازه ساخته شود (تست دوباره طبق قانون بالا بسته می‌ماند)"},
    "data_export_enabled": {"type": "bool", "default": True,
        "group": "حریم خصوصی",
        "label": "خروجی داده مشتری (سفارش‌ها و تراکنش‌ها) ممکن باشد"},
    "dashboard_show_setup_checklist": {"type": "bool", "default": True,
        "group": "داشبورد و راه‌اندازی",
        "label": "چک‌لیست راه‌اندازی فروشگاه در داشبورد نشان داده شود (کارت، پلن، ربات، بکاپ روزانه)"},
    "customer_connect_help_text": {"type": "str",
        "default": "با همین یوزرنیم و رمزی که موقع ثبت‌نام انتخاب کردی وارد اپ شو؛ یوزرنیم و رمز تو همان اشتراک توست و کانفیگ‌ها خودکار داخل اپ می‌آیند. در ربات تلگرام فروشگاه هم با همان حساب می‌توانی وضعیت و رمز اپ را ببینی.",
        "group": "داشبورد و راه‌اندازی",
        "label": "متن راهنمای اتصال برای مشتری دارای اشتراک فعال (صفحه حساب من)"},
    "data_export_include_tickets": {"type": "bool", "default": True,
        "group": "حریم خصوصی", "label": "تیکت‌ها در خروجی داده مشتری باشند"}

}


def validate_setting(key: str, value):
    spec = SETTINGS_SCHEMA[key]
    t = spec["type"]
    if t == "bool":
        if isinstance(value, str):
            value = value.lower() in ("1", "true", "on", "yes")
        return bool(value)
    if t == "int":
        value = int(value)
    elif t == "float":
        value = float(value)
        if value == int(value):
            value = int(value)
    elif t == "str":
        value = str(value).strip()[:500]
        if "choices" in spec and value not in spec["choices"]:
            raise ValueError(
                f"«{spec['label']}» باید یکی از این‌ها باشد: "
                + "، ".join(spec["choices"]))
        return value
    elif t == "list_int":
        if isinstance(value, str):
            value = [x.strip() for x in re.split(r"[,،\s]+", value) if x.strip()]
        try:
            value = sorted({int(x) for x in value})
        except (TypeError, ValueError):
            raise ValueError(
                f"«{spec['label']}» باید فهرستی از عددها با کاما باشد.")
        lo = int(spec.get("item_min", 0))
        hi = int(spec.get("item_max", 3650))
        if not value or any(x < lo or x > hi for x in value):
            raise ValueError(
                f"«{spec['label']}» نامعتبر است؛ هر عدد باید بین "
                f"{lo} و {hi} باشد و فهرست خالی نباشد.")
        return value
    elif t == "json":
        if isinstance(value, str):
            value = json.loads(value)
        if not isinstance(value, list) or not value:
            raise ValueError(
                f"«{spec['label']}» باید فهرست JSON غیرخالی باشد.")
        for row in value:
            if not isinstance(row, dict) or "percent" not in row:
                raise ValueError(
                    f"«{spec['label']}»: هر پله باید percent داشته باشد.")
            if not (0 <= float(row["percent"]) <= 100):
                raise ValueError(
                    f"«{spec['label']}»: درصد باید بین ۰ و ۱۰۰ باشد.")
        if key == "invite_commission_tiers":
            seen = set()
            for row in value:
                buyers = int(row.get("buyers", -1))
                if buyers < 1 or buyers in seen:
                    raise ValueError(
                        "invite_commission_tiers: buyers must be >=1 "
                        "and unique")
                seen.add(buyers)
            value = sorted(value, key=lambda r: int(r["buyers"]))
        if key == "loyalty_tiers":
            seen = set()
            for row in value:
                spent = int(row.get("spent_toman", -1))
                if spent < 0 or spent in seen:
                    raise ValueError(
                        "loyalty_tiers: spent_toman must be >=0 and unique")
                seen.add(spent)
            value = sorted(value, key=lambda r: int(r["spent_toman"]))
        return value
    if "min" in spec and value < spec["min"]:
        raise ValueError(
            f"«{spec['label']}» کمتر از حداقل مجاز ({spec['min']}) است.")
    if "max" in spec and value > spec["max"]:
        raise ValueError(
            f"«{spec['label']}» بیشتر از حداکثر مجاز ({spec['max']}) است.")
    return value


# ------------------------------------------------------------------- crypto
def _secret_key(data_dir: Path) -> bytes:
    p = data_dir / ".secret"
    if p.exists():
        return bytes.fromhex(p.read_text().strip())
    key = secrets.token_bytes(32)
    p.write_text(key.hex())
    os.chmod(p, 0o600)
    return key


def encrypt_secret(key: bytes, plaintext: str) -> str:
    """HMAC-CTR stream + HMAC tag (stdlib-only authenticated encryption)."""
    nonce = secrets.token_bytes(16)
    data = plaintext.encode()
    stream = b""
    counter = 0
    while len(stream) < len(data):
        stream += hmac.new(key, nonce + struct.pack(">I", counter),
                           hashlib.sha256).digest()
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + cipher).decode()


def decrypt_secret(key: bytes, blob: str) -> str:
    raw = base64.b64decode(blob)
    nonce, tag, cipher = raw[:16], raw[16:48], raw[48:]
    expect = hmac.new(key, b"tag" + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError("secret integrity check failed")
    stream = b""
    counter = 0
    while len(stream) < len(cipher):
        stream += hmac.new(key, nonce + struct.pack(">I", counter),
                           hashlib.sha256).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return f"scrypt${salt.hex()}${dk.hex()}"


def check_password(password: str, stored: str) -> bool:
    try:
        _, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex),
                            n=16384, r=8, p=1)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


def totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret_b32: str, at: float | None = None) -> str:
    counter = int((at or time.time()) // 30)
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code:06d}"


def totp_verify(secret_b32: str, code: str) -> bool:
    code = re.sub(r"\D", "", code or "")
    if len(code) != 6:
        return False
    now = time.time()
    return any(hmac.compare_digest(totp_code(secret_b32, now + d), code)
               for d in (-30, 0, 30))


# ------------------------------------------- section 8: app config crypto
# Server-locked delivery (spec §1.3, V2Box model): configs exist only on
# the main panel; the sales panel fetches them through the bridge and
# delivers them inside an envelope bound to ONE enrolled device. The
# device generates an X25519 keypair (private key never leaves the
# phone / keystore); each delivery uses a fresh ephemeral keypair, an
# HKDF-SHA256 key schedule, an HMAC-SHA256-CTR stream and an
# encrypt-then-MAC tag, with the customer/device/grant/revision bound
# as AAD. Stdlib-only, so the same code is the reference client the
# native app implements. RFC 7748 X25519, test-vector pinned in tests.
APP_API_VERSION = "1"
_X25519_P = 2 ** 255 - 19
_X25519_A24 = 121665


def _x25519(scalar: bytes, u_bytes: bytes) -> bytes:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    n = int.from_bytes(k, "little")
    x1 = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        bit = (n >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % _X25519_P
        aa = a * a % _X25519_P
        b = (x2 - z2) % _X25519_P
        bb = b * b % _X25519_P
        e = (aa - bb) % _X25519_P
        c = (x3 + z3) % _X25519_P
        d = (x3 - z3) % _X25519_P
        da = d * a % _X25519_P
        cb = c * b % _X25519_P
        x3 = (da + cb) ** 2 % _X25519_P
        z3 = x1 * (da - cb) ** 2 % _X25519_P
        x2 = aa * bb % _X25519_P
        z2 = e * (aa + _X25519_A24 * e) % _X25519_P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = x2 * pow(z2, _X25519_P - 2, _X25519_P) % _X25519_P
    return result.to_bytes(32, "little")


def x25519_keypair() -> tuple[bytes, bytes]:
    """(private, public) — reference-client helper for the native app."""
    private = secrets.token_bytes(32)
    public = _x25519(private, (9).to_bytes(32, "little"))
    return private, public


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes,
                 length: int = 64) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]),
                         hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _app_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
    stream, counter = b"", 0
    while len(stream) < len(data):
        stream += hmac.new(key, nonce + struct.pack(">I", counter),
                           hashlib.sha256).digest()
        counter += 1
    return bytes(a ^ b for a, b in zip(data, stream))


def encrypt_app_envelope(device_public_key: bytes, plaintext: bytes,
                         aad: bytes) -> dict:
    """One delivery envelope for one device (fresh ephemeral key)."""
    if len(device_public_key) != 32:
        raise ValueError("device public key must be 32 bytes")
    ephemeral_private, ephemeral_public = x25519_keypair()
    shared = _x25519(ephemeral_private, device_public_key)
    if shared == b"\x00" * 32:
        raise ValueError("invalid device public key")
    nonce = secrets.token_bytes(16)
    keys = _hkdf_sha256(shared, nonce, b"sales-app-config-v1|" + aad)
    cipher = _app_stream(keys[:32], nonce, plaintext)
    tag = hmac.new(keys[32:], b"tag|" + aad + b"|" + ephemeral_public
                   + nonce + cipher, hashlib.sha256).digest()
    return {"alg": "x25519-hkdf-sha256-hmac-ctr-etm-v1",
            "ephemeral_public_key":
                base64.b64encode(ephemeral_public).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(cipher).decode(),
            "tag": base64.b64encode(tag).decode(),
            "aad": aad.decode()}


def decrypt_app_envelope(device_private_key: bytes, envelope: dict) -> bytes:
    """Reference-client decrypt (the native app implements exactly this)."""
    ephemeral_public = base64.b64decode(envelope["ephemeral_public_key"])
    nonce = base64.b64decode(envelope["nonce"])
    cipher = base64.b64decode(envelope["ciphertext"])
    aad = str(envelope.get("aad") or "").encode()
    shared = _x25519(device_private_key, ephemeral_public)
    keys = _hkdf_sha256(shared, nonce, b"sales-app-config-v1|" + aad)
    expect = hmac.new(keys[32:], b"tag|" + aad + b"|" + ephemeral_public
                      + nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(
            expect, base64.b64decode(envelope["tag"])):
        raise ValueError("config envelope integrity check failed")
    return _app_stream(keys[:32], nonce, cipher)


# Protocol registry (APP-FEASIBILITY §2/§5): what the mobile app can
# genuinely run vs windows-only, with the plain-Persian reason the app
# shows instead of a broken button. Scheme = share-link scheme from the
# main panel; unknown schemes are flagged, never silently dropped.
APP_PROTOCOLS: dict[str, dict] = {}


def _proto(schemes, protocol, label, engine, mobile, windows_only=False,
           reason=""):
    for scheme in schemes:
        APP_PROTOCOLS[scheme] = {
            "protocol": protocol, "label": label, "engine": engine,
            "mobile_feasible": mobile, "windows_only": windows_only,
            "platforms": (["android", "ios", "windows"] if mobile
                          else ["windows"] if windows_only
                          else ["windows", "android"]),
            "reason_fa": reason}


_proto(["vless"], "vless", "VLESS", "xray/sing-box", True)
_proto(["vmess"], "vmess", "VMess", "xray/sing-box", True)
_proto(["trojan"], "trojan", "Trojan", "xray/sing-box", True)
_proto(["ss", "shadowsocks"], "shadowsocks", "Shadowsocks",
       "xray/sing-box", True)
_proto(["hysteria2", "hy2", "hysteria"], "hysteria2", "Hysteria2",
       "sing-box", True)
_proto(["tuic"], "tuic", "TUIC", "sing-box", True)
_proto(["anytls"], "anytls", "AnyTLS", "sing-box", True)
_proto(["shadowtls"], "shadowtls", "ShadowTLS", "sing-box", True)
_proto(["snell"], "snell", "Snell", "sing-box", True)
_proto(["naive", "naive+https"], "naive", "NaiveProxy", "sing-box", True)
_proto(["socks", "socks5", "http", "https"], "webproxy",
       "وب‌پروکسی (HTTP/SOCKS)", "sing-box", True)
_proto(["wireguard", "wg"], "wireguard", "WireGuard", "sing-box", True)
_proto(["amneziawg", "awg"], "amneziawg", "AmneziaWG",
       "sing-box-lx", True)
# Veilway/Mieru/OpenVPN engines are bundled in-app (sidecars)
# — mobile_feasible True, kind=config, connect in-app.
_proto(["veilway"], "veilway", "Veilway", "veilway", True)
_proto(["openvpn", "ovpn"], "openvpn", "OpenVPN", "openvpn", True)
_proto(["openconnect", "ocserv"], "openconnect", "OpenConnect",
       "sing-box", True)
_proto(["ssh"], "ssh", "SSH", "sing-box", True)
_proto(["mieru", "mierus"], "mieru", "Mieru", "mieru", True)
_proto(["trusttunnel", "tt"], "trusttunnel", "TrustTunnel",
       "sing-box-lx", True)
_proto(["masque"], "masque", "MASQUE", "sing-box-lx", True)
APP_PROTOCOLS["masque"]["platforms"] = ["android", "ios", "windows"]
_proto(["ikev2", "ipsec"], "ikev2", "IKEv2", "system-profile", True)
for _scheme in ("ikev2", "ipsec"):
    APP_PROTOCOLS[_scheme]["platforms"] = ["android", "ios", "windows"]
_proto(["sstp"], "sstp", "SSTP", "sstp", False, windows_only=True,
       reason="SSTP در نسخه موبایل نیست؛ در نسخه ویندوز هست. روی موبایل از OpenVPN یا IKEv2 همان سرور استفاده کن.")
_proto(["softether"], "softether", "SoftEther", "windows", False,
       windows_only=True,
       reason="SoftEther بومی روی موبایل مدرن جا نمی‌شود؛ در نسخه ویندوز هست. روی موبایل از OpenVPN یا IKEv2 همان سرور استفاده کن.")
_proto(["l2tp", "l2tp_raw"], "l2tp", "L2TP / SoftEther",
       "windows", False, windows_only=True,
       reason="L2TP و SoftEther بومی روی موبایل مدرن جا نمی‌شوند؛ در نسخه ویندوز هستند. روی موبایل از OpenVPN یا IKEv2 همان سرور استفاده کن.")
_proto(["pptp"], "pptp", "PPTP", "windows", False, windows_only=True,
       reason="PPTP رمزنگاری شکسته دارد و روی موبایل حذف شده؛ فقط در نسخه ویندوز و برای سازگاری قدیمی است. IKEv2 یا OpenVPN امن‌تر است.")
_proto(["etherip"], "etherip", "EtherIP", "windows", False,
       windows_only=True,
       reason="EtherIP فقط برای روتر/دسکتاپ است؛ روی موبایل از IKEv2 یا OpenVPN همان سرور استفاده کن.")
_proto(["gre"], "gre", "GRE", "windows", False, windows_only=True,
       reason="GRE خام روی موبایل بدون روت ممکن نیست؛ فقط دسکتاپ/روتر.")
_proto(["tg"], "mtproto", "پروکسی تلگرام", "telegram", True,
       reason="این VPN نیست؛ مستقیم به خود تلگرام تحویل داده می‌شود.")


# ---------------------------------------------------------------------- DB
SCHEMA = """
CREATE TABLE IF NOT EXISTS operators(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'owner',
  totp_secret_enc TEXT, totp_enabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, operator_id INTEGER NOT NULL,
  csrf TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS connection(
  id INTEGER PRIMARY KEY CHECK(id=1), main_panel_url TEXT, api_key_enc TEXT,
  fingerprint TEXT, paired_at INTEGER, last_sync_at INTEGER,
  last_sync_ok INTEGER, last_error TEXT, services_json TEXT);
CREATE TABLE IF NOT EXISTS outbox(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
  next_retry_at INTEGER NOT NULL DEFAULT 0, last_error TEXT,
  result_json TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tracked_users(
  username TEXT PRIMARY KEY, service_id INTEGER, data_limit INTEGER,
  expire INTEGER, used_traffic INTEGER, status TEXT, online INTEGER,
  last_sync_at INTEGER, created_at INTEGER NOT NULL, note TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, actor TEXT, action TEXT NOT NULL, detail TEXT,
  created_at INTEGER NOT NULL);
-- section 2: customers / plans / orders / subscriptions
CREATE TABLE IF NOT EXISTS secrets_store(
  key TEXT PRIMARY KEY, value_enc TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS customers(
  id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL,
  email_canonical TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
  email_verified INTEGER NOT NULL DEFAULT 0,
  verify_code_hash TEXT, verify_expires_at INTEGER,
  reset_code_hash TEXT, reset_expires_at INTEGER,
  wallet_balance_toman INTEGER NOT NULL DEFAULT 0,
  lifetime_spent_toman INTEGER NOT NULL DEFAULT 0,
  invite_code TEXT UNIQUE, invited_by_customer_id INTEGER,
  invite_disabled INTEGER NOT NULL DEFAULT 0,
  invite_attached_at INTEGER,
  reg_device_hash TEXT, reg_fingerprint_hash TEXT, reg_ip_hash TEXT,
  app_config_revision INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, last_login_at INTEGER);
CREATE TABLE IF NOT EXISTS customer_sessions(
  token_hash TEXT PRIMARY KEY, customer_id INTEGER NOT NULL,
  csrf TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS plans(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'subscription',
  volume_gb REAL NOT NULL DEFAULT 0, duration_days INTEGER NOT NULL DEFAULT 30,
  daily_cap_gb REAL NOT NULL DEFAULT 0, device_limit INTEGER NOT NULL DEFAULT 0,
  price_toman INTEGER NOT NULL DEFAULT 0, service_id INTEGER NOT NULL,
  service_name TEXT, active INTEGER NOT NULL DEFAULT 1,
  sort_order INTEGER NOT NULL DEFAULT 0, description TEXT DEFAULT '',
  grace_days REAL, grace_gb REAL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS subscriptions(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, plan_id INTEGER,
  main_username TEXT NOT NULL, service_id INTEGER,
  volume_bytes INTEGER, daily_cap_bytes INTEGER NOT NULL DEFAULT 0,
  device_limit INTEGER NOT NULL DEFAULT 0,
  starts_at INTEGER, expires_at INTEGER,
  status TEXT NOT NULL DEFAULT 'pending_activation',
  used_bytes INTEGER NOT NULL DEFAULT 0, main_status TEXT,
  main_expire INTEGER, online INTEGER NOT NULL DEFAULT 0,
  daily_date TEXT, daily_baseline_used INTEGER NOT NULL DEFAULT 0,
  daily_suspended INTEGER NOT NULL DEFAULT 0,
  grace_until INTEGER, grace_for_expires_at INTEGER,
  pending_plan_json TEXT, pending_order_id INTEGER,
  volume_warned_for INTEGER,
  is_trial INTEGER NOT NULL DEFAULT 0, trial_ledger_id INTEGER,
  reseller_cut INTEGER NOT NULL DEFAULT 0, reseller_cut_by INTEGER,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL,
  customer_id INTEGER NOT NULL, plan_id INTEGER,
  subscription_id INTEGER, kind TEXT NOT NULL DEFAULT 'purchase',
  amount_toman INTEGER NOT NULL, plan_snapshot_json TEXT NOT NULL,
  renewal_mode TEXT NOT NULL DEFAULT 'add',
  status TEXT NOT NULL DEFAULT 'awaiting_receipt',
  payment_method TEXT NOT NULL DEFAULT 'card_to_card',
  card_number TEXT DEFAULT '', card_holder TEXT DEFAULT '',
  receipt_hash TEXT, receipt_path TEXT, receipt_mime TEXT,
  receipt_size INTEGER, receipt_uploaded_at INTEGER,
  duplicate_of_order_id INTEGER,
  reject_reason TEXT, reviewed_by TEXT, reviewed_at INTEGER,
  activation_state TEXT NOT NULL DEFAULT 'none', outbox_id INTEGER,
  version INTEGER NOT NULL DEFAULT 1,
  list_amount_toman INTEGER NOT NULL DEFAULT 0,
  loyalty_percent REAL NOT NULL DEFAULT 0,
  loyalty_discount_toman INTEGER NOT NULL DEFAULT 0,
  discount_code_id INTEGER, discount_code_text TEXT DEFAULT '',
  code_discount_toman INTEGER NOT NULL DEFAULT 0,
  wallet_used_toman INTEGER NOT NULL DEFAULT 0,
  wallet_released INTEGER NOT NULL DEFAULT 0,
  charge_amount_toman INTEGER NOT NULL DEFAULT 0,
  bonus_percent REAL NOT NULL DEFAULT 0,
  bonus_toman INTEGER NOT NULL DEFAULT 0,
  refunded_toman INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, expires_at INTEGER, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS order_receipts(
  id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL, hash TEXT NOT NULL,
  path TEXT NOT NULL, mime TEXT NOT NULL, size INTEGER NOT NULL,
  duplicate_of_order_id INTEGER, uploaded_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_receipts_hash ON order_receipts(hash);
CREATE TABLE IF NOT EXISTS notices(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL, kind TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT DEFAULT '', dedupe_key TEXT UNIQUE,
  read_at INTEGER, created_at INTEGER NOT NULL);
-- section 3: wallet ledger (append-only), discount codes, refunds
CREATE TABLE IF NOT EXISTS wallet_ledger(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL,
  amount_toman INTEGER NOT NULL, balance_after INTEGER NOT NULL,
  kind TEXT NOT NULL, reason TEXT DEFAULT '', order_id INTEGER,
  related_ledger_id INTEGER, actor TEXT DEFAULT '',
  idempotency_key TEXT UNIQUE, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_ledger_customer
  ON wallet_ledger(customer_id, id);
CREATE INDEX IF NOT EXISTS idx_ledger_order ON wallet_ledger(order_id);
CREATE TRIGGER IF NOT EXISTS wallet_ledger_no_update
  BEFORE UPDATE ON wallet_ledger
  BEGIN SELECT RAISE(ABORT, 'wallet ledger is append-only'); END;
CREATE TRIGGER IF NOT EXISTS wallet_ledger_no_delete
  BEFORE DELETE ON wallet_ledger
  BEGIN SELECT RAISE(ABORT, 'wallet ledger is append-only'); END;
CREATE TABLE IF NOT EXISTS discount_codes(
  id INTEGER PRIMARY KEY, code TEXT UNIQUE NOT NULL,
  kind TEXT NOT NULL DEFAULT 'percent',
  value_percent REAL NOT NULL DEFAULT 0, value_toman INTEGER NOT NULL DEFAULT 0,
  max_discount_toman INTEGER NOT NULL DEFAULT 0,
  min_order_toman INTEGER NOT NULL DEFAULT 0,
  max_uses_total INTEGER NOT NULL DEFAULT 0,
  max_uses_per_customer INTEGER NOT NULL DEFAULT 0,
  starts_at INTEGER, expires_at INTEGER,
  applies_to TEXT NOT NULL DEFAULT 'all', plan_ids TEXT DEFAULT '',
  first_purchase_only INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1, note TEXT DEFAULT '',
  created_by TEXT DEFAULT '', created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS discount_redemptions(
  id INTEGER PRIMARY KEY, code_id INTEGER NOT NULL,
  customer_id INTEGER NOT NULL, order_id INTEGER UNIQUE NOT NULL,
  discount_toman INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'reserved',
  created_at INTEGER NOT NULL, redeemed_at INTEGER, released_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_redemptions_code
  ON discount_redemptions(code_id, status);
CREATE TABLE IF NOT EXISTS refunds(
  id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL,
  customer_id INTEGER NOT NULL, amount_toman INTEGER NOT NULL,
  target TEXT NOT NULL DEFAULT 'wallet', reason TEXT DEFAULT '',
  cut_mode TEXT NOT NULL DEFAULT 'none', ledger_id INTEGER,
  actor TEXT DEFAULT '', created_at INTEGER NOT NULL);
-- section 4: free-trial ledger, once per phone/device forever (spec §3.2).
-- Raw device identifiers are NEVER stored: device/fingerprint/IP are
-- HMAC-SHA256 hashes keyed by the local secret; attestation tokens are
-- hashed too. Every attempt (granted or rejected) is a row.
CREATE TABLE IF NOT EXISTS trial_ledger(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL,
  device_hash TEXT, fingerprint_hash TEXT, device_id_kind TEXT DEFAULT '',
  platform TEXT DEFAULT '', model TEXT DEFAULT '',
  manufacturer TEXT DEFAULT '', os_version TEXT DEFAULT '',
  app_version TEXT DEFAULT '', channel TEXT NOT NULL DEFAULT 'app',
  attestation_status TEXT NOT NULL DEFAULT 'none',
  attestation_detail_json TEXT DEFAULT '{}',
  is_emulator INTEGER NOT NULL DEFAULT 0,
  is_rooted INTEGER NOT NULL DEFAULT 0,
  ip_hash TEXT, status TEXT NOT NULL DEFAULT 'rejected',
  reason TEXT DEFAULT '', volume_bytes INTEGER, daily_cap_bytes INTEGER,
  device_limit INTEGER, service_id INTEGER,
  starts_at INTEGER, expires_at INTEGER, subscription_id INTEGER,
  exception_id INTEGER, abuse_flags_json TEXT DEFAULT '[]',
  idempotency_key TEXT UNIQUE,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  ended_at INTEGER, converted_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_trial_device ON trial_ledger(device_hash, status);
CREATE INDEX IF NOT EXISTS idx_trial_fingerprint
  ON trial_ledger(fingerprint_hash, status);
CREATE INDEX IF NOT EXISTS idx_trial_customer
  ON trial_ledger(customer_id, status);
CREATE TABLE IF NOT EXISTS trial_exceptions(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL,
  device_hash TEXT, fingerprint_hash TEXT, reason TEXT DEFAULT '',
  operator TEXT DEFAULT '', max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active', expires_at INTEGER,
  last_ledger_id INTEGER, created_at INTEGER NOT NULL, used_at INTEGER,
  revoked_by TEXT DEFAULT '', revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS trial_device_blocks(
  id INTEGER PRIMARY KEY, device_hash TEXT, fingerprint_hash TEXT,
  reason TEXT DEFAULT '', operator TEXT DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL,
  revoked_by TEXT DEFAULT '', revoked_at INTEGER);
-- section 5: resellers (spec §3.6). A reseller IS a customer account +
-- role: same login, same wallet. Assigned PLANS only — never inbounds;
-- the owner alone changes a plan's service/composition.
CREATE TABLE IF NOT EXISTS resellers(
  customer_id INTEGER PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'active',
  max_customers INTEGER NOT NULL DEFAULT 0,
  min_volume_gb REAL NOT NULL DEFAULT 0,
  max_volume_gb REAL NOT NULL DEFAULT 0,
  min_duration_days INTEGER NOT NULL DEFAULT 0,
  max_duration_days INTEGER NOT NULL DEFAULT 0,
  discount_percent REAL,
  max_bulk_per_order INTEGER NOT NULL DEFAULT 0,
  note TEXT DEFAULT '', created_by TEXT DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reseller_plans(
  reseller_customer_id INTEGER NOT NULL, plan_id INTEGER NOT NULL,
  PRIMARY KEY(reseller_customer_id, plan_id));
CREATE TABLE IF NOT EXISTS reseller_links(
  id INTEGER PRIMARY KEY, reseller_customer_id INTEGER NOT NULL,
  customer_id INTEGER NOT NULL,
  source TEXT NOT NULL DEFAULT 'link',
  status TEXT NOT NULL DEFAULT 'active',
  created_by TEXT DEFAULT '', created_at INTEGER NOT NULL,
  decided_at INTEGER, unlinked_at INTEGER, unlinked_by TEXT DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS idx_reseller_link_active_customer
  ON reseller_links(customer_id) WHERE status IN ('active','pending');
CREATE INDEX IF NOT EXISTS idx_reseller_links_reseller
  ON reseller_links(reseller_customer_id, status);
CREATE TABLE IF NOT EXISTS reseller_bulk_accounts(
  id INTEGER PRIMARY KEY, reseller_customer_id INTEGER NOT NULL,
  customer_id INTEGER UNIQUE NOT NULL, order_id INTEGER,
  username TEXT NOT NULL, password_enc TEXT,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reseller_order_items(
  id INTEGER PRIMARY KEY, order_id INTEGER NOT NULL,
  customer_id INTEGER NOT NULL, subscription_id INTEGER,
  outbox_id INTEGER, status TEXT NOT NULL DEFAULT 'queued',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_reseller_items_order
  ON reseller_order_items(order_id);
--- section 6: invite & earn (spec §3.7). Commission is created ONLY on
--- confirmed payment, pending until settlement_due_at, then posted to
--- the wallet ledger (kind=commission). Refund reduces/cancels pending
--- and posts a reversal entry for settled; if the inviter already spent
--- it, the remainder is clawback debt offset from future settlements
--- (wallet balance itself never goes negative). Raw device/IP signals
--- are never stored, only HMAC hashes (same as trial ledger).
CREATE TABLE IF NOT EXISTS invite_commissions(
  id INTEGER PRIMARY KEY, inviter_customer_id INTEGER NOT NULL,
  invitee_customer_id INTEGER NOT NULL, order_id INTEGER UNIQUE NOT NULL,
  kind TEXT NOT NULL, base_amount_toman INTEGER NOT NULL,
  percent REAL NOT NULL, amount_toman INTEGER NOT NULL,
  reversed_toman INTEGER NOT NULL DEFAULT 0,
  clawback_pending_toman INTEGER NOT NULL DEFAULT 0,
  buyers_count INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'pending',
  settlement_due_at INTEGER NOT NULL, settled_at INTEGER,
  ledger_id INTEGER, reason TEXT DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_invite_comm_inviter
  ON invite_commissions(inviter_customer_id, status);
CREATE INDEX IF NOT EXISTS idx_invite_comm_invitee
  ON invite_commissions(invitee_customer_id, status);
CREATE TABLE IF NOT EXISTS invite_attempts(
  id INTEGER PRIMARY KEY, inviter_customer_id INTEGER,
  invitee_customer_id INTEGER, code_text TEXT DEFAULT '',
  email_hash TEXT, device_hash TEXT, fingerprint_hash TEXT, ip_hash TEXT,
  result TEXT NOT NULL, reason TEXT DEFAULT '',
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_invite_attempts_inviter
  ON invite_attempts(inviter_customer_id, created_at);
-- section 7: Telegram bot + mini-app + operator alerts (spec §7/§5).
-- Bot/alert tokens are encrypted at rest (local key), never logged.
-- The bot is a channel on the same records: telegram_links binds a
-- Telegram account to the SAME customer row; no second sales brain.
CREATE TABLE IF NOT EXISTS bot_config(
  id INTEGER PRIMARY KEY CHECK(id=1),
  token_enc TEXT, admin_telegram_id INTEGER,
  alert_token_enc TEXT, alert_chat_id INTEGER,
  bot_id INTEGER, bot_name TEXT DEFAULT '', bot_username TEXT DEFAULT '',
  desired_running INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'not_installed', last_error TEXT DEFAULT '',
  last_update_id INTEGER NOT NULL DEFAULT 0, last_poll_at INTEGER,
  installed_at INTEGER, updated_at INTEGER);
CREATE TABLE IF NOT EXISTS telegram_links(
  telegram_user_id INTEGER PRIMARY KEY, customer_id INTEGER UNIQUE NOT NULL,
  chat_id INTEGER, tg_username TEXT DEFAULT '', first_name TEXT DEFAULT '',
  miniapp_device_enc TEXT, miniapp_device_hash TEXT,
  linked_at INTEGER NOT NULL, last_seen_at INTEGER);
CREATE TABLE IF NOT EXISTS bot_sessions(
  telegram_user_id INTEGER PRIMARY KEY, chat_id INTEGER,
  state TEXT NOT NULL DEFAULT '', data_json TEXT NOT NULL DEFAULT '{}',
  updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS bot_events(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL,
  telegram_user_id INTEGER, customer_id INTEGER, detail TEXT DEFAULT '',
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_bot_events_kind ON bot_events(kind, created_at);
CREATE TABLE IF NOT EXISTS bot_scheduled_deletes(
  id INTEGER PRIMARY KEY, chat_id INTEGER NOT NULL,
  message_id INTEGER NOT NULL, delete_at INTEGER NOT NULL,
  done INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS operator_alerts(
  id INTEGER PRIMARY KEY, kind TEXT NOT NULL, text TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT DEFAULT '', dedupe_key TEXT UNIQUE,
  created_at INTEGER NOT NULL, sent_at INTEGER);
CREATE TABLE IF NOT EXISTS bot_state(
  key TEXT PRIMARY KEY, value TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS support_tickets(
  id INTEGER PRIMARY KEY, customer_id INTEGER, telegram_user_id INTEGER,
  channel TEXT NOT NULL DEFAULT 'bot', subject TEXT DEFAULT '',
  message TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
  operator_reply TEXT DEFAULT '', replied_by TEXT DEFAULT '',
  connection_code TEXT DEFAULT '', app_device_id INTEGER,
  attachment_path TEXT, attachment_mime TEXT, attachment_size INTEGER,
  attachment_hash TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_tickets_status ON support_tickets(status, id);
-- section 8: app API (spec §1.3/§3.9). Raw device ids are never stored
-- (HMAC hash, same rule as the trial ledger); the device X25519 public
-- key is stored so config envelopes are bound to that one device.
-- Access/refresh/grant tokens are stored only as SHA-256 hashes.
CREATE TABLE IF NOT EXISTS app_devices(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL,
  device_hash TEXT NOT NULL, public_key TEXT NOT NULL,
  platform TEXT DEFAULT '', model TEXT DEFAULT '',
  app_version TEXT DEFAULT '', connection_code TEXT DEFAULT '',
  last_route_json TEXT DEFAULT '{}', route_stats_json TEXT DEFAULT '{}',
  created_at INTEGER NOT NULL, last_seen_at INTEGER,
  revoked_at INTEGER, revoked_reason TEXT DEFAULT '',
  UNIQUE(customer_id, device_hash));
CREATE INDEX IF NOT EXISTS idx_app_devices_customer
  ON app_devices(customer_id, revoked_at);
CREATE TABLE IF NOT EXISTS app_sessions(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL,
  device_id INTEGER NOT NULL, family TEXT NOT NULL,
  access_hash TEXT UNIQUE NOT NULL, refresh_hash TEXT UNIQUE NOT NULL,
  access_expires_at INTEGER NOT NULL, refresh_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL, last_used_at INTEGER,
  revoked_at INTEGER, revoked_reason TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_app_sessions_customer
  ON app_sessions(customer_id, revoked_at);
CREATE TABLE IF NOT EXISTS app_config_grants(
  id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL,
  device_id INTEGER NOT NULL, session_id INTEGER,
  grant_hash TEXT UNIQUE NOT NULL, revision TEXT DEFAULT '',
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  used_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_app_grants_customer
  ON app_config_grants(customer_id, id);
-- section 9: backup records + deleted-account hashed identities
-- (spec §3.11: Gmail/device hashes kept ONLY to stop a second free
-- trial after account deletion; finance rows stay anonymised).
CREATE TABLE IF NOT EXISTS backup_records(
  id INTEGER PRIMARY KEY, filename TEXT NOT NULL, path TEXT,
  kind TEXT NOT NULL DEFAULT 'manual', size_bytes INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT DEFAULT '', includes_json TEXT DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'done', detail TEXT DEFAULT '',
  created_by TEXT DEFAULT '', created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_backup_records_kind
  ON backup_records(kind, created_at);
CREATE TABLE IF NOT EXISTS deleted_identities(
  id INTEGER PRIMARY KEY, email_hash TEXT NOT NULL,
  username_hash TEXT DEFAULT '', trial_used INTEGER NOT NULL DEFAULT 0,
  device_hash_count INTEGER NOT NULL DEFAULT 0,
  actor TEXT DEFAULT '', reason TEXT DEFAULT '',
  deleted_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_deleted_email
  ON deleted_identities(email_hash);
"""


class Store:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        data_dir.mkdir(parents=True, exist_ok=True)
        self.key = _secret_key(data_dir)
        self.db_path = data_dir / "sales.db"
        self.lock = threading.RLock()
        with self.conn() as c:
            c.executescript(SCHEMA)
            # additive migrations for section-1 databases
            cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(tracked_users)")}
            if "device_limit" not in cols:
                c.execute("ALTER TABLE tracked_users"
                          " ADD COLUMN device_limit INTEGER")
            # additive migrations for section-2 databases (section 3)
            cust_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(customers)")}
            for col in ("wallet_balance_toman", "lifetime_spent_toman"):
                if col not in cust_cols:
                    c.execute(f"ALTER TABLE customers ADD COLUMN {col}"
                              " INTEGER NOT NULL DEFAULT 0")
            order_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(orders)")}
            for col, decl in (
                    ("list_amount_toman", "INTEGER NOT NULL DEFAULT 0"),
                    ("loyalty_percent", "REAL NOT NULL DEFAULT 0"),
                    ("loyalty_discount_toman", "INTEGER NOT NULL DEFAULT 0"),
                    ("discount_code_id", "INTEGER"),
                    ("discount_code_text", "TEXT DEFAULT ''"),
                    ("code_discount_toman", "INTEGER NOT NULL DEFAULT 0"),
                    ("wallet_used_toman", "INTEGER NOT NULL DEFAULT 0"),
                    ("wallet_released", "INTEGER NOT NULL DEFAULT 0"),
                    ("charge_amount_toman", "INTEGER NOT NULL DEFAULT 0"),
                    ("bonus_percent", "REAL NOT NULL DEFAULT 0"),
                    ("bonus_toman", "INTEGER NOT NULL DEFAULT 0"),
                    ("refunded_toman", "INTEGER NOT NULL DEFAULT 0")):
                if col not in order_cols:
                    c.execute(f"ALTER TABLE orders ADD COLUMN {col} {decl}")
            # legacy orders: list price was the payable amount
            c.execute("UPDATE orders SET list_amount_toman=amount_toman"
                      " WHERE list_amount_toman=0 AND amount_toman>0")
            # additive migrations for section-3 databases (section 4)
            sub_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(subscriptions)")}
            if "is_trial" not in sub_cols:
                c.execute("ALTER TABLE subscriptions ADD COLUMN is_trial"
                          " INTEGER NOT NULL DEFAULT 0")
            if "trial_ledger_id" not in sub_cols:
                c.execute("ALTER TABLE subscriptions ADD COLUMN"
                          " trial_ledger_id INTEGER")
            # reseller full-disable (the operator): subscriptions cut because
            # their reseller was fully disabled; flag marks exactly
            # what reactivation must restore.
            sub_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(subscriptions)")}
            for col, decl in (("reseller_cut",
                               "INTEGER NOT NULL DEFAULT 0"),
                              ("reseller_cut_by", "INTEGER")):
                if col not in sub_cols:
                    c.execute(f"ALTER TABLE subscriptions ADD COLUMN"
                              f" {col} {decl}")
            # additive migrations for section-4 databases (section 5):
            # payer = who paid (reseller), customer = beneficiary
            for col, decl in (
                    ("payer_customer_id", "INTEGER"),
                    ("reseller_customer_id", "INTEGER"),
                    ("bulk_count", "INTEGER NOT NULL DEFAULT 0"),
                    ("reseller_discount_percent",
                     "REAL NOT NULL DEFAULT 0"),
                    ("reseller_discount_toman",
                     "INTEGER NOT NULL DEFAULT 0")):
                if col not in order_cols:
                    c.execute(f"ALTER TABLE orders ADD COLUMN {col} {decl}")
            # additive migrations for section-5 databases (section 6)
            cust_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(customers)")}
            for col, decl in (
                    ("invite_code", "TEXT"),
                    ("invited_by_customer_id", "INTEGER"),
                    ("invite_disabled", "INTEGER NOT NULL DEFAULT 0"),
                    ("invite_attached_at", "INTEGER"),
                    ("reg_device_hash", "TEXT"),
                    ("reg_fingerprint_hash", "TEXT"),
                    ("reg_ip_hash", "TEXT")):
                if col not in cust_cols:
                    c.execute(f"ALTER TABLE customers ADD COLUMN {col} {decl}")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS"
                      " idx_customers_invite_code ON customers(invite_code)"
                      " WHERE invite_code IS NOT NULL")
            c.execute("CREATE INDEX IF NOT EXISTS idx_customers_invited_by"
                      " ON customers(invited_by_customer_id)")
            # every existing account gets its invite code (spec §3.7)
            for row in c.execute(
                    "SELECT id FROM customers WHERE invite_code IS NULL"
                    " OR invite_code=''").fetchall():
                while True:
                    code = "INV-" + "".join(
                        secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
                        for _ in range(8))
                    if not c.execute(
                            "SELECT 1 FROM customers WHERE invite_code=?",
                            (code,)).fetchone():
                        break
                c.execute("UPDATE customers SET invite_code=? WHERE id=?",
                          (code, row["id"]))
            # additive migrations for section-6 databases (section 7):
            # app password (spec §3.9) + order source channel (bot /
            # miniapp counters read the same order records)
            cust_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(customers)")}
            for col, decl in (
                    ("app_password_hash", "TEXT"),
                    ("app_password_enc", "TEXT"),
                    ("app_password_updated_at", "INTEGER")):
                if col not in cust_cols:
                    c.execute(f"ALTER TABLE customers ADD COLUMN {col} {decl}")
            order_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(orders)")}
            if "source_channel" not in order_cols:
                c.execute("ALTER TABLE orders ADD COLUMN source_channel"
                          " TEXT NOT NULL DEFAULT 'web'")
            # additive migrations for section-7 databases (section 8):
            # app config revision + ticket attachment/connection code
            cust_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(customers)")}
            if "app_config_revision" not in cust_cols:
                c.execute("ALTER TABLE customers ADD COLUMN"
                          " app_config_revision INTEGER NOT NULL"
                          " DEFAULT 1")
            ticket_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(support_tickets)")}
            for col, decl in (
                    ("connection_code", "TEXT DEFAULT ''"),
                    ("app_device_id", "INTEGER"),
                    ("attachment_path", "TEXT"),
                    ("attachment_mime", "TEXT"),
                    ("attachment_size", "INTEGER"),
                    ("attachment_hash", "TEXT")):
                if col not in ticket_cols:
                    c.execute(f"ALTER TABLE support_tickets"
                              f" ADD COLUMN {col} {decl}")
            # additive migrations for section-8 databases (section 9):
            # operator roles/disable, session idle tracking, deleted
            # accounts, audit ip hash. All additive; section-8 code
            # ignores them (rollback-safe).
            op_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(operators)")}
            for col, decl in (
                    ("disabled", "INTEGER NOT NULL DEFAULT 0"),
                    ("last_login_at", "INTEGER"),
                    ("created_by", "TEXT DEFAULT ''")):
                if col not in op_cols:
                    c.execute(f"ALTER TABLE operators ADD COLUMN {col}"
                              f" {decl}")
            sess_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(sessions)")}
            for col, decl in (("last_seen_at", "INTEGER"),
                              ("ip_hash", "TEXT DEFAULT ''")):
                if col not in sess_cols:
                    c.execute(f"ALTER TABLE sessions ADD COLUMN {col}"
                              f" {decl}")
            cust_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(customers)")}
            if "deleted_at" not in cust_cols:
                c.execute("ALTER TABLE customers ADD COLUMN deleted_at"
                          " INTEGER")
            audit_cols = {r["name"] for r in c.execute(
                "PRAGMA table_info(audit)")}
            if "ip_hash" not in audit_cols:
                c.execute("ALTER TABLE audit ADD COLUMN ip_hash"
                          " TEXT DEFAULT ''")
            for k, spec in SETTINGS_SCHEMA.items():
                c.execute("INSERT OR IGNORE INTO settings VALUES(?,?)",
                          (k, json.dumps(spec["default"], ensure_ascii=False)))

    def conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.db_path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def audit(self, actor: str, action: str, detail: str = "",
              ip: str = ""):
        # token hygiene (spec §5): secrets never land in the audit log,
        # even if a caller passes one by mistake.
        detail = re.sub(
            r"(?i)(password|passwd|token|secret|api[_-]?key|passphrase)"
            r"\s*[=:]\s*\S+", r"\1=[redacted]", str(detail or ""))
        detail = re.sub(r"\b\d{6,}\b(?=.*(?:code|otp))", "[redacted]",
                        detail, flags=re.I)
        ip_hash = (hmac.new(self.key, ("audit-ip:" + ip).encode(),
                            hashlib.sha256).hexdigest()[:32] if ip else "")
        with self.lock, self.conn() as c:
            c.execute("INSERT INTO audit(actor,action,detail,created_at,"
                      "ip_hash) VALUES(?,?,?,?,?)",
                      (actor, action, detail[:500], int(time.time()),
                       ip_hash))

    def get_settings(self) -> dict:
        with self.conn() as c:
            rows = {r["key"]: json.loads(r["value_json"])
                    for r in c.execute("SELECT * FROM settings")}
        return {k: rows.get(k, spec["default"])
                for k, spec in SETTINGS_SCHEMA.items()}

    def set_settings(self, values: dict) -> dict:
        cleaned = {}
        for k, v in values.items():
            if k not in SETTINGS_SCHEMA:
                raise ValueError(f"unknown setting: {k}")
            cleaned[k] = validate_setting(k, v)
        with self.lock, self.conn() as c:
            for k, v in cleaned.items():
                c.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(key)"
                          " DO UPDATE SET value_json=excluded.value_json",
                          (k, json.dumps(v, ensure_ascii=False)))
        return cleaned

    def connection(self) -> dict | None:
        with self.conn() as c:
            row = c.execute("SELECT * FROM connection WHERE id=1").fetchone()
        return dict(row) if row else None

    def set_connection(self, main_panel_url: str, api_key: str,
                       fingerprint: str = ""):
        enc = encrypt_secret(self.key, api_key)
        with self.lock, self.conn() as c:
            c.execute(
                "INSERT INTO connection(id,main_panel_url,api_key_enc,"
                "fingerprint,paired_at) VALUES(1,?,?,?,?)"
                " ON CONFLICT(id) DO UPDATE SET main_panel_url=excluded."
                "main_panel_url, api_key_enc=excluded.api_key_enc,"
                " fingerprint=excluded.fingerprint, paired_at=excluded.paired_at",
                (main_panel_url.rstrip("/"), enc, fingerprint, int(time.time())))

    def api_key(self) -> str | None:
        row = self.connection()
        if not row or not row.get("api_key_enc"):
            return None
        return decrypt_secret(self.key, row["api_key_enc"])

    def set_secret(self, key: str, value: str):
        with self.lock, self.conn() as c:
            if value:
                c.execute("INSERT INTO secrets_store VALUES(?,?)"
                          " ON CONFLICT(key) DO UPDATE SET"
                          " value_enc=excluded.value_enc",
                          (key, encrypt_secret(self.key, value)))
            else:
                c.execute("DELETE FROM secrets_store WHERE key=?", (key,))

    def get_secret(self, key: str) -> str:
        with self.conn() as c:
            row = c.execute("SELECT value_enc FROM secrets_store WHERE key=?",
                            (key,)).fetchone()
        return decrypt_secret(self.key, row["value_enc"]) if row else ""


# ------------------------------------------------------------- main client
class MainPanelError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class MainClient:
    def __init__(self, store: Store, timeout: float = 20):
        self.store = store
        self.timeout = timeout

    def _call(self, method: str, path: str, body: dict | None = None):
        row = self.store.connection()
        if not row or not row.get("main_panel_url"):
            raise MainPanelError(0, "not paired with a main panel")
        url = row["main_panel_url"].rstrip("/") + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Content-Type": "application/json",
            "X-Api-Key": self.store.api_key() or "",
            "User-Agent": f"sales-panel/{VERSION}",
        })
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="replace")[:500]
            raise MainPanelError(e.code, f"main panel {e.code}: {raw}")
        except Exception as e:  # network down -> queue retries
            raise MainPanelError(0, f"main panel unreachable: {e}")

    def services(self) -> list:
        data = self._call("GET", "/api/zagros/services?limit=null")
        return data.get("services", data) if isinstance(data, dict) else data

    def create_user(self, payload: dict) -> dict:
        return self._call("POST", "/api/zagros/users", payload)

    def get_user(self, username: str) -> dict:
        return self._call("GET", "/api/zagros/users/" +
                          urllib.parse.quote(username, safe=""))

    def modify_user(self, username: str, payload: dict) -> dict:
        return self._call("PUT", "/api/zagros/users/" +
                          urllib.parse.quote(username, safe=""), payload)

    def reset_user(self, username: str) -> dict:
        return self._call("POST", "/api/zagros/users/" +
                          urllib.parse.quote(username, safe="") + "/reset", {})

    def revoke_sub(self, username: str) -> dict:
        return self._call("POST", "/api/zagros/users/" +
                          urllib.parse.quote(username, safe="") + "/revoke_sub", {})

    # section 8 bridge reads/writes for app config delivery. The bridge
    # admin owns the users it created (users: edit); the main-panel
    # ownership gate compares the legacy admin id (sales spec §1.4.2,
    # fixed in the main panel Admin model) so these paths work for the
    # non-sudo bridge exactly like user create/modify already did.
    def app_delivery(self, username: str) -> dict:
        """FILE/FIELDS sections (WG/AWG .conf, OpenConnect fields,
        OpenVPN .ovpn) — the artifacts ``links[]`` never carries
        (APP-PROTOCOL-AUDIT finding 7)."""
        return self._call("GET", "/api/zagros/users/" +
                          urllib.parse.quote(username, safe="") +
                          "/app-delivery")

    def core_credentials(self, username: str) -> dict:
        return self._call("GET", "/api/zagros/user/" +
                          urllib.parse.quote(username, safe="") +
                          "/core-credentials")

    def rotate_core_credential(self, username: str, core_id: str,
                               account_id: str) -> dict:
        return self._call("POST", "/api/zagros/user/" +
                          urllib.parse.quote(username, safe="") +
                          "/core-credentials/rotate",
                          {"core_id": core_id, "account_id": account_id})

    def user_devices(self, username: str) -> dict:
        return self._call("GET", "/api/zagros/users/by-username/" +
                          urllib.parse.quote(username, safe="") + "/devices")


# ------------------------------------------------------------ outbox + sync
class Worker(threading.Thread):
    """Outbox executor + periodic sync (spec §1.2). One thread, DB-locked."""

    def __init__(self, store: Store):
        super().__init__(daemon=True, name="sales-worker")
        self.store = store
        self.client = MainClient(store)
        self.stop_flag = threading.Event()
        self.last_sync_attempt = 0
        self.last_maintenance = 0
        self.shop = None  # wired by App (section 2 callbacks/maintenance)

    def enqueue(self, kind: str, payload: dict, conn=None) -> int:
        now = int(time.time())
        if conn is not None:
            cur = conn.execute(
                "INSERT INTO outbox(kind,payload_json,created_at,updated_at)"
                " VALUES(?,?,?,?)",
                (kind, json.dumps(payload, ensure_ascii=False), now, now))
            return int(cur.lastrowid)
        with self.store.lock, self.store.conn() as c:
            return self.enqueue(kind, payload, conn=c)

    def run(self):
        while not self.stop_flag.wait(2):
            try:
                self.drain_once()
                interval = int(self.store.get_settings()
                               ["sync_interval_seconds"])
                if time.time() - self.last_sync_attempt >= interval:
                    self.sync_once()
                if self.shop is not None and \
                        time.time() - self.last_maintenance >= 60:
                    self.last_maintenance = time.time()
                    self.shop.maintenance()
                    self.drain_once()
            except Exception:
                pass  # worker must never die; errors land in DB rows

    def drain_once(self) -> int:
        now = int(time.time())
        with self.store.conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM outbox WHERE status IN ('pending','retry')"
                " AND next_retry_at<=? ORDER BY id LIMIT 20", (now,))]
        done = 0
        for row in rows:
            if self._execute(row):
                done += 1
        return done

    def _execute(self, row: dict) -> bool:
        payload = json.loads(row["payload_json"])
        kind = row["kind"]
        try:
            if kind == "create_user":
                payload = {k: v for k, v in payload.items()
                           if not k.startswith("_")}
                try:
                    result = self.client.create_user(payload)
                except MainPanelError as e:
                    if e.status == 409:  # idempotent: deterministic username
                        result = self.client.get_user(payload["username"])
                    else:
                        raise
                self._track(result, payload)
            elif kind == "apply_subscription":
                result = self._apply_subscription(row, payload)
                self._track(result, payload)
            elif kind == "modify_user":
                result = self.client.modify_user(payload.pop("username"), payload)
                self._track(result, payload)
            elif kind == "reset_user":
                result = self.client.reset_user(payload["username"])
                self._track(result, payload)
            elif kind == "revoke_sub":
                result = self.client.revoke_sub(payload["username"])
                self._track(result, payload)
            elif kind == "rotate_proxy_secrets":
                # app-password rotation (spec §3.9): new per-customer
                # MTProto / telegram-web / web-proxy secrets on the main
                # panel; old tg:// links die there, usage accounting
                # stays on the same account. Best-effort per core: a
                # core without key rotation is reported, not fatal.
                username = payload["username"]
                rotated, skipped = [], []
                accounts = self.client.core_credentials(
                    username).get("accounts") or []
                for entry in accounts:
                    if entry.get("core_id") not in (
                            "mtproto", "telegram-web", "webproxy"):
                        continue
                    # Transient main-panel failures (live: telemt
                    # reload race right after the MTProto rotation,
                    # 502) retry a few times; a still-failing
                    # transient error fails the whole command so the
                    # outbox retries it — re-rotating an already
                    # rotated core is harmless, leaving an old secret
                    # alive is not. A 4xx (core without key rotation)
                    # is reported as skipped, not fatal.
                    last_error = None
                    for attempt in range(3):
                        try:
                            self.client.rotate_core_credential(
                                username, entry["core_id"],
                                entry["account_id"])
                            last_error = None
                            break
                        except MainPanelError as e:
                            last_error = e
                            if e.status < 500 and e.status not in (408, 429):
                                break
                            time.sleep(2 * (attempt + 1))
                    if last_error is None:
                        rotated.append(entry["core_id"])
                    elif last_error.status >= 500 or last_error.status in (
                            408, 429):
                        raise last_error
                    else:
                        skipped.append(
                            f"{entry['core_id']}:{last_error.status}")
                result = {"username": username, "rotated": rotated,
                          "skipped": skipped}
            else:
                raise MainPanelError(400, f"unknown command {kind}")
        except MainPanelError as e:
            attempts = row["attempts"] + 1
            max_attempts = int(self.store.get_settings()["outbox_max_attempts"])
            logic_error = 400 <= e.status < 500 and e.status not in (408, 429)
            if logic_error or attempts >= max_attempts:
                status, nxt = "failed", 0
            else:
                status = "retry"
                nxt = int(time.time()) + min(300, 5 * (2 ** min(attempts, 6)))
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE outbox SET status=?,attempts=?,"
                          "next_retry_at=?,last_error=?,updated_at=? WHERE id=?",
                          (status, attempts, nxt, str(e)[:500],
                           int(time.time()), row["id"]))
            if self.shop is not None:
                self.shop.on_outbox_failed(row, payload, status == "failed",
                                           str(e))
            return False
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE outbox SET status='done',attempts=attempts+1,"
                      "result_json=?,last_error=NULL,updated_at=? WHERE id=?",
                      (json.dumps(result, ensure_ascii=False)[:4000],
                       int(time.time()), row["id"]))
        if self.shop is not None:
            self.shop.on_outbox_done(row, payload, result)
        return True

    def _apply_subscription(self, row: dict, payload: dict) -> dict:
        """One recorded command that makes the main-panel user match the
        paid subscription (create, or reset+modify). Idempotent: re-running
        the same payload converges to the same state; the reset step is
        marked in the payload so a retry never wipes usage twice."""
        meta = payload.get("_meta") or {}
        username = payload["username"]
        try:
            current = self.client.get_user(username)
        except MainPanelError as e:
            if e.status != 404:
                raise
            current = None
        if current is None:
            body = {"username": username,
                    "service_id": payload.get("service_id"),
                    "data_limit": payload.get("data_limit"),
                    "expire": payload.get("expire"),
                    "device_limit": payload.get("device_limit") or 0,
                    "status": payload.get("status") or "active",
                    "note": meta.get("note", "sales-panel")}
            try:
                return self.client.create_user(body)
            except MainPanelError as e:
                if e.status != 409:
                    raise
                current = self.client.get_user(username)
                # Adopt only if it is plainly our own earlier attempt;
                # a stranger's user with the same name must fail loudly.
                if current.get("service_id") != payload.get("service_id") \
                        or current.get("data_limit") != payload.get("data_limit") \
                        or current.get("expire") != payload.get("expire"):
                    raise MainPanelError(
                        409, "main-panel username already exists with "
                             "different terms; refusing to adopt it")
                return current
        if payload.get("reset_usage") and not meta.get("reset_done"):
            self.client.reset_user(username)
            meta["reset_done"] = True
            payload["_meta"] = meta
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE outbox SET payload_json=? WHERE id=?",
                          (json.dumps(payload, ensure_ascii=False), row["id"]))
        # main-panel PATCH semantics: absent/None = keep, 0 = unlimited
        body = {"data_limit": payload.get("data_limit") or 0,
                "expire": payload.get("expire") or 0,
                "device_limit": payload.get("device_limit") or 0,
                "status": payload.get("status") or "active"}
        if payload.get("service_id") and \
                current.get("service_id") != payload.get("service_id"):
            body["service_id"] = payload["service_id"]
        return self.client.modify_user(username, body)

    def _track(self, user: dict, payload: dict):
        if not isinstance(user, dict) or not user.get("username"):
            return
        now = int(time.time())
        online = user.get("online")
        if online is None:
            online = user.get("is_online")
        with self.store.lock, self.store.conn() as c:
            c.execute(
                "INSERT INTO tracked_users(username,service_id,data_limit,"
                "expire,used_traffic,status,online,last_sync_at,created_at,"
                "device_limit) VALUES(?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(username) DO UPDATE SET"
                " service_id=excluded.service_id,data_limit=excluded.data_limit,"
                " expire=excluded.expire,used_traffic=excluded.used_traffic,"
                " status=excluded.status,online=excluded.online,"
                " last_sync_at=excluded.last_sync_at,"
                " device_limit=excluded.device_limit",
                (user["username"],
                 user.get("service_id") or payload.get("service_id"),
                 user.get("data_limit"), user.get("expire"),
                 user.get("used_traffic"), user.get("status"),
                 1 if online else 0, now, now, user.get("device_limit")))
            # keep the customer subscription cache in step with the main
            # panel (source of truth for usage/expiry, spec §1.1)
            c.execute(
                "UPDATE subscriptions SET used_bytes=?, main_status=?,"
                " main_expire=?, online=?, service_id=COALESCE(?,service_id),"
                " updated_at=? WHERE main_username=? AND status NOT IN"
                " ('pending_activation')",
                (user.get("used_traffic") or 0, user.get("status"),
                 user.get("expire"), 1 if online else 0,
                 user.get("service_id"), now, user["username"]))

    def sync_once(self) -> dict:
        self.last_sync_attempt = time.time()
        now = int(time.time())
        try:
            services = self.client.services()
            with self.store.conn() as c:
                users = [r["username"] for r in c.execute(
                    "SELECT username FROM tracked_users")]
            synced = 0
            for username in users:
                try:
                    self._track(self.client.get_user(username), {})
                    synced += 1
                except MainPanelError:
                    pass
            slim = [{"id": s.get("id"), "name": s.get("name"),
                     "users_count": s.get("users_count")}
                    for s in services if isinstance(s, dict)]
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE connection SET last_sync_at=?,last_sync_ok=1,"
                          "last_error=NULL,services_json=? WHERE id=1",
                          (now, json.dumps(slim, ensure_ascii=False)))
            return {"ok": True, "services": len(slim), "users": synced,
                    "at": now}
        except MainPanelError as e:
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE connection SET last_sync_at=?,last_sync_ok=0,"
                          "last_error=? WHERE id=1", (now, str(e)[:500]))
            return {"ok": False, "error": str(e), "at": now}


# ------------------------------------------------- section 2: shop logic
def canonical_email(email: str) -> str:
    email = (email or "").strip().lower()
    if "@" not in email:
        return email
    local, domain = email.rsplit("@", 1)
    if domain in ("gmail.com", "googlemail.com"):
        local = local.split("+", 1)[0].replace(".", "")
        domain = "gmail.com"
    return f"{local}@{domain}"


def username_base(email: str) -> str:
    local = canonical_email(email).split("@", 1)[0]
    base = re.sub(r"[^a-z0-9._-]", "-", local).strip("._-") or "customer"
    if len(base) < 3:
        base = (base + "-user")[:32]
    return base[:28]


IMAGE_TYPES = {b"\x89PNG\r\n\x1a\n": ("image/png", "png"),
               b"\xff\xd8\xff": ("image/jpeg", "jpg"),
               b"GIF87a": ("image/gif", "gif"),
               b"GIF89a": ("image/gif", "gif")}


def sniff_image(data: bytes):
    """Real file-type check for receipt uploads (spec §4): magic bytes,
    never the client-supplied name/type. Returns (mime, ext) or None."""
    for magic, kind in IMAGE_TYPES.items():
        if data.startswith(magic):
            return kind
    if len(data) > 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ("image/webp", "webp")
    return None


def fmt_toman(n) -> str:
    return f"{int(n or 0):,}".replace(",", "٬")


def jalali(ts) -> str:
    """Gregorian timestamp -> Jalali date string (display only)."""
    if not ts:
        return "—"
    import datetime as _dt

    d = _dt.datetime.fromtimestamp(int(ts), _dt.timezone.utc).date()
    gy, gm, gd = d.year, d.month, d.day
    g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    if gy > 1600:
        jy, gy = 979, gy - 1600
    else:
        jy, gy = 0, gy - 621
    gy2 = gy + 1 if gm > 2 else gy
    days = (365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100
            + (gy2 + 399) // 400 - 80 + gd + g_d_m[gm - 1])
    jy += 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    jm = 1 + min(days // 31, 6) if days < 186 else 7 + (days - 186) // 30
    jd = 1 + (days - (jm - 1) * 31 if jm <= 6
              else days - 186 - (jm - 7) * 30)
    return f"{jy}/{jm:02d}/{jd:02d}"


class ShopError(ValueError):
    def __init__(self, message, status=422):
        super().__init__(message)
        self.status = status


class Shop:
    """Customers, plans, card-to-card orders, activation, renewal/topup/
    plan-change, daily cap, grace and expiry warnings (spec §3.1-§3.4,
    §3.8, §3.10 receipt defence). Money is integer Toman; the order price
    and plan terms are snapshotted at order creation."""

    def __init__(self, store: Store, worker: Worker):
        self.store = store
        self.worker = worker
        worker.shop = self
        # section 7: bot/alert engine subscribes to shop events
        # (new order/receipt, approve/reject) without a second brain.
        self.event_hook = None

    def _emit(self, kind, **payload):
        if self.event_hook is not None:
            try:
                self.event_hook(kind, payload)
            except Exception:
                pass  # alerts/bot must never break a sale

    # ---------------------------------------------------------- helpers
    def settings(self):
        return self.store.get_settings()

    def services(self) -> list:
        conn = self.store.connection() or {}
        return json.loads(conn.get("services_json") or "[]")

    def notice(self, conn, customer_id, kind, title, body="",
               dedupe_key=None, now=None):
        conn.execute(
            "INSERT OR IGNORE INTO notices(customer_id,kind,title,body,"
            "dedupe_key,created_at) VALUES(?,?,?,?,?,?)",
            (customer_id, kind, title, body, dedupe_key,
             now or int(time.time())))

    def send_email(self, to, subject, body) -> bool:
        s = self.settings()
        if not s["smtp_host"] or not s["smtp_from"]:
            return False
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = s["smtp_from"], to, subject
        msg.set_content(body)
        try:
            with smtplib.SMTP(s["smtp_host"], int(s["smtp_port"]),
                              timeout=20) as smtp:
                if s["smtp_use_tls"]:
                    smtp.starttls()
                if s["smtp_username"]:
                    smtp.login(s["smtp_username"],
                               self.store.get_secret("smtp_password"))
                smtp.send_message(msg)
            return True
        except Exception:
            return False

    # ------------------------------------------- section 6: invite & earn
    # Spec §3.7: every account has an invite link/code; tiered commission
    # (default 10/14/18% by buyer count) on the invitee's first purchase
    # and renewals — NOT top-up/plan-change unless the operator enables
    # them. Commission is born pending on confirmed payment, settles to
    # the wallet ledger after the configurable period (min-payout gate),
    # and a refund reverses it (pending cancels/reduces, settled posts a
    # reversal entry; spent money becomes clawback debt, never a
    # negative wallet). Self-invite (same canonical Gmail / device /
    # fingerprint / optionally IP) and invite loops earn nothing.
    @staticmethod
    def normalize_invite_code(code) -> str:
        return re.sub(r"\s+", "", str(code or "")).strip().upper()[:40]

    def _new_invite_code(self, conn, s=None) -> str:
        s = s or self.settings()
        prefix = re.sub(r"[^A-Z0-9-]", "",
                        str(s.get("invite_code_prefix") or "INV-").upper())
        length = max(4, min(24, int(s.get("invite_code_length") or 8)))
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        while True:
            code = prefix + "".join(secrets.choice(alphabet)
                                    for _ in range(length))
            if not conn.execute(
                    "SELECT 1 FROM customers WHERE invite_code=?",
                    (code,)).fetchone():
                return code

    def ensure_invite_code(self, customer_id) -> str:
        with self.store.lock, self.store.conn() as c:
            row = c.execute("SELECT invite_code FROM customers WHERE id=?",
                            (customer_id,)).fetchone()
            if not row:
                raise ShopError("مشتری پیدا نشد.", 404)
            if row["invite_code"]:
                return row["invite_code"]
            code = self._new_invite_code(c)
            c.execute("UPDATE customers SET invite_code=? WHERE id=?",
                      (code, customer_id))
            return code

    def invite_tier(self, buyers, s=None) -> dict:
        """Tier by number of invitees who bought (spec §3.7: 10-18%)."""
        s = s or self.settings()
        tiers = sorted(
            ({"buyers": int(t.get("buyers", 1)),
              "percent": float(t.get("percent", 0))}
             for t in s["invite_commission_tiers"]),
            key=lambda t: t["buyers"])
        current = {"buyers": 0, "percent": 0}
        nxt = None
        for tier in tiers:
            if buyers >= tier["buyers"]:
                current = tier
            elif nxt is None:
                nxt = tier
        if not s["invite_enabled"]:
            current = {**current, "percent": 0}
        return {"percent": current["percent"],
                "effective_percent": (current["percent"]
                                      or (nxt["percent"] if nxt else 0)),
                "tier_buyers": current["buyers"], "buyers": int(buyers),
                "next_percent": nxt["percent"] if nxt else None,
                "next_buyers": nxt["buyers"] if nxt else None,
                "to_next_buyers": (nxt["buyers"] - buyers) if nxt else None,
                "enabled": bool(s["invite_enabled"]),
                "tiers": tiers}

    def _invite_ancestors(self, conn, customer_id) -> list:
        """invited_by chain above a customer (loop defence)."""
        chain, seen, current = [], set(), customer_id
        while current and current not in seen and len(chain) < 100:
            seen.add(current)
            row = conn.execute(
                "SELECT invited_by_customer_id FROM customers WHERE id=?",
                (current,)).fetchone()
            if not row or not row["invited_by_customer_id"]:
                break
            current = row["invited_by_customer_id"]
            chain.append(current)
        return chain

    def _invite_signal_hashes(self, device_id="", fingerprint="", ip=""):
        return (self._hash_signal("device", device_id),
                self._hash_signal("fingerprint", fingerprint),
                self._hash_signal("ip", ip))

    def _inviter_device_hashes(self, conn, inviter_id):
        device, finger, ip = set(), set(), set()
        row = conn.execute(
            "SELECT reg_device_hash,reg_fingerprint_hash,reg_ip_hash"
            " FROM customers WHERE id=?", (inviter_id,)).fetchone()
        if row:
            if row["reg_device_hash"]:
                device.add(row["reg_device_hash"])
            if row["reg_fingerprint_hash"]:
                finger.add(row["reg_fingerprint_hash"])
            if row["reg_ip_hash"]:
                ip.add(row["reg_ip_hash"])
        # the phone the inviter trialled from is also "their device"
        for r in conn.execute(
                "SELECT device_hash,fingerprint_hash,ip_hash"
                " FROM trial_ledger WHERE customer_id=?", (inviter_id,)):
            if r["device_hash"]:
                device.add(r["device_hash"])
            if r["fingerprint_hash"]:
                finger.add(r["fingerprint_hash"])
            if r["ip_hash"]:
                ip.add(r["ip_hash"])
        return device, finger, ip

    def _record_invite_attempt(self, conn, inviter_id, invitee_id, code,
                               email_hash, device_hash, fingerprint_hash,
                               ip_hash, result, reason, now):
        conn.execute(
            "INSERT INTO invite_attempts(inviter_customer_id,"
            "invitee_customer_id,code_text,email_hash,device_hash,"
            "fingerprint_hash,ip_hash,result,reason,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (inviter_id, invitee_id, code, email_hash, device_hash,
             fingerprint_hash, ip_hash, result, reason, now))

    def _resolve_invite(self, conn, code_text, canon, device_hash,
                        fingerprint_hash, ip_hash, s):
        """Decide an invite at registration. Returns (inviter_id|None,
        reason). Reason '' = accepted; otherwise the link is refused
        (account may still register, it just earns the inviter nothing)
        — except an invalid code in reject mode, handled by caller."""
        if not code_text:
            return None, ""
        if not s["invite_enabled"]:
            return None, "invite_disabled"
        row = conn.execute(
            "SELECT * FROM customers WHERE invite_code=?",
            (code_text,)).fetchone()
        if not row:
            return None, "invalid_code"
        inviter = dict(row)
        if inviter.get("invite_disabled") or inviter["status"] != "active":
            return inviter["id"], "inviter_disabled"
        if inviter["email_canonical"] == canon:
            return inviter["id"], "self_gmail"
        # loop: the new Gmail already sits in the inviter's own chain
        if s["invite_loop_defence"]:
            for ancestor_id in self._invite_ancestors(conn, inviter["id"]):
                anc = conn.execute(
                    "SELECT email_canonical FROM customers WHERE id=?",
                    (ancestor_id,)).fetchone()
                if anc and anc["email_canonical"] == canon:
                    return inviter["id"], "invite_loop"
        device, finger, ip = self._inviter_device_hashes(conn, inviter["id"])
        if s["invite_block_same_device"] and device_hash \
                and device_hash in device:
            return inviter["id"], "self_device"
        if s["invite_block_same_fingerprint"] and fingerprint_hash \
                and fingerprint_hash in finger:
            return inviter["id"], "self_fingerprint"
        if s["invite_block_same_ip"] and ip_hash and ip_hash in ip:
            return inviter["id"], "self_ip"
        cap = int(s["invite_max_invitees_per_inviter"] or 0)
        if cap:
            n = conn.execute(
                "SELECT COUNT(*) n FROM customers"
                " WHERE invited_by_customer_id=?",
                (inviter["id"],)).fetchone()["n"]
            if n >= cap:
                return inviter["id"], "inviter_cap"
        return inviter["id"], ""

    def regenerate_invite_code(self, customer_id, operator="",
                               now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        if not operator and not s["invite_customer_can_regenerate"]:
            raise ShopError("عوض‌کردن کد دعوت در تنظیمات خاموش است.", 403)
        with self.store.lock, self.store.conn() as c:
            if not c.execute("SELECT 1 FROM customers WHERE id=?",
                             (customer_id,)).fetchone():
                raise ShopError("مشتری پیدا نشد.", 404)
            code = self._new_invite_code(c, s)
            c.execute("UPDATE customers SET invite_code=? WHERE id=?",
                      (code, customer_id))
        self.store.audit(operator or str(customer_id),
                         "invite.regenerate", f"customer={customer_id}")
        return {"invite_code": code,
                "invite_link_path": f"/register?invite={code}"}

    def set_invite_disabled(self, customer_id, disabled, operator,
                            now=None) -> dict:
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "UPDATE customers SET invite_disabled=? WHERE id=?",
                (1 if disabled else 0, customer_id))
            if not cur.rowcount:
                raise ShopError("مشتری پیدا نشد.", 404)
        self.store.audit(operator, "invite.disabled",
                         f"customer={customer_id} disabled={bool(disabled)}")
        return {"customer_id": customer_id, "invite_disabled": bool(disabled)}

    def assign_inviter(self, customer_id, inviter_id, operator,
                       now=None) -> dict:
        """Operator correction of who invited a customer (configurable),
        with self + loop defence. Existing commissions are untouched."""
        now = now or int(time.time())
        s = self.settings()
        if not s["invite_operator_can_assign"]:
            raise ShopError("ثبت دستی دعوت‌کننده در تنظیمات خاموش است.", 403)
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            cust = c.execute("SELECT * FROM customers WHERE id=?",
                             (customer_id,)).fetchone()
            if not cust:
                raise ShopError("مشتری پیدا نشد.", 404)
            if inviter_id in (None, "", 0, "0"):
                c.execute("UPDATE customers SET invited_by_customer_id=NULL,"
                          "invite_attached_at=NULL WHERE id=?",
                          (customer_id,))
                result = {"customer_id": customer_id, "inviter_id": None}
            else:
                inviter_id = int(inviter_id)
                inviter = c.execute("SELECT * FROM customers WHERE id=?",
                                    (inviter_id,)).fetchone()
                if not inviter:
                    raise ShopError("دعوت‌کننده پیدا نشد.", 404)
                if inviter_id == customer_id:
                    raise ShopError("کسی دعوت‌کننده خودش نمی‌شود.", 409)
                if s["invite_loop_defence"] and customer_id in \
                        self._invite_ancestors(c, inviter_id):
                    raise ShopError(
                        "حلقه دعوت می‌شود: این حساب بالای زنجیره دعوت "
                        "آن حساب است.", 409)
                if inviter["email_canonical"] == cust["email_canonical"]:
                    raise ShopError("دعوت از خود (همان جیمیل) مجاز نیست.",
                                    409)
                c.execute(
                    "UPDATE customers SET invited_by_customer_id=?,"
                    "invite_attached_at=? WHERE id=?",
                    (inviter_id, now, customer_id))
                result = {"customer_id": customer_id,
                          "inviter_id": inviter_id}
        self.store.audit(operator, "invite.assign", str(result))
        return result

    def _invite_buyers_count(self, conn, inviter_id, include_invitee=None):
        rows = {r["invitee_customer_id"] for r in conn.execute(
            "SELECT DISTINCT invitee_customer_id FROM invite_commissions"
            " WHERE inviter_customer_id=? AND status IN"
            " ('pending','settled','partially_reversed')", (inviter_id,))}
        if include_invitee:
            rows.add(include_invitee)
        return len(rows)

    def _create_invite_commission_locked(self, c, order, now):
        """Born pending on confirmed payment (called from
        _finalize_payment_locked, exactly once per order)."""
        s = self.settings()
        if not s["invite_enabled"] or order["kind"] == "wallet_charge":
            return None
        invitee_id = order["customer_id"]
        payer_id = order.get("payer_customer_id") or invitee_id
        if payer_id != invitee_id:
            if payer_id == (c.execute(
                    "SELECT invited_by_customer_id FROM customers"
                    " WHERE id=?", (invitee_id,)).fetchone() or [None])[0]:
                return None  # inviter paying for own invitee: no loop
            if not s["invite_commission_on_reseller_payment"]:
                return None
        cust_row = c.execute("SELECT * FROM customers WHERE id=?",
                             (invitee_id,)).fetchone()
        if not cust_row or not cust_row["invited_by_customer_id"]:
            return None
        inviter_id = cust_row["invited_by_customer_id"]
        if inviter_id == invitee_id:
            return None
        inviter_row = c.execute("SELECT * FROM customers WHERE id=?",
                                (inviter_id,)).fetchone()
        inviter = dict(inviter_row) if inviter_row else None
        if not inviter or inviter.get("invite_disabled") \
                or inviter["status"] != "active":
            return None
        if s["invite_require_invitee_email_verified"] \
                and not cust_row["email_verified"]:
            return None
        # self-invite re-check at money time: shared trial device
        if s["invite_block_same_device"] or \
                s["invite_block_same_fingerprint"]:
            inv_device, inv_finger, _ = self._inviter_device_hashes(
                c, inviter_id)
            own_device, own_finger, _ = self._inviter_device_hashes(
                c, invitee_id)
            if s["invite_block_same_device"] and inv_device & own_device:
                return None
            if s["invite_block_same_fingerprint"] \
                    and inv_finger & own_finger:
                return None
        kind = order["kind"]
        prior = c.execute(
            "SELECT COUNT(*) n FROM orders WHERE customer_id=? AND id<>?"
            " AND status='approved' AND kind IN ('purchase','renewal')",
            (invitee_id, order["id"])).fetchone()["n"]
        if kind == "purchase":
            comm_kind = "first_purchase" if not prior else "renewal"
        elif kind == "renewal":
            comm_kind = "renewal"
        elif kind in ("topup", "plan_change", "reseller_bulk"):
            comm_kind = kind
        else:
            return None
        allowed = {
            "first_purchase": s["invite_commission_on_first_purchase"],
            "renewal": s["invite_commission_on_renewal"],
            "topup": s["invite_commission_on_topup"],
            "plan_change": s["invite_commission_on_plan_change"],
            "reseller_bulk": s["invite_commission_on_reseller_bulk"],
        }[comm_kind]
        if not allowed:
            return None
        if comm_kind == "renewal" and int(s["invite_renewal_max_count"]):
            done = c.execute(
                "SELECT COUNT(*) n FROM invite_commissions"
                " WHERE invitee_customer_id=? AND kind='renewal'"
                " AND status IN ('pending','settled','partially_reversed')",
                (invitee_id,)).fetchone()["n"]
            if done >= int(s["invite_renewal_max_count"]):
                return None
        net_paid = int(order["amount_toman"]) + int(order["wallet_used_toman"])
        base = int(order.get("list_amount_toman") or net_paid) \
            if s["invite_commission_base"] == "list_amount" else net_paid
        if base <= 0 or base < int(s["invite_min_order_toman"] or 0):
            return None
        buyers = self._invite_buyers_count(c, inviter_id, invitee_id)
        tier = self.invite_tier(buyers, s)
        amount = self._pct_of(base, tier["percent"], s)
        if int(s["invite_max_commission_toman"] or 0):
            amount = min(amount, int(s["invite_max_commission_toman"]))
        if amount <= 0:
            return None
        due = now + int(s["invite_settlement_days"]) * 86400
        cur = c.execute(
            "INSERT OR IGNORE INTO invite_commissions("
            "inviter_customer_id,invitee_customer_id,order_id,kind,"
            "base_amount_toman,percent,amount_toman,buyers_count,status,"
            "settlement_due_at,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,'pending',?,?,?)",
            (inviter_id, invitee_id, order["id"], comm_kind, base,
             tier["percent"], amount, buyers, due, now, now))
        if not cur.rowcount:
            return None
        commission_id = int(cur.lastrowid)
        if s["invite_notify_inviter"]:
            self.notice(
                c, inviter_id, "invite_commission_pending",
                "کمیسیون دعوت در انتظار تسویه 🎉",
                f"{cust_row['username']} خرید کرد؛ "
                f"{fmt_toman(amount)} تومان کمیسیون "
                f"({tier['percent']:g}٪) بعد از "
                f"{s['invite_settlement_days']} روز به کیف پولت می‌آید.",
                dedupe_key=f"invite-commission:{commission_id}", now=now)
        return commission_id

    def settle_invite_commissions(self, now=None, force_ids=None,
                                  operator="") -> dict:
        """Pending -> wallet ledger (kind=commission) once due and the
        inviter's due total reaches the configurable min payout.
        Clawback debt is offset first. Idempotent per commission."""
        now = now or int(time.time())
        s = self.settings()
        force_ids = {int(x) for x in (force_ids or [])}
        settled, held = [], 0
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM invite_commissions WHERE status='pending'"
                " ORDER BY settlement_due_at, id")]
            due = [r for r in rows
                   if r["settlement_due_at"] <= now or r["id"] in force_ids]
            by_inviter = {}
            for row in due:
                by_inviter.setdefault(row["inviter_customer_id"],
                                      []).append(row)
            min_payout = int(s["invite_min_payout_toman"] or 0)
            for inviter_id, group in by_inviter.items():
                total = sum(r["amount_toman"] - r["reversed_toman"]
                            for r in group)
                forced = any(r["id"] in force_ids for r in group)
                if min_payout and total < min_payout and not forced:
                    held += len(group)
                    continue
                for row in group:
                    net = row["amount_toman"] - row["reversed_toman"]
                    if net <= 0:
                        c.execute(
                            "UPDATE invite_commissions SET"
                            " status='cancelled',updated_at=? WHERE id=?",
                            (now, row["id"]))
                        continue
                    ledger_id = self._ledger_post(
                        c, inviter_id, net, "commission",
                        f"کمیسیون دعوت سفارش #{row['order_id']} "
                        f"({row['percent']:g}٪)",
                        order_id=row["order_id"],
                        actor=operator or "system",
                        idempotency_key=f"invite-commission:{row['id']}",
                        now=now)
                    c.execute(
                        "UPDATE invite_commissions SET status='settled',"
                        "settled_at=?,ledger_id=?,updated_at=? WHERE id=?",
                        (now, ledger_id, now, row["id"]))
                    settled.append(row["id"])
                    # offset clawback debt from earlier reversals
                    debt = c.execute(
                        "SELECT COALESCE(SUM(clawback_pending_toman),0) n"
                        " FROM invite_commissions"
                        " WHERE inviter_customer_id=?"
                        " AND clawback_pending_toman>0",
                        (inviter_id,)).fetchone()["n"]
                    if debt:
                        balance = c.execute(
                            "SELECT wallet_balance_toman FROM customers"
                            " WHERE id=?", (inviter_id,)).fetchone()[0]
                        pay = min(int(debt), int(balance))
                        if pay:
                            self._ledger_post(
                                c, inviter_id, -pay, "commission",
                                "تسویه بدهی برگشت کمیسیون دعوت",
                                actor=operator or "system", now=now)
                            remaining = pay
                            for drow in c.execute(
                                    "SELECT id,clawback_pending_toman"
                                    " FROM invite_commissions"
                                    " WHERE inviter_customer_id=?"
                                    " AND clawback_pending_toman>0"
                                    " ORDER BY id", (inviter_id,)).fetchall():
                                take = min(remaining,
                                           drow["clawback_pending_toman"])
                                c.execute(
                                    "UPDATE invite_commissions SET"
                                    " clawback_pending_toman="
                                    "clawback_pending_toman-?,updated_at=?"
                                    " WHERE id=?",
                                    (take, now, drow["id"]))
                                remaining -= take
                                if not remaining:
                                    break
                    if s["invite_notify_inviter"]:
                        self.notice(
                            c, inviter_id, "invite_commission_settled",
                            "کمیسیون دعوت به کیف پولت آمد ✓",
                            f"{fmt_toman(net)} تومان کمیسیون دعوت "
                            "تسویه شد و قابل خرج است.",
                            dedupe_key=f"invite-settled:{row['id']}",
                            now=now)
        if settled:
            self.store.audit(operator or "system", "invite.settle",
                             f"commissions={settled}")
        return {"settled": settled, "settled_count": len(settled),
                "held_min_payout": held}

    def _reverse_invite_commission_locked(self, c, order, refund_amount,
                                          paid, operator, now):
        """Refund -> commission reversal, proportional to the refund.
        Pending: net shrinks / cancels. Settled: reversal ledger entry;
        already-spent part becomes clawback debt."""
        row = c.execute(
            "SELECT * FROM invite_commissions WHERE order_id=?",
            (order["id"],)).fetchone()
        if not row or paid <= 0:
            return None
        comm = dict(row)
        cumulative_refunded = int(order["refunded_toman"]) + refund_amount
        target = int(comm["amount_toman"] * cumulative_refunded // paid) \
            if cumulative_refunded < paid else comm["amount_toman"]
        delta = target - int(comm["reversed_toman"])
        if delta <= 0:
            return None
        net_after = comm["amount_toman"] - target
        if comm["status"] == "pending":
            status = "cancelled" if net_after <= 0 else "pending"
            c.execute(
                "UPDATE invite_commissions SET reversed_toman=?,"
                "status=?,reason=?,updated_at=? WHERE id=?",
                (target, status, "بازپرداخت سفارش", now, comm["id"]))
        elif comm["status"] in ("settled", "partially_reversed"):
            balance = c.execute(
                "SELECT wallet_balance_toman FROM customers WHERE id=?",
                (comm["inviter_customer_id"],)).fetchone()[0]
            debit = min(delta, int(balance))
            if debit:
                self._ledger_post(
                    c, comm["inviter_customer_id"], -debit, "commission",
                    f"برگشت کمیسیون دعوت به‌خاطر بازپرداخت سفارش "
                    f"{order['code']}",
                    order_id=order["id"], actor=operator,
                    related_ledger_id=comm.get("ledger_id"), now=now)
            clawback = delta - debit
            status = "reversed" if net_after <= 0 else "partially_reversed"
            c.execute(
                "UPDATE invite_commissions SET reversed_toman=?,"
                "clawback_pending_toman=clawback_pending_toman+?,"
                "status=?,reason=?,updated_at=? WHERE id=?",
                (target, clawback, status, "بازپرداخت سفارش",
                 now, comm["id"]))
        else:
            return None
        s = self.settings()
        if s["invite_notify_inviter"]:
            self.notice(
                c, comm["inviter_customer_id"],
                "invite_commission_reversed",
                "کمیسیون دعوت برگشت خورد",
                f"به‌خاطر بازپرداخت سفارش، {fmt_toman(delta)} تومان "
                "از کمیسیون دعوت کم شد.",
                dedupe_key=f"invite-reversed:{comm['id']}:{target}",
                now=now)
        return {"commission_id": comm["id"], "reversed_toman": delta}

    def cancel_invite_commission(self, commission_id, operator,
                                 reason="", now=None) -> dict:
        """Operator cancel: pending cancels; settled reverses in full."""
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT * FROM invite_commissions WHERE id=?",
                (commission_id,)).fetchone()
            if not row:
                raise ShopError("کمیسیون پیدا نشد.", 404)
            comm = dict(row)
            net = comm["amount_toman"] - comm["reversed_toman"]
            if net <= 0 or comm["status"] in ("cancelled", "reversed"):
                raise ShopError("این کمیسیون قبلاً بسته شده است.", 409)
            order = dict(c.execute("SELECT * FROM orders WHERE id=?",
                                   (comm["order_id"],)).fetchone())
            paid = int(order["amount_toman"]) + int(order["wallet_used_toman"])
            # reuse proportional path with a full-refund equivalent
            fake = {**order, "refunded_toman": 0}
            result = self._reverse_invite_commission_locked(
                c, fake, paid, paid, operator, now)
            c.execute(
                "UPDATE invite_commissions SET reason=? WHERE id=?",
                ((reason or "لغو اپراتور")[:300], commission_id))
        self.store.audit(operator, "invite.cancel",
                         f"commission={commission_id} {reason}")
        return {"ok": True, "commission_id": commission_id,
                "reversed": result}

    def invite_info(self, customer_id, operator=False, now=None) -> dict:
        now = now or int(time.time())
        self.settle_invite_commissions(now=now)
        s = self.settings()
        code = self.ensure_invite_code(customer_id)
        with self.store.conn() as c:
            cust = dict(c.execute("SELECT * FROM customers WHERE id=?",
                                  (customer_id,)).fetchone())
            inviter = None
            if cust.get("invited_by_customer_id"):
                row = c.execute(
                    "SELECT id,username,email FROM customers WHERE id=?",
                    (cust["invited_by_customer_id"],)).fetchone()
                if row:
                    inviter = {"id": row["id"], "username": row["username"]}
                    if operator or s["invite_show_invitee_email"]:
                        inviter["email"] = row["email"]
            invitees = []
            for r in c.execute(
                    "SELECT * FROM customers WHERE invited_by_customer_id=?"
                    " ORDER BY created_at", (customer_id,)):
                orders = c.execute(
                    "SELECT COUNT(*) n, COALESCE(SUM(amount_toman+"
                    "wallet_used_toman),0) paid FROM orders"
                    " WHERE customer_id=? AND status='approved'"
                    " AND kind IN ('purchase','renewal')",
                    (r["id"],)).fetchone()
                comm = c.execute(
                    "SELECT COALESCE(SUM(CASE WHEN status='pending'"
                    " THEN amount_toman-reversed_toman ELSE 0 END),0)"
                    " pending, COALESCE(SUM(CASE WHEN status IN"
                    " ('settled','partially_reversed')"
                    " THEN amount_toman-reversed_toman ELSE 0 END),0)"
                    " settled, COALESCE(SUM(reversed_toman),0) reversed"
                    " FROM invite_commissions WHERE inviter_customer_id=?"
                    " AND invitee_customer_id=?",
                    (customer_id, r["id"])).fetchone()
                entry = {"id": r["id"], "username": r["username"],
                         "joined_at": r["created_at"],
                         "bought": bool(orders["n"]),
                         "orders_count": orders["n"],
                         "paid_toman": orders["paid"],
                         "pending_toman": comm["pending"],
                         "settled_toman": comm["settled"],
                         "reversed_toman": comm["reversed"]}
                if operator or s["invite_show_invitee_email"]:
                    entry["email"] = r["email"]
                invitees.append(entry)
            commissions = [dict(r) for r in c.execute(
                "SELECT cm.*, cu.username AS invitee_username,"
                " o.code AS order_code FROM invite_commissions cm"
                " JOIN customers cu ON cu.id=cm.invitee_customer_id"
                " JOIN orders o ON o.id=cm.order_id"
                " WHERE cm.inviter_customer_id=? ORDER BY cm.id DESC"
                " LIMIT 200", (customer_id,))]
            attempts = [dict(r) for r in c.execute(
                "SELECT result,reason,COUNT(*) n FROM invite_attempts"
                " WHERE inviter_customer_id=? AND result='rejected'"
                " GROUP BY result,reason", (customer_id,))]
            buyers = self._invite_buyers_count(c, customer_id)
        totals = {
            "invitees": len(invitees),
            "buyers": sum(1 for i in invitees if i["bought"]),
            "pending_toman": sum(
                cm["amount_toman"] - cm["reversed_toman"]
                for cm in commissions if cm["status"] == "pending"),
            "settled_toman": sum(
                cm["amount_toman"] - cm["reversed_toman"]
                for cm in commissions
                if cm["status"] in ("settled", "partially_reversed")),
            "reversed_toman": sum(cm["reversed_toman"]
                                  for cm in commissions),
            "clawback_pending_toman": sum(
                cm["clawback_pending_toman"] for cm in commissions),
            "earned_toman": sum(
                cm["amount_toman"] - cm["reversed_toman"]
                for cm in commissions
                if cm["status"] in ("pending", "settled",
                                    "partially_reversed")),
        }
        return {
            "enabled": bool(s["invite_enabled"]),
            "invite_code": code,
            "invite_link_path": f"/register?invite={code}",
            "invite_disabled": bool(cust.get("invite_disabled")),
            "invited_by": inviter,
            "tier": self.invite_tier(buyers, s),
            "settlement_days": int(s["invite_settlement_days"]),
            "min_payout_toman": int(s["invite_min_payout_toman"]),
            "commission_on_renewal": bool(s["invite_commission_on_renewal"]),
            "totals": totals, "invitees": invitees,
            "commissions": [{
                "id": cm["id"], "invitee_id": cm["invitee_customer_id"],
                "invitee_username": cm["invitee_username"],
                "order_id": cm["order_id"], "order_code": cm["order_code"],
                "kind": cm["kind"],
                "base_amount_toman": cm["base_amount_toman"],
                "percent": cm["percent"],
                "amount_toman": cm["amount_toman"],
                "reversed_toman": cm["reversed_toman"],
                "net_toman": cm["amount_toman"] - cm["reversed_toman"],
                "clawback_pending_toman": cm["clawback_pending_toman"],
                "buyers_count": cm["buyers_count"],
                "status": cm["status"],
                "settlement_due_at": cm["settlement_due_at"],
                "settled_at": cm["settled_at"],
                "ledger_id": cm["ledger_id"],
                "created_at": cm["created_at"]} for cm in commissions],
            "rejected_attempts": attempts,
            "wallet": self.wallet_info(customer_id),
        }

    def invite_stats(self, now=None) -> dict:
        now = now or int(time.time())
        self.settle_invite_commissions(now=now)
        with self.store.conn() as c:
            def one(q, args=()):
                return c.execute(q, args).fetchone()
            invited = one("SELECT COUNT(*) n FROM customers"
                          " WHERE invited_by_customer_id IS NOT NULL")["n"]
            buyers = one(
                "SELECT COUNT(DISTINCT invitee_customer_id) n"
                " FROM invite_commissions WHERE status IN"
                " ('pending','settled','partially_reversed')")["n"]
            sums = one(
                "SELECT COALESCE(SUM(CASE WHEN status='pending'"
                " THEN amount_toman-reversed_toman ELSE 0 END),0) pending,"
                " COALESCE(SUM(CASE WHEN status IN"
                " ('settled','partially_reversed')"
                " THEN amount_toman-reversed_toman ELSE 0 END),0) settled,"
                " COALESCE(SUM(reversed_toman),0) reversed,"
                " COALESCE(SUM(clawback_pending_toman),0) clawback,"
                " COUNT(*) n FROM invite_commissions")
            rejected = one("SELECT COUNT(*) n FROM invite_attempts"
                           " WHERE result='rejected'")["n"]
            top = [dict(r) for r in c.execute(
                "SELECT cm.inviter_customer_id, cu.username,"
                " COUNT(DISTINCT cm.invitee_customer_id) buyers,"
                " COALESCE(SUM(cm.amount_toman-cm.reversed_toman),0) net"
                " FROM invite_commissions cm"
                " JOIN customers cu ON cu.id=cm.inviter_customer_id"
                " WHERE cm.status IN ('pending','settled',"
                "'partially_reversed')"
                " GROUP BY cm.inviter_customer_id ORDER BY net DESC"
                " LIMIT 20")]
            commissions = [dict(r) for r in c.execute(
                "SELECT cm.*, iu.username AS inviter_username,"
                " cu.username AS invitee_username, o.code AS order_code"
                " FROM invite_commissions cm"
                " JOIN customers iu ON iu.id=cm.inviter_customer_id"
                " JOIN customers cu ON cu.id=cm.invitee_customer_id"
                " JOIN orders o ON o.id=cm.order_id"
                " ORDER BY cm.id DESC LIMIT 200")]
            attempts = [dict(r) for r in c.execute(
                "SELECT a.*, cu.username AS inviter_username"
                " FROM invite_attempts a LEFT JOIN customers cu"
                " ON cu.id=a.inviter_customer_id"
                " ORDER BY a.id DESC LIMIT 100")]
        return {"invited_customers": invited, "buyers": buyers,
                "commissions_count": sums["n"],
                "pending_toman": sums["pending"],
                "settled_toman": sums["settled"],
                "reversed_toman": sums["reversed"],
                "clawback_pending_toman": sums["clawback"],
                "rejected_attempts": rejected, "top_inviters": top,
                "commissions": commissions, "attempts": attempts}

    # -------------------------------------------------------- customers
    def register(self, email, password, password2=None, now=None,
                 invite_code="", device_id="", fingerprint="",
                 ip="") -> dict:
        now = now or int(time.time())
        s = self.settings()
        if not s["registration_open"]:
            raise ShopError("ثبت‌نام در حال حاضر بسته است.", 403)
        email = (email or "").strip().lower()
        if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
                            email):
            raise ShopError("ایمیل معتبر وارد کن.")
        if s["gmail_only_registration"] and not email.endswith(
                ("@gmail.com", "@googlemail.com")):
            raise ShopError("ثبت‌نام فقط با جیمیل ممکن است.")
        if len(password or "") < int(s["password_min_length"]):
            raise ShopError(
                f"رمز حداقل {s['password_min_length']} حرف باشد.")
        if password2 is not None and password != password2:
            raise ShopError("تکرار رمز با رمز یکی نیست.")
        canon = canonical_email(email)
        base = username_base(email)
        # section 6: invite code (link/code at registration). Self-invite
        # (same canonical Gmail/device/fingerprint) and loops are refused
        # as a LINK — the account itself may still register, it just
        # earns the inviter nothing. Every attempt is recorded.
        invite_text = self.normalize_invite_code(invite_code)
        device_hash, fingerprint_hash, ip_hash = \
            self._invite_signal_hashes(device_id, fingerprint, ip)
        email_hash = self._hash_signal("email", canon)
        inviter_id, invite_reason = None, ""
        if invite_text:
            with self.store.lock, self.store.conn() as c:
                found_id, invite_reason = self._resolve_invite(
                    c, invite_text, canon, device_hash, fingerprint_hash,
                    ip_hash, s)
                if invite_reason:
                    self._record_invite_attempt(
                        c, found_id, None, invite_text, email_hash,
                        device_hash, fingerprint_hash, ip_hash,
                        "rejected", invite_reason, now)
                else:
                    inviter_id = found_id
            if invite_reason == "invalid_code" and \
                    s["invite_invalid_code_action"] == "reject":
                raise ShopError("کد دعوت معتبر نیست.", 422)
        with self.store.lock, self.store.conn() as c:
            if c.execute("SELECT 1 FROM customers WHERE email_canonical=?",
                         (canon,)).fetchone():
                raise ShopError("این جیمیل حساب دارد، وارد شو.", 409)
            if not s["account_deletion_allow_reregister"]:
                gone = c.execute(
                    "SELECT 1 FROM deleted_identities WHERE email_hash=?",
                    (self._hash_signal("email", canon),)).fetchone()
                if gone:
                    raise ShopError(
                        "این جیمیل قبلاً حساب داشته و حذف شده؛ ثبت‌نام "
                        "دوباره با آن ممکن نیست.", 409)
            username, n = base, 1
            while c.execute("SELECT 1 FROM customers WHERE username=?",
                            (username,)).fetchone():
                n += 1
                username = f"{base}-{n}"[:32]
            verified = 0 if (s["email_verification_required"]
                             and s["smtp_host"]) else 1
            code_hash, code_exp = None, None
            code = ""
            if not verified:
                code = f"{secrets.randbelow(1000000):06d}"
                code_hash = hashlib.sha256(code.encode()).hexdigest()
                code_exp = now + 900
            own_invite_code = self._new_invite_code(c, s)
            cur = c.execute(
                "INSERT INTO customers(email,email_canonical,username,"
                "password_hash,email_verified,verify_code_hash,"
                "verify_expires_at,invite_code,invited_by_customer_id,"
                "invite_attached_at,reg_device_hash,reg_fingerprint_hash,"
                "reg_ip_hash,created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (email, canon, username, hash_password(password), verified,
                 code_hash, code_exp, own_invite_code, inviter_id,
                 now if inviter_id else None, device_hash,
                 fingerprint_hash, ip_hash, now))
            customer_id = int(cur.lastrowid)
            if inviter_id:
                self._record_invite_attempt(
                    c, inviter_id, customer_id, invite_text, email_hash,
                    device_hash, fingerprint_hash, ip_hash,
                    "accepted", "", now)
                if s["invite_notify_inviter"]:
                    self.notice(
                        c, inviter_id, "invite_joined",
                        "یک نفر با دعوت تو آمد 🎉",
                        f"{username} با لینک دعوتت ثبت‌نام کرد؛ "
                        "با خریدش کمیسیون می‌گیری.",
                        dedupe_key=f"invite-joined:{customer_id}", now=now)
            self.notice(c, customer_id, "welcome", "به فروشگاه خوش آمدی",
                        f"یوزرنیم تو: {username}", now=now)
        self.store.audit(username, "customer.register", email)
        if code:
            self.send_email(email, "کد تأیید ایمیل",
                            f"کد تأیید تو: {code}\n۱۵ دقیقه معتبر است.")
        return self.customer(customer_id)

    def customer(self, customer_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM customers WHERE id=?",
                            (customer_id,)).fetchone()
        return dict(row) if row else None

    def login_customer(self, identifier, password, now=None) -> dict:
        now = now or int(time.time())
        ident = (identifier or "").strip().lower()
        with self.store.conn() as c:
            row = c.execute(
                "SELECT * FROM customers WHERE email_canonical=? OR email=?"
                " OR username=?",
                (canonical_email(ident), ident, ident)).fetchone()
        if not row or not check_password(password or "", row["password_hash"]):
            raise ShopError("ایمیل/یوزرنیم یا رمز درست نیست.", 401)
        if row["status"] != "active":
            raise ShopError("حساب تو غیرفعال شده؛ با پشتیبانی تماس بگیر.", 403)
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE customers SET last_login_at=? WHERE id=?",
                      (now, row["id"]))
        return dict(row)

    def verify_email(self, customer_id, code, now=None):
        now = now or int(time.time())
        cust = self.customer(customer_id)
        if not cust or cust["email_verified"]:
            return
        digest = hashlib.sha256((code or "").strip().encode()).hexdigest()
        if not cust["verify_code_hash"] or not hmac.compare_digest(
                digest, cust["verify_code_hash"]) \
                or (cust["verify_expires_at"] or 0) < now:
            raise ShopError("کد تأیید درست نیست یا منقضی شده.")
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE customers SET email_verified=1,"
                      "verify_code_hash=NULL WHERE id=?", (customer_id,))

    def request_reset(self, email, now=None) -> bool:
        """Password recovery code by email (spec §3.1). Returns False when
        mail is not configured, so the UI can say so honestly."""
        now = now or int(time.time())
        s = self.settings()
        if not s["smtp_host"]:
            return False
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM customers WHERE email_canonical=?",
                            (canonical_email(email or ""),)).fetchone()
        if row:
            code = f"{secrets.randbelow(1000000):06d}"
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE customers SET reset_code_hash=?,"
                          "reset_expires_at=? WHERE id=?",
                          (hashlib.sha256(code.encode()).hexdigest(),
                           now + 900, row["id"]))
            self.send_email(row["email"], "بازیابی رمز",
                            f"کد بازیابی رمز: {code}\n۱۵ دقیقه معتبر است.")
        return True  # same answer whether the account exists or not

    def reset_password(self, email, code, password, now=None):
        now = now or int(time.time())
        s = self.settings()
        if len(password or "") < int(s["password_min_length"]):
            raise ShopError(f"رمز حداقل {s['password_min_length']} حرف باشد.")
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM customers WHERE email_canonical=?",
                            (canonical_email(email or ""),)).fetchone()
        digest = hashlib.sha256((code or "").strip().encode()).hexdigest()
        if not row or not row["reset_code_hash"] or not hmac.compare_digest(
                digest, row["reset_code_hash"]) \
                or (row["reset_expires_at"] or 0) < now:
            raise ShopError("کد بازیابی درست نیست یا منقضی شده.")
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE customers SET password_hash=?,"
                      "reset_code_hash=NULL WHERE id=?",
                      (hash_password(password), row["id"]))
            c.execute("DELETE FROM customer_sessions WHERE customer_id=?",
                      (row["id"],))  # all devices out (spec §3.1)
        self.store.audit(row["username"], "customer.password_reset")

    # ------------------------------------------------------------ plans
    def plan_snapshot(self, plan: dict) -> dict:
        s = self.settings()
        device = int(plan["device_limit"] or 0) or int(s["default_device_limit"])
        daily = float(plan["daily_cap_gb"] or 0)
        if not s["plan_daily_cap_enabled"]:
            daily = 0
        return {"plan_id": plan["id"], "name": plan["name"],
                "kind": plan["kind"],
                "volume_gb": float(plan["volume_gb"]),
                "volume_bytes": int(float(plan["volume_gb"]) * GIB)
                if float(plan["volume_gb"]) > 0 else None,
                "duration_days": int(plan["duration_days"]),
                "daily_cap_gb": daily,
                "daily_cap_bytes": int(daily * GIB),
                "device_limit": device,
                "price_toman": int(plan["price_toman"]),
                "service_id": int(plan["service_id"]),
                "service_name": plan.get("service_name"),
                "grace_days": plan.get("grace_days"),
                "grace_gb": plan.get("grace_gb")}

    def save_plan(self, data: dict, plan_id=None, now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        name = (data.get("name") or "").strip()
        if not name:
            raise ShopError("نام پلن لازم است.")
        kind = data.get("kind") or "subscription"
        if kind not in ("subscription", "topup"):
            raise ShopError("نوع پلن معتبر نیست.")
        try:
            volume = float(data.get("volume_gb") or 0)
            duration = int(float(data.get("duration_days") or 0))
            daily = float(data.get("daily_cap_gb") or 0)
            device = int(float(data.get("device_limit") or 0))
            price = int(float(str(data.get("price_toman") or 0)
                              .replace(",", "").replace("٬", "")))
            service_id = int(data.get("service_id") or 0)
            sort_order = int(float(data.get("sort_order") or 0))
        except (TypeError, ValueError):
            raise ShopError("عددهای پلن را درست وارد کن.")
        if volume < 0 or daily < 0 or device < 0 or price < 0:
            raise ShopError("حجم/سقف/قیمت نمی‌تواند منفی باشد.")
        if kind == "topup" and volume <= 0:
            raise ShopError("پلن افزودن حجم باید حجم داشته باشد.")
        if kind == "subscription":
            if duration <= 0:
                raise ShopError("مدت پلن لازم است.")
            if duration not in [int(x) for x in s["plan_durations_days"]]:
                raise ShopError(
                    "این مدت در مدت‌های مجاز تنظیمات نیست "
                    f"({s['plan_durations_days']})؛ اول آن‌جا اضافه‌اش کن.")
        else:
            duration = 0
        if daily > 0 and not s["plan_daily_cap_enabled"]:
            raise ShopError("سقف روزانه پلن‌های پولی در تنظیمات خاموش است؛ "
                            "اول فعالش کن.")
        if service_id <= 0:
            raise ShopError("سرویس پنل اصلی را انتخاب کن (اول همگام‌سازی کن).")
        service_name = next((x.get("name") for x in self.services()
                             if int(x.get("id") or 0) == service_id), None)
        if self.services() and service_name is None:
            raise ShopError("این سرویس در پنل اصلی نیست یا به پل فروش "
                            "واگذار نشده است.")
        grace_days = data.get("grace_days")
        grace_gb = data.get("grace_gb")
        grace_days = float(grace_days) if str(grace_days or "") != "" else None
        grace_gb = float(grace_gb) if str(grace_gb or "") != "" else None
        values = (name, kind, volume, duration, daily, device, price,
                  service_id, service_name,
                  1 if data.get("active", True) not in (False, 0, "0", "")
                  else 0,
                  sort_order, (data.get("description") or "")[:500],
                  grace_days, grace_gb)
        with self.store.lock, self.store.conn() as c:
            if plan_id:
                c.execute(
                    "UPDATE plans SET name=?,kind=?,volume_gb=?,"
                    "duration_days=?,daily_cap_gb=?,device_limit=?,"
                    "price_toman=?,service_id=?,service_name=?,active=?,"
                    "sort_order=?,description=?,grace_days=?,grace_gb=?,"
                    "updated_at=? WHERE id=?", (*values, now, plan_id))
            else:
                cur = c.execute(
                    "INSERT INTO plans(name,kind,volume_gb,duration_days,"
                    "daily_cap_gb,device_limit,price_toman,service_id,"
                    "service_name,active,sort_order,description,grace_days,"
                    "grace_gb,created_at,updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (*values, now, now))
                plan_id = int(cur.lastrowid)
        return self.plan(plan_id)

    def plan(self, plan_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM plans WHERE id=?",
                            (plan_id,)).fetchone()
        return dict(row) if row else None

    def plans(self, active_only=False) -> list:
        q = "SELECT * FROM plans"
        if active_only:
            q += " WHERE active=1"
        q += " ORDER BY sort_order, price_toman, id"
        with self.store.conn() as c:
            return [dict(r) for r in c.execute(q)]

    def delete_plan(self, plan_id):
        with self.store.lock, self.store.conn() as c:
            used = c.execute("SELECT COUNT(*) n FROM orders WHERE plan_id=?",
                             (plan_id,)).fetchone()["n"]
            if used:
                c.execute("UPDATE plans SET active=0 WHERE id=?", (plan_id,))
                return "hidden"
            c.execute("DELETE FROM plans WHERE id=?", (plan_id,))
            return "deleted"

    # ---------------------------------------------------- subscriptions
    def current_subscription(self, customer_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute(
                "SELECT * FROM subscriptions WHERE customer_id=?"
                " ORDER BY id DESC LIMIT 1", (customer_id,)).fetchone()
        return dict(row) if row else None

    def subscription_state(self, sub, now=None) -> str:
        if not sub:
            return "none"
        now = now or int(time.time())
        if sub["status"] == "pending_activation":
            return "pending_activation"
        if sub.get("grace_until") and now <= sub["grace_until"] \
                and (now > (sub["expires_at"] or 0)
                     or (sub["volume_bytes"] is not None
                         and sub["used_bytes"] >= sub["volume_bytes"])):
            return "grace"
        if sub["expires_at"] and now > sub["expires_at"]:
            return "expired"
        if sub["volume_bytes"] is not None \
                and sub["used_bytes"] >= sub["volume_bytes"]:
            return "limited"
        if sub.get("reseller_cut"):
            return "reseller_cut"
        if sub.get("daily_suspended"):
            return "daily_capped"
        return "active"

    # ------------------------------------------- section 3: money core
    # Invariants (spec §2/§4): money is integer Toman; the ledger is
    # append-only (DB triggers); the cached balance moves only inside the
    # same transaction as its ledger row, via a conditional UPDATE, so a
    # debit that would go negative affects 0 rows and aborts the whole
    # order — double-spend is impossible even across processes.
    def _pct_of(self, amount, percent, s=None) -> int:
        s = s or self.settings()
        raw = amount * float(percent) / 100.0
        mode = s.get("discount_rounding", "floor")
        if mode == "ceil":
            return int(math.ceil(raw - 1e-9))
        if mode == "round":
            return int(math.floor(raw + 0.5))
        return int(math.floor(raw + 1e-9))

    def loyalty_tier(self, lifetime_spent, s=None) -> dict:
        """Current tier + distance to next (spec §3.5). Tier is read from
        cumulative net spend BEFORE the current order."""
        s = s or self.settings()
        tiers = sorted(
            ({"spent_toman": int(t.get("spent_toman", 0)),
              "percent": float(t.get("percent", 0))}
             for t in s["loyalty_tiers"]),
            key=lambda t: t["spent_toman"])
        current = {"spent_toman": 0, "percent": 0}
        nxt = None
        for tier in tiers:
            if lifetime_spent >= tier["spent_toman"]:
                current = tier
            elif nxt is None:
                nxt = tier
        if not s["loyalty_enabled"]:
            current = {**current, "percent": 0}
        return {"percent": current["percent"],
                "tier_spent_toman": current["spent_toman"],
                "lifetime_spent_toman": int(lifetime_spent),
                "next_percent": nxt["percent"] if nxt else None,
                "next_spent_toman": nxt["spent_toman"] if nxt else None,
                "to_next_toman": (nxt["spent_toman"] - lifetime_spent)
                if nxt else None,
                "enabled": bool(s["loyalty_enabled"])}

    def wallet_info(self, customer_id) -> dict:
        cust = self.customer(customer_id)
        if not cust:
            raise ShopError("مشتری پیدا نشد.", 404)
        s = self.settings()
        return {"balance_toman": int(cust.get("wallet_balance_toman") or 0),
                "lifetime_spent_toman":
                    int(cust.get("lifetime_spent_toman") or 0),
                "loyalty": self.loyalty_tier(
                    int(cust.get("lifetime_spent_toman") or 0), s),
                "charge_enabled": bool(s["pay_wallet"]
                                       and s["wallet_charge_enabled"]),
                "charge_min_toman": int(s["wallet_charge_min_toman"]),
                "charge_max_toman": int(s["wallet_charge_max_toman"]),
                "charge_presets": [int(x) for x in s["wallet_charge_presets"]],
                "bonus_percent": float(s["wallet_topup_bonus_percent"]),
                "currency_label": s["currency_label"]}

    def ledger_entries(self, customer_id=None, limit=100) -> list:
        q = ("SELECT l.*, cu.username FROM wallet_ledger l"
             " JOIN customers cu ON cu.id=l.customer_id")
        args = []
        if customer_id:
            q += " WHERE l.customer_id=?"
            args.append(customer_id)
        q += " ORDER BY l.id DESC LIMIT ?"
        args.append(int(limit))
        with self.store.conn() as c:
            return [dict(r) for r in c.execute(q, args)]

    def verify_wallet(self, customer_id=None) -> dict:
        """Recompute every balance from the ledger alone and check the
        balance_after chain — the traceability proof (spec §9.3)."""
        with self.store.conn() as c:
            if customer_id:
                custs = [dict(r) for r in c.execute(
                    "SELECT id,username,wallet_balance_toman FROM customers"
                    " WHERE id=?", (customer_id,))]
            else:
                custs = [dict(r) for r in c.execute(
                    "SELECT id,username,wallet_balance_toman FROM customers")]
            problems = []
            for cust in custs:
                running = 0
                for row in c.execute(
                        "SELECT * FROM wallet_ledger WHERE customer_id=?"
                        " ORDER BY id", (cust["id"],)):
                    running += row["amount_toman"]
                    if running != row["balance_after"] or running < 0:
                        problems.append(
                            {"customer_id": cust["id"],
                             "ledger_id": row["id"],
                             "expected": running,
                             "recorded": row["balance_after"]})
                if running != int(cust["wallet_balance_toman"] or 0):
                    problems.append(
                        {"customer_id": cust["id"], "ledger_id": None,
                         "expected": running,
                         "recorded": cust["wallet_balance_toman"]})
        return {"ok": not problems, "customers_checked": len(custs),
                "problems": problems}

    def _ledger_post(self, conn, customer_id, amount, kind, reason="",
                     order_id=None, actor="", related_ledger_id=None,
                     idempotency_key=None, now=None) -> int:
        """Post one ledger row + move the cached balance atomically.
        Caller owns the transaction. Debit is conditional on funds."""
        amount = int(amount)
        if amount == 0:
            raise ShopError("مبلغ تراکنش کیف پول صفر نمی‌شود.")
        now = now or int(time.time())
        if idempotency_key:
            existing = conn.execute(
                "SELECT id FROM wallet_ledger WHERE idempotency_key=?",
                (idempotency_key,)).fetchone()
            if existing:
                return int(existing["id"])
        if amount < 0:
            cur = conn.execute(
                "UPDATE customers SET wallet_balance_toman="
                "wallet_balance_toman+? WHERE id=?"
                " AND wallet_balance_toman>=?",
                (amount, customer_id, -amount))
            if not cur.rowcount:
                raise ShopError(
                    "موجودی کیف پول کافی نیست؛ این مبلغ قبلاً خرج شده یا "
                    "موجودی کمتر از سهم انتخابی است.", 409)
        else:
            cur = conn.execute(
                "UPDATE customers SET wallet_balance_toman="
                "wallet_balance_toman+? WHERE id=?", (amount, customer_id))
            if not cur.rowcount:
                raise ShopError("مشتری پیدا نشد.", 404)
        balance_after = conn.execute(
            "SELECT wallet_balance_toman FROM customers WHERE id=?",
            (customer_id,)).fetchone()[0]
        cur = conn.execute(
            "INSERT INTO wallet_ledger(customer_id,amount_toman,"
            "balance_after,kind,reason,order_id,related_ledger_id,actor,"
            "idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (customer_id, amount, balance_after, kind, (reason or "")[:300],
             order_id, related_ledger_id, actor, idempotency_key, now))
        return int(cur.lastrowid)

    def adjust_wallet(self, customer_id, amount, reason, operator,
                      now=None) -> dict:
        """Operator correction with reason (spec §3.10): a new ledger
        entry, never an edit. Negative cannot exceed the balance."""
        now = now or int(time.time())
        s = self.settings()
        if not s["wallet_adjustment_enabled"]:
            raise ShopError("اصلاح موجودی در تنظیمات خاموش است.", 403)
        amount = int(amount or 0)
        if amount == 0:
            raise ShopError("مبلغ اصلاح را وارد کن (مثبت یا منفی).")
        if not (reason or "").strip():
            raise ShopError("دلیل اصلاح موجودی لازم است تا در دفتر بماند.")
        if not self.customer(customer_id):
            raise ShopError("مشتری پیدا نشد.", 404)
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            ledger_id = self._ledger_post(
                c, customer_id, amount, "operator_adjustment", reason,
                actor=operator, now=now)
            self.notice(c, customer_id, "wallet_adjustment",
                        "موجودی کیف پولت اصلاح شد",
                        f"{amount:+,} تومان — {reason}", now=now)
        self.store.audit(operator, "wallet.adjust",
                         f"customer={customer_id} amount={amount} {reason}")
        return {"ledger_id": ledger_id, "wallet": self.wallet_info(customer_id)}

    def reverse_ledger(self, ledger_id, operator, reason, now=None) -> dict:
        """Reverse one entry with an opposite entry (spec §3.10)."""
        now = now or int(time.time())
        if not (reason or "").strip():
            raise ShopError("دلیل برگشت تراکنش لازم است.")
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM wallet_ledger WHERE id=?",
                            (ledger_id,)).fetchone()
            if not row:
                raise ShopError("تراکنش دفتر پیدا نشد.", 404)
            if row["kind"] == "reversal":
                raise ShopError("تراکنش برگشتی را دوباره برگشت نمی‌زنیم.", 409)
            if c.execute("SELECT 1 FROM wallet_ledger"
                         " WHERE related_ledger_id=? AND kind='reversal'",
                         (ledger_id,)).fetchone():
                raise ShopError("این تراکنش قبلاً برگشت خورده است.", 409)
            new_id = self._ledger_post(
                c, row["customer_id"], -row["amount_toman"], "reversal",
                reason, order_id=row["order_id"], actor=operator,
                related_ledger_id=ledger_id,
                idempotency_key=f"reversal:{ledger_id}", now=now)
        self.store.audit(operator, "wallet.reverse",
                         f"ledger={ledger_id} {reason}")
        return {"ledger_id": new_id,
                "wallet": self.wallet_info(row["customer_id"])}

    # -------------------------------------------------- discount codes
    @staticmethod
    def normalize_code(code) -> str:
        return re.sub(r"\s+", "", (code or "")).strip().upper()[:40]

    def save_discount_code(self, data: dict, code_id=None, operator="",
                           now=None) -> dict:
        now = now or int(time.time())
        code = self.normalize_code(data.get("code"))
        if not code:
            code = "OFF-" + secrets.token_hex(3).upper()
        if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{1,39}", code):
            raise ShopError("کد تخفیف فقط حرف انگلیسی، عدد، خط تیره و زیرخط باشد.")
        kind = data.get("kind") or "percent"
        if kind not in ("percent", "fixed"):
            raise ShopError("نوع کد تخفیف معتبر نیست.")
        try:
            pct = float(data.get("value_percent") or 0)
            fixed = int(float(str(data.get("value_toman") or 0)
                              .replace(",", "").replace("٬", "")))
            max_disc = int(data.get("max_discount_toman") or 0)
            min_order = int(data.get("min_order_toman") or 0)
            max_total = int(data.get("max_uses_total") or 0)
            max_per = int(data.get("max_uses_per_customer") or 0)
            starts = int(data["starts_at"]) if data.get("starts_at") else None
            expires = int(data["expires_at"]) if data.get("expires_at") else None
        except (TypeError, ValueError):
            raise ShopError("عددهای کد تخفیف را درست وارد کن.")
        if kind == "percent" and not (0 < pct <= 100):
            raise ShopError("درصد کد تخفیف بین ۱ تا ۱۰۰ باشد.")
        if kind == "fixed" and fixed <= 0:
            raise ShopError("مبلغ ثابت کد تخفیف را وارد کن.")
        if min(max_disc, min_order, max_total, max_per) < 0:
            raise ShopError("سقف‌ها نمی‌توانند منفی باشند.")
        if starts and expires and expires <= starts:
            raise ShopError("انقضای کد باید بعد از شروعش باشد.")
        applies = (data.get("applies_to") or "all").strip()
        valid_kinds = {"all", "purchase", "renewal", "topup", "plan_change"}
        if not applies or not set(applies.split(",")) <= valid_kinds:
            raise ShopError("کاربرد کد تخفیف معتبر نیست.")
        plan_ids = re.sub(r"[^0-9,]", "", str(data.get("plan_ids") or ""))
        values = (code, kind, pct if kind == "percent" else 0,
                  fixed if kind == "fixed" else 0, max_disc, min_order,
                  max_total, max_per, starts, expires, applies, plan_ids,
                  1 if data.get("first_purchase_only") in
                  ("1", "true", True, 1) else 0,
                  1 if data.get("active", True) not in (False, 0, "0", "")
                  else 0,
                  (data.get("note") or "")[:300])
        with self.store.lock, self.store.conn() as c:
            clash = c.execute(
                "SELECT id FROM discount_codes WHERE code=? AND id<>?",
                (code, code_id or 0)).fetchone()
            if clash:
                raise ShopError("این کد تخفیف قبلاً ساخته شده است.", 409)
            if code_id:
                c.execute(
                    "UPDATE discount_codes SET code=?,kind=?,value_percent=?,"
                    "value_toman=?,max_discount_toman=?,min_order_toman=?,"
                    "max_uses_total=?,max_uses_per_customer=?,starts_at=?,"
                    "expires_at=?,applies_to=?,plan_ids=?,"
                    "first_purchase_only=?,active=?,note=?,updated_at=?"
                    " WHERE id=?", (*values, now, code_id))
            else:
                cur = c.execute(
                    "INSERT INTO discount_codes(code,kind,value_percent,"
                    "value_toman,max_discount_toman,min_order_toman,"
                    "max_uses_total,max_uses_per_customer,starts_at,"
                    "expires_at,applies_to,plan_ids,first_purchase_only,"
                    "active,note,created_by,created_at,updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (*values, operator, now, now))
                code_id = int(cur.lastrowid)
        return self.discount_code(code_id)

    def discount_code(self, code_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM discount_codes WHERE id=?",
                            (code_id,)).fetchone()
        return dict(row) if row else None

    def discount_codes(self) -> list:
        with self.store.conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM discount_codes ORDER BY id DESC")]
            for r in rows:
                r["used_count"] = c.execute(
                    "SELECT COUNT(*) n FROM discount_redemptions"
                    " WHERE code_id=? AND status IN ('reserved','redeemed')",
                    (r["id"],)).fetchone()["n"]
                r["redeemed_count"] = c.execute(
                    "SELECT COUNT(*) n FROM discount_redemptions"
                    " WHERE code_id=? AND status='redeemed'",
                    (r["id"],)).fetchone()["n"]
        return rows

    def delete_discount_code(self, code_id):
        with self.store.lock, self.store.conn() as c:
            used = c.execute(
                "SELECT COUNT(*) n FROM discount_redemptions WHERE code_id=?",
                (code_id,)).fetchone()["n"]
            if used:
                c.execute("UPDATE discount_codes SET active=0 WHERE id=?",
                          (code_id,))
                return "deactivated"
            c.execute("DELETE FROM discount_codes WHERE id=?", (code_id,))
            return "deleted"

    def _validate_discount(self, conn, code_text, customer_id, kind,
                           plan_id, list_amount, now, s) -> dict:
        """Validate inside the order transaction; reservation counting
        (reserved+redeemed) is what makes the usage limits race-proof."""
        if not s["discount_codes_enabled"]:
            raise ShopError("کد تخفیف در تنظیمات خاموش است.", 403)
        row = conn.execute("SELECT * FROM discount_codes WHERE code=?",
                           (self.normalize_code(code_text),)).fetchone()
        if not row or not row["active"]:
            raise ShopError("این کد تخفیف معتبر نیست.", 404)
        code = dict(row)
        if code["starts_at"] and now < code["starts_at"]:
            raise ShopError("این کد تخفیف هنوز شروع نشده است.", 409)
        if code["expires_at"] and now > code["expires_at"]:
            raise ShopError("این کد تخفیف منقضی شده است.", 409)
        if list_amount < code["min_order_toman"]:
            raise ShopError(
                f"این کد برای سفارش‌های حداقل "
                f"{fmt_toman(code['min_order_toman'])} تومانی است.", 409)
        applies = set(code["applies_to"].split(","))
        if "all" not in applies and kind not in applies:
            raise ShopError("این کد تخفیف برای این نوع سفارش نیست.", 409)
        plan_ids = {int(x) for x in code["plan_ids"].split(",") if x}
        if plan_ids and plan_id not in plan_ids:
            raise ShopError("این کد تخفیف برای این پلن نیست.", 409)
        if code["first_purchase_only"]:
            bought = conn.execute(
                "SELECT COUNT(*) n FROM orders WHERE customer_id=?"
                " AND status='approved' AND kind IN"
                " ('purchase','renewal','topup','plan_change')",
                (customer_id,)).fetchone()["n"]
            if bought:
                raise ShopError("این کد فقط برای خرید اول است.", 409)
        if code["max_uses_total"]:
            used = conn.execute(
                "SELECT COUNT(*) n FROM discount_redemptions WHERE code_id=?"
                " AND status IN ('reserved','redeemed')",
                (code["id"],)).fetchone()["n"]
            if used >= code["max_uses_total"]:
                raise ShopError("سقف استفاده این کد تخفیف تمام شده است.", 409)
        if code["max_uses_per_customer"]:
            used = conn.execute(
                "SELECT COUNT(*) n FROM discount_redemptions WHERE code_id=?"
                " AND customer_id=? AND status IN ('reserved','redeemed')",
                (code["id"], customer_id)).fetchone()["n"]
            if used >= code["max_uses_per_customer"]:
                raise ShopError("تو قبلاً از این کد تخفیف استفاده کرده‌ای.", 409)
        return code

    def _price_order(self, s, cust, kind, list_amount, code,
                     reseller_discount_percent=0) -> dict:
        """Spec §3.3 transparent math: list − loyalty − reseller
        discount − code = remainder, wallet applied last by the caller.
        Percent code applies to the post-discount amount when stacking;
        without stacking only the larger of loyalty/code applies.
        Reseller discount (section 5, default 0) stacks with loyalty
        unless the operator turned stacking off (then larger only)."""
        loyalty_applies = bool(s["loyalty_enabled"]) and (
            kind in ("purchase", "renewal", "reseller_bulk",
                     "reseller_renewal")
            or (kind == "topup" and s["loyalty_apply_to_topup"])
            or (kind == "plan_change" and s["loyalty_apply_to_plan_change"]))
        tier = self.loyalty_tier(
            int(cust.get("lifetime_spent_toman") or 0), s)
        loyalty_pct = tier["percent"] if loyalty_applies else 0
        loyalty_disc = self._pct_of(list_amount, loyalty_pct, s) \
            if loyalty_pct else 0
        if s["loyalty_max_discount_toman"]:
            loyalty_disc = min(loyalty_disc,
                               int(s["loyalty_max_discount_toman"]))
        reseller_pct = float(reseller_discount_percent or 0)
        reseller_disc = self._pct_of(list_amount, reseller_pct, s) \
            if reseller_pct else 0
        if reseller_disc and not s.get(
                "reseller_discount_stack_with_loyalty", True):
            if loyalty_disc >= reseller_disc:
                reseller_disc, reseller_pct = 0, 0
            else:
                loyalty_disc, loyalty_pct = 0, 0
        reseller_disc = min(reseller_disc,
                            max(list_amount - loyalty_disc, 0))
        code_disc = 0
        if code:
            base = list_amount - loyalty_disc - reseller_disc \
                if s["discount_stack_with_loyalty"] else list_amount
            if code["kind"] == "percent":
                code_disc = self._pct_of(base, code["value_percent"], s)
            else:
                code_disc = int(code["value_toman"])
            if code["max_discount_toman"]:
                code_disc = min(code_disc, int(code["max_discount_toman"]))
            code_disc = min(code_disc, base)
            if not s["discount_stack_with_loyalty"] \
                    and loyalty_disc >= code_disc:
                code_disc = 0  # loyalty already the larger one
            elif not s["discount_stack_with_loyalty"]:
                loyalty_disc, loyalty_pct = 0, 0
        remainder = max(list_amount - loyalty_disc - reseller_disc
                        - code_disc, 0)
        return {"list_amount_toman": list_amount,
                "loyalty_percent": loyalty_pct,
                "loyalty_discount_toman": loyalty_disc,
                "reseller_discount_percent": reseller_pct,
                "reseller_discount_toman": reseller_disc,
                "code_discount_toman": code_disc,
                "remainder_toman": remainder}

    def _release_order_holds(self, conn, order, actor, now):
        """Terminal unpaid order: wallet hold returns, code reservation
        frees. Idempotent via wallet_released + ledger idempotency key."""
        if order["wallet_used_toman"] and not order["wallet_released"]:
            self._ledger_post(
                conn, order.get("payer_customer_id") or order["customer_id"],
                order["wallet_used_toman"],
                "wallet_release",
                f"برگشت سهم کیف پول سفارش {order['code']}",
                order_id=order["id"], actor=actor,
                idempotency_key=f"order-wallet-release:{order['id']}",
                now=now)
            conn.execute("UPDATE orders SET wallet_released=1 WHERE id=?",
                         (order["id"],))
        conn.execute(
            "UPDATE discount_redemptions SET status='released',"
            "released_at=? WHERE order_id=? AND status='reserved'",
            (now, order["id"]))

    # ----------------------------------------------------------- orders
    def create_order(self, customer_id, plan_id, kind="purchase",
                     renewal_mode=None, now=None, discount_code="",
                     wallet_use_toman=None, payer_customer_id=None,
                     reseller_customer_id=None,
                     reseller_discount_percent=0,
                     source_channel="web") -> dict:
        """Price transparently (list − loyalty − code − wallet = payable,
        spec §3.3), reserve the discount code and debit the wallet share
        in the SAME transaction as the order row. Covered in full ->
        approved + activation queued instantly, no receipt. Remainder ->
        card-to-card receipt flow; the wallet hold is released if the
        order expires/cancels, kept while a rejected receipt is redone."""
        now = now or int(time.time())
        s = self.settings()
        cust = self.customer(customer_id)
        if not cust or cust["status"] != "active":
            raise ShopError("حساب فعال نیست.", 403)
        if not cust["email_verified"]:
            raise ShopError("اول ایمیلت را با کد تأیید کن.", 403)
        payer_id = int(payer_customer_id or customer_id)
        payer = self.customer(payer_id)
        if not payer or payer["status"] != "active":
            raise ShopError("حساب پرداخت‌کننده فعال نیست.", 403)
        if payer_id == customer_id and s.get(
                "reseller_restricted_blocks_personal"):
            row = self.reseller_for(customer_id)
            if row and row["status"] == "restricted":
                raise ShopError(
                    "نمایندگی‌ات محدود شده و خرید شخصی هم طبق تنظیمات "
                    "بسته است؛ با فروشگاه تماس بگیر.", 403)
        plan = self.plan(plan_id)
        if not plan or not plan["active"]:
            raise ShopError("این پلن فعال نیست.", 404)
        if kind not in ("purchase", "renewal", "topup", "plan_change"):
            raise ShopError("نوع سفارش معتبر نیست.")
        sub = self.current_subscription(customer_id)
        state = self.subscription_state(sub, now)
        if kind == "purchase":
            if plan["kind"] != "subscription":
                raise ShopError("برای افزودن حجم، سفارش افزودن حجم بساز.")
            if state in ("active", "grace", "daily_capped",
                         "pending_activation"):
                raise ShopError("اشتراک فعال داری؛ تمدید، افزودن حجم یا "
                                "تغییر پلن را انتخاب کن.", 409)
        if kind in ("renewal", "plan_change"):
            if plan["kind"] != "subscription":
                raise ShopError("این پلن برای تمدید/تغییر پلن نیست.")
            if not sub:
                raise ShopError("اشتراکی نداری؛ اول خرید کن.", 409)
            if kind == "plan_change" and sub.get("is_trial"):
                raise ShopError("روی تست رایگان تغییر پلن نداریم؛ با "
                                "«تمدید» همان پلن را بخر تا تستت به "
                                "اشتراک پولی تبدیل شود.", 409)
            if kind == "renewal" and not s["renewal_enabled"]:
                raise ShopError("تمدید در تنظیمات خاموش است.", 403)
            if kind == "plan_change" and not s["plan_change_enabled"]:
                raise ShopError("تغییر پلن در تنظیمات خاموش است.", 403)
        if kind == "topup":
            if plan["kind"] != "topup":
                raise ShopError("برای افزودن حجم، پلن افزودن حجم انتخاب کن.")
            if not s["topup_enabled"]:
                raise ShopError("افزودن حجم در تنظیمات خاموش است.", 403)
            if sub and sub.get("is_trial"):
                raise ShopError("افزودن حجم روی تست رایگان نیست؛ یک پلن "
                                "بخر تا اشتراکت کامل شود.", 409)
            if not sub or state == "expired":
                raise ShopError("اشتراک منقضی شده؛ اول تمدید کن.", 409)
            if sub["volume_bytes"] is None:
                raise ShopError("حجم اشتراکت نامحدود است؛ افزودن حجم لازم نیست.",
                                409)
        renewal_mode = renewal_mode or s["renewal_reset_default"]
        if renewal_mode not in ("add", "reset"):
            raise ShopError("حالت تمدید معتبر نیست.")
        snap = self.plan_snapshot(plan)
        prefix = re.sub(r"[^A-Za-z0-9-]", "", s["order_code_prefix"]) or "ORD"
        code_text = self.normalize_code(discount_code)
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            # one open order per customer+kind keeps receipts unambiguous
            open_row = c.execute(
                "SELECT * FROM orders WHERE customer_id=? AND kind=?"
                " AND status IN ('awaiting_receipt','awaiting_review')"
                " ORDER BY id DESC LIMIT 1", (customer_id, kind)).fetchone()
            if open_row:
                same_terms = (
                    (open_row["payer_customer_id"] or open_row["customer_id"])
                    == payer_id
                    and open_row["plan_id"] == plan_id
                    and (not code_text or
                         open_row["discount_code_text"] == code_text)
                    and (wallet_use_toman in (None, "")
                         or int(wallet_use_toman) ==
                         open_row["wallet_used_toman"]))
                if not same_terms:
                    raise ShopError(
                        f"سفارش باز {open_row['code']} داری؛ اول آن را کامل "
                        "یا لغو کن، بعد با شرایط تازه سفارش بساز.", 409)
                return dict(open_row)
            cust = dict(c.execute("SELECT * FROM customers WHERE id=?",
                                  (customer_id,)).fetchone())
            payer = dict(c.execute("SELECT * FROM customers WHERE id=?",
                                   (payer_id,)).fetchone())
            code = self._validate_discount(
                c, code_text, payer_id, kind, plan_id,
                snap["price_toman"], now, s) if code_text else None
            price = self._price_order(s, payer, kind, snap["price_toman"],
                                      code, reseller_discount_percent)
            remainder = price["remainder_toman"]
            balance = int(payer.get("wallet_balance_toman") or 0)
            if wallet_use_toman in (None, ""):
                wallet_use = min(balance, remainder) \
                    if (s["pay_wallet"] and s["wallet_auto_apply"]) else 0
            else:
                try:
                    wallet_use = int(float(str(wallet_use_toman)
                                           .replace(",", "")
                                           .replace("٬", "")))
                except (TypeError, ValueError):
                    raise ShopError("سهم کیف پول را درست وارد کن.")
                if wallet_use < 0:
                    raise ShopError("سهم کیف پول منفی نمی‌شود.")
                wallet_use = min(wallet_use, remainder)
            if wallet_use and not s["pay_wallet"]:
                raise ShopError("پرداخت با کیف پول در تنظیمات خاموش است.", 403)
            payable = remainder - wallet_use
            if payable > 0 and not s["pay_card_to_card"]:
                raise ShopError(
                    "پرداخت کارت‌به‌کارت در تنظیمات خاموش است و موجودی "
                    "کیف پول این سفارش را کامل پوشش نمی‌دهد.", 403)
            instant = payable == 0
            sub_row = c.execute(
                "SELECT * FROM subscriptions WHERE customer_id=?"
                " ORDER BY id DESC LIMIT 1", (customer_id,)).fetchone()
            cur = c.execute(
                "INSERT INTO orders(code,customer_id,plan_id,"
                "subscription_id,kind,amount_toman,plan_snapshot_json,"
                "renewal_mode,payment_method,status,card_number,card_holder,"
                "list_amount_toman,loyalty_percent,loyalty_discount_toman,"
                "discount_code_id,discount_code_text,code_discount_toman,"
                "wallet_used_toman,reviewed_by,reviewed_at,"
                "created_at,expires_at,updated_at,payer_customer_id,"
                "reseller_customer_id,reseller_discount_percent,"
                "reseller_discount_toman)"
                " VALUES('pending',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (customer_id, plan_id,
                 sub_row["id"] if sub_row else None, kind, payable,
                 json.dumps(snap, ensure_ascii=False), renewal_mode,
                 "wallet" if instant and wallet_use else
                 "discount" if instant else "card_to_card",
                 "approved" if instant else "awaiting_receipt",
                 s["card_number"], s["card_holder"],
                 price["list_amount_toman"], price["loyalty_percent"],
                 price["loyalty_discount_toman"],
                 code["id"] if code else None, code_text,
                 price["code_discount_toman"], wallet_use,
                 "wallet" if instant else None, now if instant else None,
                 now, now + int(s["order_expiry_hours"]) * 3600, now,
                 payer_id, reseller_customer_id,
                 price["reseller_discount_percent"],
                 price["reseller_discount_toman"]))
            order_id = int(cur.lastrowid)
            code_str = f"{prefix}-{order_id:06d}"
            c.execute("UPDATE orders SET code=? WHERE id=?",
                      (code_str, order_id))
            if code:
                c.execute(
                    "INSERT INTO discount_redemptions(code_id,customer_id,"
                    "order_id,discount_toman,status,created_at,redeemed_at)"
                    " VALUES(?,?,?,?,?,?,?)",
                    (code["id"], payer_id, order_id,
                     price["code_discount_toman"],
                     "redeemed" if instant else "reserved", now,
                     now if instant else None))
            if wallet_use:
                # conditional debit: insufficient balance aborts everything
                self._ledger_post(
                    c, payer_id, -wallet_use, "purchase",
                    f"پرداخت سفارش {code_str} ({kind})"
                    + (f" برای {cust['username']}"
                       if payer_id != customer_id else ""),
                    order_id=order_id, actor=payer["username"],
                    idempotency_key=f"order-wallet:{order_id}", now=now)
            if instant:
                order = dict(c.execute("SELECT * FROM orders WHERE id=?",
                                       (order_id,)).fetchone())
                self._finalize_payment_locked(c, order, now)
                self._activate_locked(c, order, cust, snap, "wallet", now)
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE orders SET source_channel=? WHERE id=?",
                      (str(source_channel or "web")[:20], order_id))
        self.store.audit(payer["username"], "order.create",
                         f"{code_str} {kind} list={snap['price_toman']}"
                         f" payable={payable} wallet={wallet_use}")
        created = self.order(order_id)
        self._emit("order_created", order=created,
                   source_channel=source_channel)
        return created

    def create_wallet_charge(self, customer_id, amount_toman, now=None,
                             source_channel="web") -> dict:
        """Wallet charge order (spec §3.5): card-to-card receipt, operator
        approve credits balance + configurable bonus as separate ledger
        entries. Amount/bonus are snapshotted at creation."""
        now = now or int(time.time())
        s = self.settings()
        cust = self.customer(customer_id)
        if not cust or cust["status"] != "active":
            raise ShopError("حساب فعال نیست.", 403)
        if not cust["email_verified"]:
            raise ShopError("اول ایمیلت را با کد تأیید کن.", 403)
        if not (s["pay_wallet"] and s["wallet_charge_enabled"]):
            raise ShopError("شارژ کیف پول در تنظیمات خاموش است.", 403)
        if not s["pay_card_to_card"]:
            raise ShopError("پرداخت کارت‌به‌کارت در تنظیمات خاموش است.", 403)
        try:
            amount = int(float(str(amount_toman).replace(",", "")
                               .replace("٬", "")))
        except (TypeError, ValueError):
            raise ShopError("مبلغ شارژ را درست وارد کن.")
        if amount <= 0:
            raise ShopError("مبلغ شارژ را وارد کن.")
        if s["wallet_charge_min_toman"] \
                and amount < int(s["wallet_charge_min_toman"]):
            raise ShopError(
                f"حداقل شارژ {fmt_toman(s['wallet_charge_min_toman'])} "
                "تومان است.")
        if s["wallet_charge_max_toman"] \
                and amount > int(s["wallet_charge_max_toman"]):
            raise ShopError(
                f"حداکثر شارژ در یک سفارش "
                f"{fmt_toman(s['wallet_charge_max_toman'])} تومان است.")
        bonus_pct = float(s["wallet_topup_bonus_percent"])
        bonus = 0
        if bonus_pct and amount >= int(s["wallet_bonus_min_charge_toman"]):
            bonus = self._pct_of(amount, bonus_pct, s)
            if s["wallet_bonus_max_toman"]:
                bonus = min(bonus, int(s["wallet_bonus_max_toman"]))
        snap = {"plan_id": None, "name": "شارژ کیف پول", "kind": "wallet_charge",
                "volume_gb": 0, "duration_days": 0, "daily_cap_gb": 0,
                "device_limit": 0, "price_toman": amount,
                "charge_amount_toman": amount, "bonus_percent": bonus_pct,
                "bonus_toman": bonus}
        prefix = re.sub(r"[^A-Za-z0-9-]", "", s["order_code_prefix"]) or "ORD"
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            open_row = c.execute(
                "SELECT * FROM orders WHERE customer_id=?"
                " AND kind='wallet_charge'"
                " AND status IN ('awaiting_receipt','awaiting_review')"
                " ORDER BY id DESC LIMIT 1", (customer_id,)).fetchone()
            if open_row:
                if open_row["charge_amount_toman"] != amount:
                    raise ShopError(
                        f"سفارش شارژ باز {open_row['code']} داری؛ اول آن را "
                        "کامل یا لغو کن.", 409)
                return dict(open_row)
            cur = c.execute(
                "INSERT INTO orders(code,customer_id,plan_id,kind,"
                "amount_toman,plan_snapshot_json,payment_method,"
                "card_number,card_holder,list_amount_toman,"
                "charge_amount_toman,bonus_percent,bonus_toman,"
                "created_at,expires_at,updated_at)"
                " VALUES('pending',?,NULL,'wallet_charge',?,?,?,?,?,?,?,?,?,?,?,?)",
                (customer_id, amount, json.dumps(snap, ensure_ascii=False),
                 "card_to_card", s["card_number"], s["card_holder"],
                 amount, amount, bonus_pct, bonus, now,
                 now + int(s["order_expiry_hours"]) * 3600, now))
            order_id = int(cur.lastrowid)
            code_str = f"{prefix}-{order_id:06d}"
            c.execute("UPDATE orders SET code=? WHERE id=?",
                      (code_str, order_id))
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE orders SET source_channel=? WHERE id=?",
                      (str(source_channel or "web")[:20], order_id))
        self.store.audit(cust["username"], "wallet.charge.create",
                         f"{code_str} amount={amount} bonus={bonus}")
        created = self.order(order_id)
        self._emit("order_created", order=created,
                   source_channel=source_channel)
        return created

    def order(self, order_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM orders WHERE id=?",
                            (order_id,)).fetchone()
        return dict(row) if row else None

    def attach_receipt(self, order_id, customer_id, data: bytes,
                       now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        order = self.order(order_id)
        if not order or order["customer_id"] != customer_id:
            raise ShopError("سفارش پیدا نشد.", 404)
        if order["status"] not in ("awaiting_receipt", "rejected"):
            raise ShopError("برای این سفارش نمی‌شود رسید فرستاد.", 409)
        if order["status"] == "awaiting_receipt" \
                and order["expires_at"] and now > order["expires_at"]:
            self.expire_orders(now)
            raise ShopError("مهلت این سفارش تمام شده؛ سفارش تازه بساز.", 409)
        if not data:
            raise ShopError("عکس رسید خالی است.")
        if len(data) > int(s["receipt_max_mb"]) * 1024 * 1024:
            raise ShopError(
                f"عکس رسید حداکثر {s['receipt_max_mb']} مگابایت باشد.")
        kind = sniff_image(data)
        if kind is None:
            raise ShopError("فقط عکس رسید (JPG/PNG/WEBP) قبول است.")
        mime, ext = kind
        digest = hashlib.sha256(data).hexdigest()
        receipts_dir = self.store.data_dir / "receipts"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        rel = f"receipts/{digest}.{ext}"
        path = self.store.data_dir / rel
        if not path.exists():
            path.write_bytes(data)
            os.chmod(path, 0o600)
        with self.store.lock, self.store.conn() as c:
            dup = c.execute(
                "SELECT order_id FROM order_receipts WHERE hash=?"
                " AND order_id<>? ORDER BY id LIMIT 1",
                (digest, order_id)).fetchone()
            duplicate_of = int(dup["order_id"]) if dup else None
            c.execute(
                "INSERT INTO order_receipts(order_id,hash,path,mime,size,"
                "duplicate_of_order_id,uploaded_at) VALUES(?,?,?,?,?,?,?)",
                (order_id, digest, rel, mime, len(data), duplicate_of, now))
            expires = order["expires_at"]
            if order["status"] == "rejected":
                expires = now + int(s["receipt_reupload_extend_hours"]) * 3600
            c.execute(
                "UPDATE orders SET status='awaiting_review',receipt_hash=?,"
                "receipt_path=?,receipt_mime=?,receipt_size=?,"
                "receipt_uploaded_at=?,duplicate_of_order_id=?,"
                "reject_reason=NULL,expires_at=?,version=version+1,"
                "updated_at=? WHERE id=?",
                (digest, rel, mime, len(data), now, duplicate_of, expires,
                 now, order_id))
        cust = self.customer(customer_id)
        self.store.audit(cust["username"] if cust else "?",
                         "order.receipt", f"{order['code']} dup={duplicate_of}")
        updated = self.order(order_id)
        self._emit("receipt_uploaded", order=updated,
                   duplicate_of=duplicate_of)
        return updated

    def cancel_order(self, order_id, customer_id, now=None):
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT * FROM orders WHERE id=? AND customer_id=?",
                (order_id, customer_id)).fetchone()
            if not row or row["status"] != "awaiting_receipt":
                raise ShopError("این سفارش قابل لغو نیست.", 409)
            self._release_order_holds(c, dict(row), "customer", now)
            self._void_bulk_order_locked(c, dict(row), now)
            c.execute(
                "UPDATE orders SET status='cancelled',version=version+1,"
                "updated_at=? WHERE id=?", (now, order_id))

    def expire_orders(self, now=None) -> int:
        """Unpaid orders expire; wallet hold + code reservation release.
        A rejected order whose re-upload window passed expires too, so a
        wallet hold is never trapped forever."""
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM orders WHERE status IN"
                " ('awaiting_receipt','rejected')"
                " AND expires_at IS NOT NULL AND expires_at<?", (now,))]
            for order in rows:
                self._release_order_holds(c, order, "system", now)
                self._void_bulk_order_locked(c, order, now)
                c.execute(
                    "UPDATE orders SET status='expired',version=version+1,"
                    "updated_at=? WHERE id=?", (now, order["id"]))
                self.notice(c, order["customer_id"], "order_expired",
                            "سفارش منقضی شد",
                            f"سفارش {order['code']} پرداخت نشد و منقضی شد؛"
                            " سهم کیف پولش برگشت.", now=now)
            return len(rows)

    # ---------------------------------------------- approve / activation
    def _activation_terms(self, order, sub, snap, now):
        """Spec §3.4 math. Returns dict(subscription fields, reset, note)
        or ('pending', snap) for a non-immediate plan change."""
        s = self.settings()
        kind = order["kind"]
        vol = snap["volume_bytes"]  # None = unlimited
        if kind == "purchase" or sub is None:
            return {"volume_bytes": vol, "expires_at": now + snap["duration_days"] * 86400,
                    "starts_at": now, "reset": True}
        if kind == "topup":
            return {"volume_bytes": (sub["volume_bytes"] or 0) + (vol or 0),
                    "expires_at": sub["expires_at"],
                    "starts_at": sub["starts_at"], "reset": False}
        # renewal / plan_change
        base = max(now, sub["expires_at"] or now)
        expires = base + snap["duration_days"] * 86400
        if order["renewal_mode"] == "reset":
            return {"volume_bytes": vol, "expires_at": expires,
                    "starts_at": sub["starts_at"], "reset": True}
        if vol is None or sub["volume_bytes"] is None:
            new_vol = None
        else:
            new_vol = sub["volume_bytes"] + vol
        return {"volume_bytes": new_vol, "expires_at": expires,
                "starts_at": sub["starts_at"], "reset": False}

    def _finalize_payment_locked(self, c, order, now):
        """Payment confirmed (card approve or instant wallet): discount
        redemption becomes final and cumulative net spend grows — that is
        what moves the loyalty tier. Guarded by the status transition in
        the caller, so it runs exactly once per order."""
        c.execute(
            "UPDATE discount_redemptions SET status='redeemed',"
            "redeemed_at=? WHERE order_id=? AND status='reserved'",
            (now, order["id"]))
        net_paid = int(order["amount_toman"]) + int(order["wallet_used_toman"])
        if net_paid:
            s = self.settings()
            payer_id = order.get("payer_customer_id") or order["customer_id"]
            who = s.get("reseller_spend_counts_for", "payer") \
                if payer_id != order["customer_id"] else "payer"
            targets = {"payer": [payer_id],
                       "beneficiary": [order["customer_id"]],
                       "both": [payer_id, order["customer_id"]]}[who]
            for target in dict.fromkeys(targets):
                c.execute(
                    "UPDATE customers SET lifetime_spent_toman="
                    "lifetime_spent_toman+? WHERE id=?",
                    (net_paid, target))
        # invite commission born pending on confirmed payment (§3.7)
        self._create_invite_commission_locked(c, order, now)
        # trial -> paid conversion counting (spec §3.2.6)
        if order["kind"] not in ("wallet_charge", "reseller_bulk"):
            c.execute(
                "UPDATE trial_ledger SET status='converted',converted_at=?,"
                "updated_at=? WHERE customer_id=? AND status IN"
                " ('pending_activation','active','ended')",
                (now, now, order["customer_id"]))

    def _activate_locked(self, c, order, cust, snap, operator, now,
                         immediate_plan_change=False) -> dict:
        """Subscription side of an approved order (spec §3.4): scheduled
        plan change, or terms + one recorded outbox command. Caller owns
        the transaction and has already marked payment final."""
        s = self.settings()
        order_id = order["id"]
        sub_row = c.execute(
            "SELECT * FROM subscriptions WHERE customer_id=?"
            " ORDER BY id DESC LIMIT 1", (cust["id"],)).fetchone()
        sub = dict(sub_row) if sub_row else None
        if order["kind"] == "plan_change" and sub \
                and not s["plan_change_immediate_allowed"] \
                and not immediate_plan_change:
            c.execute(
                "UPDATE subscriptions SET pending_plan_json=?,"
                "pending_order_id=?,updated_at=? WHERE id=?",
                (json.dumps(snap, ensure_ascii=False), order_id, now,
                 sub["id"]))
            c.execute(
                "UPDATE orders SET activation_state='scheduled',"
                "subscription_id=?,updated_at=? WHERE id=?",
                (sub["id"], now, order_id))
            self.notice(c, cust["id"], "plan_change_scheduled",
                        "تغییر پلن ثبت شد",
                        "پلن تازه از پایان دوره فعلی شروع می‌شود؛ "
                        "محاسبه تناسبی وسط دوره نداریم.", now=now)
            return {"scheduled": True}
        terms = self._activation_terms(order, sub, snap, now)
        if order["kind"] == "purchase" or sub is None:
            cur = c.execute(
                "INSERT INTO subscriptions(customer_id,plan_id,"
                "main_username,service_id,volume_bytes,"
                "daily_cap_bytes,device_limit,starts_at,expires_at,"
                "status,created_at,updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,'pending_activation',?,?)",
                (cust["id"], snap["plan_id"], cust["username"],
                 snap["service_id"], terms["volume_bytes"],
                 snap["daily_cap_bytes"], snap["device_limit"],
                 terms["starts_at"], terms["expires_at"], now, now))
            sub_id = int(cur.lastrowid)
        else:
            sub_id = sub["id"]
            c.execute(
                "UPDATE subscriptions SET plan_id=?,service_id=?,"
                "volume_bytes=?,daily_cap_bytes=?,device_limit=?,"
                "starts_at=?,expires_at=?,status='pending_activation',"
                "daily_suspended=0,grace_until=NULL,"
                "pending_plan_json=NULL,pending_order_id=NULL,"
                "is_trial=0,trial_ledger_id=NULL,"
                "updated_at=? WHERE id=?",
                (snap["plan_id"], snap["service_id"],
                 terms["volume_bytes"], snap["daily_cap_bytes"],
                 snap["device_limit"], terms["starts_at"],
                 terms["expires_at"], now, sub_id))
        payload = {"username": cust["username"],
                   "service_id": snap["service_id"],
                   "data_limit": terms["volume_bytes"],
                   "expire": terms["expires_at"],
                   "device_limit": snap["device_limit"],
                   "status": "active",
                   "reset_usage": bool(terms["reset"]),
                   "_meta": {"order_id": order_id,
                             "subscription_id": sub_id,
                             "customer_id": cust["id"],
                             "kind": order["kind"],
                             "note": f"sales-panel order {order['code']}"}}
        outbox_id = self.worker.enqueue("apply_subscription", payload, conn=c)
        c.execute(
            "INSERT INTO tracked_users(username,service_id,created_at)"
            " VALUES(?,?,?) ON CONFLICT(username) DO NOTHING",
            (cust["username"], snap["service_id"], now))
        c.execute(
            "UPDATE orders SET activation_state='queued',outbox_id=?,"
            "subscription_id=?,updated_at=? WHERE id=?",
            (outbox_id, sub_id, now, order_id))
        self.notice(c, cust["id"], "order_approved",
                    "پرداخت تأیید شد",
                    "اشتراکت در حال فعال‌سازی است.", now=now)
        payer_id = order.get("payer_customer_id")
        if payer_id and payer_id != cust["id"] and self.settings().get(
                "reseller_notify_customer_on_payment", True):
            self.notice(c, payer_id, "reseller_payment",
                        "پرداخت نماینده ثبت شد",
                        f"برای مشتری {cust['username']} پرداخت کردی؛ "
                        "اشتراکش در حال فعال‌سازی است.", now=now)
        return {"scheduled": False, "outbox_id": outbox_id}

    def approve_order(self, order_id, operator, override_duplicate=False,
                      immediate_plan_change=False, version=None,
                      now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM orders WHERE id=?",
                            (order_id,)).fetchone()
            if not row:
                raise ShopError("سفارش پیدا نشد.", 404)
            order = dict(row)
            if order["status"] != "awaiting_review":
                raise ShopError("این سفارش در انتظار بررسی نیست "
                                f"({order['status']}).", 409)
            if version is not None and int(version) != order["version"]:
                raise ShopError("سفارش هم‌زمان تغییر کرده؛ صفحه را تازه کن.",
                                409)
            if order["duplicate_of_order_id"]:
                if s["duplicate_receipt_action"] == "block":
                    raise ShopError(
                        "این رسید قبلاً روی سفارش دیگری استفاده شده و "
                        "طبق تنظیمات مسدود است.", 409)
                if not override_duplicate:
                    raise ShopError(
                        "هشدار: این رسید تکراری است (سفارش "
                        f"#{order['duplicate_of_order_id']}). برای تأیید، "
                        "عبور از هشدار را صریح تأیید کن.", 409)
            cust = dict(c.execute("SELECT * FROM customers WHERE id=?",
                                  (order["customer_id"],)).fetchone())
            snap = json.loads(order["plan_snapshot_json"])
            # status transition first: double-approve loses here
            cur = c.execute(
                "UPDATE orders SET status='approved',reviewed_by=?,"
                "reviewed_at=?,version=version+1,updated_at=?"
                " WHERE id=? AND status='awaiting_review'",
                (operator, now, now, order_id))
            if not cur.rowcount:
                raise ShopError("این سفارش هم‌زمان تأیید شده است.", 409)
            order["status"] = "approved"
            if order["kind"] == "wallet_charge":
                # charge + bonus as separate traceable ledger entries
                self._ledger_post(
                    c, cust["id"], order["charge_amount_toman"], "charge",
                    f"شارژ کیف پول سفارش {order['code']}",
                    order_id=order_id, actor=operator,
                    idempotency_key=f"charge:{order_id}", now=now)
                if order["bonus_toman"]:
                    self._ledger_post(
                        c, cust["id"], order["bonus_toman"], "charge_bonus",
                        f"پاداش شارژ {order['bonus_percent']:g}٪ سفارش"
                        f" {order['code']}",
                        order_id=order_id, actor=operator,
                        idempotency_key=f"charge-bonus:{order_id}", now=now)
                balance = c.execute(
                    "SELECT wallet_balance_toman FROM customers WHERE id=?",
                    (cust["id"],)).fetchone()[0]
                self.notice(
                    c, cust["id"], "wallet_charged", "کیف پولت شارژ شد ✓",
                    f"{fmt_toman(order['charge_amount_toman'])} تومان"
                    + (f" + {fmt_toman(order['bonus_toman'])} تومان پاداش"
                       if order["bonus_toman"] else "")
                    + f"؛ موجودی: {fmt_toman(balance)} تومان.", now=now)
                result = {"order": None, "scheduled": False,
                          "wallet_balance_toman": balance}
            elif order["kind"] == "reseller_bulk":
                self._finalize_payment_locked(c, order, now)
                result = {"order": None,
                          **self._activate_bulk_locked(c, order, snap, now)}
            else:
                self._finalize_payment_locked(c, order, now)
                result = {"order": None,
                          **self._activate_locked(
                              c, order, cust, snap, operator, now,
                              immediate_plan_change)}
        self.store.audit(operator, "order.approve",
                         f"{order['code']} dup_override={override_duplicate}")
        result["order"] = self.order(order_id)
        self._emit("order_approved", order=result["order"],
                   operator=operator)
        return result

    def refund_order(self, order_id, operator, amount_toman=None,
                     reason="", target=None, cut_mode=None,
                     now=None) -> dict:
        """Operator refund (spec §3.10): to wallet by default (ledger
        entry), or recorded card refund; subscription shortened
        proportionally / cut now / left alone per operator choice.
        Cumulative refunds can never exceed what was actually paid."""
        now = now or int(time.time())
        s = self.settings()
        reason = (reason or "").strip()
        if s["refund_requires_reason"] and not reason:
            raise ShopError("دلیل بازپرداخت را بنویس تا در دفتر بماند.")
        target = target or ("wallet" if s["refund_to_wallet"] else "card")
        if target not in ("wallet", "card"):
            raise ShopError("مقصد بازپرداخت معتبر نیست.")
        if target == "card" and not s["refund_allow_card"]:
            raise ShopError("بازپرداخت به کارت در تنظیمات خاموش است.", 403)
        cut_mode = cut_mode or s["refund_cut_default"]
        if cut_mode not in ("none", "proportional", "cut_now"):
            raise ShopError("حالت کوتاه‌کردن اشتراک معتبر نیست.")
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM orders WHERE id=?",
                            (order_id,)).fetchone()
            if not row:
                raise ShopError("سفارش پیدا نشد.", 404)
            order = dict(row)
            if order["status"] != "approved":
                raise ShopError("فقط سفارش تأییدشده بازپرداخت می‌شود.", 409)
            if order["kind"] == "wallet_charge":
                paid = int(order["charge_amount_toman"]) \
                    + int(order["bonus_toman"])
            else:
                paid = int(order["amount_toman"]) \
                    + int(order["wallet_used_toman"])
            remaining = paid - int(order["refunded_toman"])
            if remaining <= 0:
                raise ShopError("این سفارش قبلاً کامل بازپرداخت شده است.", 409)
            amount = remaining if amount_toman in (None, "") \
                else int(float(str(amount_toman).replace(",", "")
                               .replace("٬", "")))
            if amount <= 0 or amount > remaining:
                raise ShopError(
                    f"مبلغ بازپرداخت باید بین ۱ و {fmt_toman(remaining)}"
                    " تومان باشد.")
            if order["kind"] == "wallet_charge" and target == "wallet":
                # reversing a charge takes money OUT of the wallet
                ledger_id = self._ledger_post(
                    c, order["customer_id"], -amount, "refund",
                    f"برگشت شارژ سفارش {order['code']}: {reason}",
                    order_id=order_id, actor=operator, now=now)
            elif target == "wallet":
                # refund goes back to whoever PAID (reseller), not the
                # beneficiary customer (section 5)
                ledger_id = self._ledger_post(
                    c, order.get("payer_customer_id")
                    or order["customer_id"], amount, "refund",
                    f"بازپرداخت سفارش {order['code']}: {reason}",
                    order_id=order_id, actor=operator, now=now)
            else:
                ledger_id = None
            cur = c.execute(
                "INSERT INTO refunds(order_id,customer_id,amount_toman,"
                "target,reason,cut_mode,ledger_id,actor,created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (order_id, order["customer_id"], amount, target, reason,
                 cut_mode, ledger_id, operator, now))
            refund_id = int(cur.lastrowid)
            c.execute(
                "UPDATE orders SET refunded_toman=refunded_toman+?,"
                "version=version+1,updated_at=? WHERE id=?",
                (amount, now, order_id))
            if order["kind"] != "wallet_charge":
                payer_id = order.get("payer_customer_id") \
                    or order["customer_id"]
                who = s.get("reseller_spend_counts_for", "payer") \
                    if payer_id != order["customer_id"] else "payer"
                for target_id in dict.fromkeys(
                        {"payer": [payer_id],
                         "beneficiary": [order["customer_id"]],
                         "both": [payer_id, order["customer_id"]]}[who]):
                    c.execute(
                        "UPDATE customers SET lifetime_spent_toman="
                        "MAX(lifetime_spent_toman-?,0) WHERE id=?",
                        (amount, target_id))
            # invite commission reversal (pending cancels/reduces,
            # settled posts a reversal entry) — spec §3.7/§3.10
            self._reverse_invite_commission_locked(
                c, order, amount, paid, operator, now)
            full = int(order["refunded_toman"]) + amount >= paid
            if full and s["discount_release_on_refund"]:
                c.execute(
                    "UPDATE discount_redemptions SET status='released',"
                    "released_at=? WHERE order_id=? AND status='redeemed'",
                    (now, order_id))
            # subscription shortening (purchase kinds only); a bulk
            # invoice shortens every account it created
            sub_ids = [r["subscription_id"] for r in c.execute(
                "SELECT subscription_id FROM reseller_order_items"
                " WHERE order_id=? AND subscription_id IS NOT NULL",
                (order_id,))] if order["kind"] == "reseller_bulk" else \
                ([order["subscription_id"]]
                 if order.get("subscription_id") else [])
            for refund_sub_id in sub_ids:
              if order["kind"] != "wallet_charge" and cut_mode != "none":
                sub_row = c.execute(
                    "SELECT * FROM subscriptions WHERE id=?",
                    (refund_sub_id,)).fetchone()
                if sub_row and sub_row["expires_at"] \
                        and sub_row["expires_at"] > now:
                    sub = dict(sub_row)
                    if cut_mode == "cut_now":
                        new_expire, status = now, "expired"
                    else:
                        frac = amount / paid if paid else 1
                        new_expire = now + int(
                            (sub["expires_at"] - now) * (1 - frac))
                        status = sub["status"]
                    c.execute(
                        "UPDATE subscriptions SET expires_at=?,status=?,"
                        "updated_at=? WHERE id=?",
                        (new_expire, status, now, sub["id"]))
                    self._enqueue_apply(
                        c, sub, data_limit=sub["volume_bytes"],
                        expire=new_expire,
                        status="disabled" if cut_mode == "cut_now"
                        else "active", kind="refund")
            self.notice(c, order["customer_id"], "refund",
                        "بازپرداخت ثبت شد",
                        f"{fmt_toman(amount)} تومان "
                        + ("به کیف پولت برگشت." if target == "wallet"
                           and order["kind"] != "wallet_charge"
                           else "بازپرداخت شد.") + f" دلیل: {reason}",
                        now=now)
        self.store.audit(operator, "order.refund",
                         f"{order['code']} amount={amount} target={target}"
                         f" cut={cut_mode} {reason}")
        return {"refund_id": refund_id, "amount_toman": amount,
                "target": target, "order": self.order(order_id),
                "wallet": self.wallet_info(
                    order.get("payer_customer_id") or order["customer_id"])}

    def reject_order(self, order_id, operator, reason="", now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        reason = (reason or "").strip()
        if s["require_reject_reason"] and not reason:
            raise ShopError("دلیل رد را بنویس تا مشتری بداند.")
        with self.store.lock, self.store.conn() as c:
            row = c.execute("SELECT * FROM orders WHERE id=?",
                            (order_id,)).fetchone()
            if not row:
                raise ShopError("سفارش پیدا نشد.", 404)
            if row["status"] not in ("awaiting_review", "awaiting_receipt"):
                raise ShopError("این سفارش قابل رد نیست.", 409)
            c.execute(
                "UPDATE orders SET status='rejected',reject_reason=?,"
                "reviewed_by=?,reviewed_at=?,version=version+1,updated_at=?"
                " WHERE id=?", (reason, operator, now, now, order_id))
            self.notice(c, row["customer_id"], "order_rejected",
                        "رسید تأیید نشد",
                        reason or "می‌توانی رسید تازه روی همان سفارش بفرستی.",
                        now=now)
        self.store.audit(operator, "order.reject", f"{row['code']} {reason}")
        rejected = self.order(order_id)
        self._emit("order_rejected", order=rejected, operator=operator)
        return rejected

    # ------------------------------------------- section 5: resellers
    # Spec §3.6: a reseller is the SAME customer account + role (own
    # login/page, one wallet). Assigned PLANS only, never an inbound
    # list; the owner alone changes a plan's service. Caps: allowed
    # plans, max customers, volume/duration range — checked in the
    # same transaction as the purchase. Bulk: 1..50 accounts, ONE
    # invoice, from the reseller balance, each account its own
    # username/password. Link: existing customer keeps identity/app,
    # reseller pays from own balance, customer can unlink.
    # Restricted: new sales closed, existing customers NEVER cut.
    def reseller_for(self, customer_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM resellers WHERE customer_id=?",
                            (customer_id,)).fetchone()
            if not row:
                return None
            result = dict(row)
            result["plan_ids"] = [r["plan_id"] for r in c.execute(
                "SELECT plan_id FROM reseller_plans"
                " WHERE reseller_customer_id=? ORDER BY plan_id",
                (customer_id,))]
        return result

    def _reseller_caps(self, reseller, s=None) -> dict:
        """Per-reseller caps, falling back to operator defaults."""
        s = s or self.settings()
        def pick(field, setting):
            value = reseller.get(field)
            return value if value else s[setting]
        discount = reseller.get("discount_percent")
        return {
            "max_customers": int(pick("max_customers",
                                      "reseller_default_max_customers")),
            "min_volume_gb": float(pick("min_volume_gb",
                                        "reseller_default_min_volume_gb")),
            "max_volume_gb": float(pick("max_volume_gb",
                                        "reseller_default_max_volume_gb")),
            "min_duration_days": int(pick(
                "min_duration_days", "reseller_default_min_duration_days")),
            "max_duration_days": int(pick(
                "max_duration_days", "reseller_default_max_duration_days")),
            "discount_percent": float(
                s["reseller_default_discount_percent"]
                if discount is None else discount),
            "max_bulk_per_order": int(
                reseller.get("max_bulk_per_order")
                or s["reseller_group_buy_max"]),
        }

    def reseller_customer_count(self, reseller_id, conn=None) -> int:
        q = ("SELECT COUNT(*) n FROM reseller_links"
             " WHERE reseller_customer_id=? AND status IN ('active','pending')")
        if conn is not None:
            return conn.execute(q, (reseller_id,)).fetchone()["n"]
        with self.store.conn() as c:
            return c.execute(q, (reseller_id,)).fetchone()["n"]


    RESELLER_STATUSES = ("active", "restricted", "disabled",
                         "disabled_full")

    def _reseller_customer_ids(self, conn, reseller_id):
        ids = {r["customer_id"] for r in conn.execute(
            "SELECT customer_id FROM reseller_links"
            " WHERE reseller_customer_id=?"
            " AND status IN ('active','pending')", (reseller_id,))}
        ids |= {r["customer_id"] for r in conn.execute(
            "SELECT customer_id FROM reseller_bulk_accounts"
            " WHERE reseller_customer_id=?", (reseller_id,))}
        return sorted(ids)

    def _cut_reseller_customers(self, conn, reseller_id, now):
        """Full disable: cut every live subscription of the reseller's
        customers (linked + bulk) on the MAIN panel via the outbox
        (status=disabled kills live sessions there). The reseller_cut
        flag records exactly what reactivation must restore."""
        cut = 0
        for cid in self._reseller_customer_ids(conn, reseller_id):
            for row in conn.execute(
                    "SELECT * FROM subscriptions WHERE customer_id=?"
                    " AND status='active' AND reseller_cut=0",
                    (cid,)).fetchall():
                sub = dict(row)
                conn.execute(
                    "UPDATE subscriptions SET reseller_cut=1,"
                    "reseller_cut_by=?,updated_at=? WHERE id=?",
                    (reseller_id, now, sub["id"]))
                sub["reseller_cut"] = 1
                self._enqueue_apply(
                    conn, sub, data_limit=sub["volume_bytes"],
                    expire=sub["expires_at"], status="disabled",
                    kind="reseller_full_disable")
                self.notice(
                    conn, cid, "reseller_cut", "اشتراکت قطع شد",
                    "نماینده‌ات به‌طور کامل غیرفعال شده و اشتراکت "
                    "قطع است؛ با فعال‌شدن دوباره نماینده وصل می‌شوی.",
                    now=now)
                cut += 1
        return cut

    def _release_reseller_customers(self, conn, reseller_id, now):
        """Leaving full-disable restores exactly the subscriptions it
        cut (still-valid ones; expired/limited/daily-capped stay as
        their own state dictates)."""
        restored = 0
        for row in conn.execute(
                "SELECT * FROM subscriptions WHERE reseller_cut_by=?"
                " AND reseller_cut=1", (reseller_id,)).fetchall():
            sub = dict(row)
            conn.execute(
                "UPDATE subscriptions SET reseller_cut=0,"
                "reseller_cut_by=NULL,updated_at=? WHERE id=?",
                (now, sub["id"]))
            sub["reseller_cut"] = 0
            state = self.subscription_state(sub, now)
            if sub["status"] == "active" and state == "active":
                self._enqueue_apply(
                    conn, sub, data_limit=sub["volume_bytes"],
                    expire=sub["expires_at"], status="active",
                    kind="reseller_reactivate")
                self.notice(
                    conn, sub["customer_id"], "reseller_restored",
                    "اشتراکت دوباره وصل شد",
                    "نماینده‌ات فعال شد و اشتراکت برگشت.", now=now)
                restored += 1
        return restored

    def _reseller_status_transition(self, conn, customer_id, old,
                                    new, now):
        """Returns (cut, restored) counts for a status change."""
        if new == "disabled_full" and old != "disabled_full":
            return self._cut_reseller_customers(conn, customer_id,
                                                now), 0
        if old == "disabled_full" and new != "disabled_full":
            return 0, self._release_reseller_customers(
                conn, customer_id, now)
        return 0, 0

    def save_reseller(self, data: dict, operator="", now=None) -> dict:
        """Operator assigns/updates the reseller role on an existing
        customer account (or creates the account first when email +
        password are given). Only the operator changes caps/plans."""
        now = now or int(time.time())
        customer_id = data.get("customer_id")
        if not customer_id and (data.get("email") or "").strip() \
                and data.get("password"):
            cust = self.register(data["email"], data["password"],
                                 data.get("password2") or data["password"],
                                 now=now)
            customer_id = cust["id"]
        if not customer_id:
            ident = (data.get("customer") or data.get("identifier")
                     or "").strip().lower()
            if not ident:
                raise ShopError("مشتری نماینده را مشخص کن (یوزرنیم/جیمیل) "
                                "یا جیمیل و رمز حساب تازه را بده.")
            with self.store.conn() as c:
                row = c.execute(
                    "SELECT id FROM customers WHERE username=?"
                    " OR email=? OR email_canonical=?",
                    (ident, ident, canonical_email(ident))).fetchone()
            if not row:
                raise ShopError("چنین مشتری‌ای نیست؛ اول ثبت‌نامش کن یا "
                                "جیمیل و رمز بده تا حسابش ساخته شود.", 404)
            customer_id = int(row["id"])
        customer_id = int(customer_id)
        if not self.customer(customer_id):
            raise ShopError("مشتری پیدا نشد.", 404)
        status = data.get("status") or "active"
        if status not in self.RESELLER_STATUSES:
            raise ShopError("وضعیت نماینده معتبر نیست.")
        try:
            max_customers = int(float(data.get("max_customers") or 0))
            min_vol = float(data.get("min_volume_gb") or 0)
            max_vol = float(data.get("max_volume_gb") or 0)
            min_days = int(float(data.get("min_duration_days") or 0))
            max_days = int(float(data.get("max_duration_days") or 0))
            max_bulk = int(float(data.get("max_bulk_per_order") or 0))
            discount_raw = data.get("discount_percent")
            discount = None if discount_raw in (None, "") \
                else float(discount_raw)
        except (TypeError, ValueError):
            raise ShopError("عددهای سقف نماینده را درست وارد کن.")
        if min(max_customers, min_vol, max_vol, min_days, max_days,
               max_bulk) < 0:
            raise ShopError("سقف نماینده نمی‌تواند منفی باشد.")
        if max_vol and min_vol > max_vol:
            raise ShopError("حداقل حجم از حداکثر حجم بزرگ‌تر است.")
        if max_days and min_days > max_days:
            raise ShopError("حداقل مدت از حداکثر مدت بزرگ‌تر است.")
        if discount is not None and not 0 <= discount <= 100:
            raise ShopError("تخفیف نماینده باید بین ۰ تا ۱۰۰ درصد باشد.")
        plan_ids = data.get("plan_ids")
        if plan_ids is None:
            plan_ids = data.get("plans") or []
        if isinstance(plan_ids, str):
            plan_ids = [x for x in re.split(r"[,\s]+", plan_ids) if x]
        plan_ids = sorted({int(x) for x in plan_ids if str(x).strip()})
        for plan_id in plan_ids:
            if not self.plan(plan_id):
                raise ShopError(f"پلن #{plan_id} وجود ندارد.", 404)
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            existing = c.execute(
                "SELECT customer_id,status FROM resellers"
                " WHERE customer_id=?", (customer_id,)).fetchone()
            old_status = existing["status"] if existing else None
            values = (status, max_customers, min_vol, max_vol, min_days,
                      max_days, discount, max_bulk,
                      (data.get("note") or "")[:300])
            if existing:
                c.execute(
                    "UPDATE resellers SET status=?,max_customers=?,"
                    "min_volume_gb=?,max_volume_gb=?,min_duration_days=?,"
                    "max_duration_days=?,discount_percent=?,"
                    "max_bulk_per_order=?,note=?,updated_at=?"
                    " WHERE customer_id=?", (*values, now, customer_id))
            else:
                c.execute(
                    "INSERT INTO resellers(customer_id,status,"
                    "max_customers,min_volume_gb,max_volume_gb,"
                    "min_duration_days,max_duration_days,discount_percent,"
                    "max_bulk_per_order,note,created_by,created_at,"
                    "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (customer_id, *values, operator, now, now))
            if "plan_ids" in data or "plans" in data or not existing:
                c.execute("DELETE FROM reseller_plans"
                          " WHERE reseller_customer_id=?", (customer_id,))
                for plan_id in plan_ids:
                    c.execute("INSERT INTO reseller_plans VALUES(?,?)",
                              (customer_id, plan_id))
            cut_n, restored_n = self._reseller_status_transition(
                c, customer_id, old_status, status, now)
            self.notice(c, customer_id, "reseller_role",
                        "نقش نمایندگی",
                        {"active": "نمایندگی‌ات فعال شد؛ بخش نماینده در "
                                   "حسابت باز است.",
                         "restricted": "نمایندگی‌ات محدود شد: فروش تازه "
                                       "بسته است، مشتری‌های موجودت "
                                       "قطع نمی‌شوند.",
                         "disabled": "نقش نمایندگی‌ات غیرفعال شد؛ "
                                     "مشتری‌های موجودت قطع نمی‌شوند.",
                         "disabled_full": "نمایندگی‌ات به‌طور کامل "
                                          "غیرفعال شد و مشتری‌هایت "
                                          "هم قطع شدند."}
                        [status], now=now)
        cust = self.customer(customer_id)
        self.store.audit(operator or "operator", "reseller.save",
                         f"{cust['username']} status={status} "
                         f"cut={cut_n} restored={restored_n} "
                         f"plans={plan_ids} max_customers={max_customers}")
        return self.reseller_info(customer_id, operator=True)

    def set_reseller_status(self, customer_id, status, operator="",
                            now=None) -> dict:
        """Restricted/disabled close NEW sales only (customers keep
        working). disabled_full ALSO cuts the reseller's customers on
        the main panel; leaving it restores exactly those cut."""
        now = now or int(time.time())
        if status not in self.RESELLER_STATUSES:
            raise ShopError("وضعیت نماینده معتبر نیست.")
        current = self.reseller_for(customer_id)
        if not current:
            raise ShopError("این مشتری نماینده نیست.", 404)
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE resellers SET status=?,updated_at=?"
                      " WHERE customer_id=?", (status, now, customer_id))
            cut_n, restored_n = self._reseller_status_transition(
                c, customer_id, current["status"], status, now)
            self.notice(c, customer_id, "reseller_status",
                        "وضعیت نمایندگی",
                        {"active": "نمایندگی‌ات دوباره فعال شد.",
                         "restricted": "نمایندگی‌ات محدود شد: فروش تازه "
                                       "بسته است، مشتری‌های موجودت "
                                       "قطع نمی‌شوند.",
                         "disabled": "نقش نمایندگی‌ات غیرفعال شد؛ "
                                     "مشتری‌های موجودت قطع نمی‌شوند.",
                         "disabled_full": "نمایندگی‌ات به‌طور کامل "
                                          "غیرفعال شد و مشتری‌هایت "
                                          "هم قطع شدند."}
                        [status], now=now)
        self.store.audit(operator or "operator", "reseller.status",
                         f"customer={customer_id} status={status} "
                         f"cut={cut_n} restored={restored_n}")
        return self.reseller_info(customer_id, operator=True)

    def _require_active_reseller(self, reseller_id, s=None) -> dict:
        s = s or self.settings()
        if not s["reseller_enabled"]:
            raise ShopError("نمایندگی در تنظیمات فروشگاه خاموش است.", 403)
        reseller = self.reseller_for(reseller_id)
        if not reseller:
            raise ShopError("حساب تو نماینده نیست.", 403)
        if reseller["status"] == "restricted":
            raise ShopError(
                "نمایندگی‌ات محدود شده: فروش تازه بسته است، ولی "
                "مشتری‌های موجودت قطع نشده‌اند و کار می‌کنند.", 403)
        if reseller["status"] == "disabled_full":
            raise ShopError(
                "نمایندگی‌ات به‌طور کامل غیرفعال شده و مشتری‌هایت "
                "هم قطع‌اند.", 403)
        if reseller["status"] != "active":
            raise ShopError("نقش نمایندگی‌ات غیرفعال است.", 403)
        cust = self.customer(reseller_id)
        if not cust or cust["status"] != "active":
            raise ShopError("حساب نماینده فعال نیست.", 403)
        return reseller

    def _check_reseller_plan(self, reseller, plan, s=None):
        """Assigned plans only + volume/duration range (spec §3.6).
        The plan carries its main-panel service; a reseller never sees
        or chooses inbounds."""
        s = s or self.settings()
        if not plan or not plan["active"]:
            raise ShopError("این پلن فعال نیست.", 404)
        if plan["id"] not in reseller["plan_ids"] and not (
                not reseller["plan_ids"]
                and s["reseller_empty_plans_means_all"]):
            raise ShopError(
                "این پلن به تو واگذار نشده؛ نماینده فقط پلن‌های "
                "واگذارشده‌اش را می‌فروشد.", 403)
        caps = self._reseller_caps(reseller, s)
        volume = float(plan["volume_gb"] or 0)  # 0 = unlimited
        if caps["max_volume_gb"] and (not volume
                                     or volume > caps["max_volume_gb"]):
            raise ShopError(
                f"حجم این پلن از سقف مجاز تو "
                f"({caps['max_volume_gb']:g} گیگ) بیشتر است.", 403)
        if caps["min_volume_gb"] and volume \
                and volume < caps["min_volume_gb"]:
            raise ShopError(
                f"حجم این پلن از حداقل مجاز تو "
                f"({caps['min_volume_gb']:g} گیگ) کمتر است.", 403)
        if plan["kind"] == "subscription":
            days = int(plan["duration_days"])
            if caps["max_duration_days"] \
                    and days > caps["max_duration_days"]:
                raise ShopError(
                    f"مدت این پلن از سقف مجاز تو "
                    f"({caps['max_duration_days']} روز) بیشتر است.", 403)
            if caps["min_duration_days"] \
                    and days < caps["min_duration_days"]:
                raise ShopError(
                    f"مدت این پلن از حداقل مجاز تو "
                    f"({caps['min_duration_days']} روز) کمتر است.", 403)
        return caps

    def _check_reseller_cap_room(self, conn, reseller, adding, s=None):
        caps = self._reseller_caps(reseller, s)
        if caps["max_customers"]:
            current = self.reseller_customer_count(
                reseller["customer_id"], conn=conn)
            if current + adding > caps["max_customers"]:
                raise ShopError(
                    f"سقف مشتری‌ات {caps['max_customers']} نفر است و "
                    f"الان {current} مشتری داری؛ این خرید از سقف "
                    "می‌گذرد.", 409)
        return caps

    def reseller_link_of_customer(self, customer_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute(
                "SELECT l.*, r.username AS reseller_username"
                " FROM reseller_links l"
                " JOIN customers r ON r.id=l.reseller_customer_id"
                " WHERE l.customer_id=? AND l.status IN ('active','pending')"
                " ORDER BY l.id DESC LIMIT 1", (customer_id,)).fetchone()
        return dict(row) if row else None

    def link_customer_to_reseller(self, reseller_id, identifier,
                                  actor="", operator=False,
                                  now=None) -> dict:
        """Link an EXISTING customer: identity/app stay theirs, the
        reseller pays from own balance, customer can unlink."""
        now = now or int(time.time())
        s = self.settings()
        reseller = self._require_active_reseller(reseller_id, s) \
            if not operator else self.reseller_for(reseller_id)
        if not reseller:
            raise ShopError("این حساب نماینده نیست.", 404)
        ident = str(identifier or "").strip().lower()
        with self.store.conn() as c:
            row = c.execute(
                "SELECT * FROM customers WHERE username=? OR email=?"
                " OR email_canonical=? OR id=?",
                (ident, ident, canonical_email(ident),
                 int(ident) if ident.isdigit() else -1)).fetchone()
        if not row:
            raise ShopError("چنین مشتری‌ای پیدا نشد؛ یوزرنیم یا جیمیل "
                            "دقیقش را وارد کن.", 404)
        target = dict(row)
        if target["id"] == reseller_id:
            raise ShopError("نمی‌توانی خودت را به خودت لینک کنی.")
        if target["status"] != "active":
            raise ShopError("حساب این مشتری فعال نیست.", 403)
        if self.reseller_for(target["id"]) \
                and not s["reseller_allow_link_reseller"]:
            raise ShopError("این مشتری خودش نماینده است و طبق تنظیمات "
                            "مشتری نماینده دیگر نمی‌شود.", 409)
        status = "pending" if (s["reseller_link_requires_approval"]
                               and not operator) else "active"
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            existing = c.execute(
                "SELECT * FROM reseller_links WHERE customer_id=?"
                " AND status IN ('active','pending')",
                (target["id"],)).fetchone()
            if existing:
                if existing["reseller_customer_id"] == reseller_id:
                    return {"link": dict(existing), "already": True,
                            "customer": {"id": target["id"],
                                         "username": target["username"]}}
                raise ShopError("این مشتری همین حالا به نماینده دیگری "
                                "لینک است؛ اول باید آن لینک قطع شود.", 409)
            self._check_reseller_cap_room(c, reseller, 1, s)
            cur = c.execute(
                "INSERT INTO reseller_links(reseller_customer_id,"
                "customer_id,source,status,created_by,created_at)"
                " VALUES(?,?,?,?,?,?)",
                (reseller_id, target["id"], "link", status,
                 actor or str(reseller_id), now))
            link_id = int(cur.lastrowid)
            reseller_cust = self.customer(reseller_id)
            self.notice(
                c, target["id"], "reseller_link",
                "لینک نماینده",
                (f"نماینده {reseller_cust['username']} می‌خواهد برایت "
                 "پرداخت/تمدید کند؛ تأیید یا ردش کن."
                 if status == "pending" else
                 f"به نماینده {reseller_cust['username']} لینک شدی؛ "
                 "او می‌تواند از موجودی خودش برایت پرداخت/تمدید کند. "
                 "هویت و حسابت مال خودت است و هر وقت خواستی لینک را "
                 "از حساب من قطع کن."), now=now)
        self.store.audit(actor or str(reseller_id), "reseller.link",
                         f"reseller={reseller_id} customer={target['id']}"
                         f" status={status}")
        return {"link": {"id": link_id, "status": status,
                         "reseller_customer_id": reseller_id,
                         "customer_id": target["id"]},
                "already": False,
                "customer": {"id": target["id"],
                             "username": target["username"]}}

    def decide_reseller_link(self, customer_id, approve, now=None) -> dict:
        now = now or int(time.time())
        link = self.reseller_link_of_customer(customer_id)
        if not link or link["status"] != "pending":
            raise ShopError("درخواست لینک در انتظاری نداری.", 404)
        with self.store.lock, self.store.conn() as c:
            c.execute(
                "UPDATE reseller_links SET status=?,decided_at=?"
                " WHERE id=?",
                ("active" if approve else "rejected", now, link["id"]))
            self.notice(c, link["reseller_customer_id"], "reseller_link",
                        "نتیجه لینک مشتری",
                        "مشتری لینک را تأیید کرد ✓" if approve
                        else "مشتری لینک را رد کرد.", now=now)
        return {"link_id": link["id"],
                "status": "active" if approve else "rejected"}

    def unlink_customer_from_reseller(self, customer_id, actor="",
                                      by_customer=False, operator=False,
                                      now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        if by_customer and not s["reseller_customer_can_unlink"] \
                and not operator:
            raise ShopError("قطع لینک توسط مشتری در تنظیمات خاموش است؛ "
                            "با پشتیبانی تماس بگیر.", 403)
        link = self.reseller_link_of_customer(customer_id)
        if not link:
            raise ShopError("این مشتری به نماینده‌ای لینک نیست.", 404)
        if not operator and not by_customer \
                and str(actor) != str(link["reseller_customer_id"]):
            raise ShopError("فقط نماینده خودش، مشتری یا اپراتور "
                            "می‌تواند لینک را قطع کند.", 403)
        with self.store.lock, self.store.conn() as c:
            c.execute(
                "UPDATE reseller_links SET status='unlinked',"
                "unlinked_at=?,unlinked_by=? WHERE id=?",
                (now, str(actor), link["id"]))
            self.notice(c, customer_id, "reseller_unlink",
                        "لینک نماینده قطع شد",
                        "دیگر نماینده‌ای برایت پرداخت نمی‌کند؛ اشتراک "
                        "فعلی‌ات دست نخورده می‌ماند.", now=now)
            if link["reseller_customer_id"] != customer_id:
                self.notice(c, link["reseller_customer_id"],
                            "reseller_unlink", "لینک مشتری قطع شد",
                            f"مشتری #{customer_id} از نمایندگی‌ات "
                            "جدا شد؛ اشتراکش قطع نشده است.", now=now)
        self.store.audit(str(actor), "reseller.unlink",
                         f"customer={customer_id} "
                         f"reseller={link['reseller_customer_id']}")
        return {"link_id": link["id"], "status": "unlinked"}

    def _void_bulk_order_locked(self, conn, order, now):
        """Unpaid bulk invoice expired/cancelled: its reserved accounts
        are disabled and cap room frees. Paid orders never reach here."""
        if order["kind"] != "reseller_bulk" \
                or order["status"] == "approved":
            return
        items = [dict(r) for r in conn.execute(
            "SELECT * FROM reseller_order_items WHERE order_id=?",
            (order["id"],))]
        for item in items:
            conn.execute(
                "UPDATE reseller_order_items SET status='void',"
                "updated_at=? WHERE id=?", (now, item["id"]))
            conn.execute(
                "UPDATE reseller_links SET status='unlinked',"
                "unlinked_at=?,unlinked_by='system'"
                " WHERE customer_id=? AND status IN ('active','pending')",
                (now, item["customer_id"]))
            conn.execute(
                "UPDATE customers SET status='disabled' WHERE id=?",
                (item["customer_id"],))
            conn.execute(
                "UPDATE subscriptions SET status='expired',updated_at=?"
                " WHERE id=? AND status='pending_activation'",
                (now, item["subscription_id"]))

    def _activate_bulk_locked(self, c, order, snap, now) -> dict:
        """Queue one apply_subscription per bulk account on the ONE
        invoice; order activation completes when every item does."""
        items = [dict(r) for r in c.execute(
            "SELECT i.*, cu.username FROM reseller_order_items i"
            " JOIN customers cu ON cu.id=i.customer_id"
            " WHERE i.order_id=? ORDER BY i.id", (order["id"],))]
        for item in items:
            payload = {"username": item["username"],
                       "service_id": snap["service_id"],
                       "data_limit": snap["volume_bytes"],
                       "expire": now + snap["duration_days"] * 86400,
                       "device_limit": snap["device_limit"],
                       "status": "active", "reset_usage": True,
                       "_meta": {"order_id": order["id"],
                                 "subscription_id": item["subscription_id"],
                                 "customer_id": item["customer_id"],
                                 "bulk_item_id": item["id"],
                                 "kind": "reseller_bulk",
                                 "note": f"sales-panel bulk order "
                                         f"{order['code']}"}}
            outbox_id = self.worker.enqueue("apply_subscription", payload,
                                            conn=c)
            c.execute(
                "UPDATE reseller_order_items SET outbox_id=?,"
                "status='queued',updated_at=? WHERE id=?",
                (outbox_id, now, item["id"]))
            c.execute(
                "UPDATE subscriptions SET expires_at=?,starts_at=?,"
                "status='pending_activation',updated_at=? WHERE id=?",
                (payload["expire"], now, now, item["subscription_id"]))
            c.execute(
                "INSERT INTO tracked_users(username,service_id,created_at)"
                " VALUES(?,?,?) ON CONFLICT(username) DO NOTHING",
                (item["username"], snap["service_id"], now))
        c.execute(
            "UPDATE orders SET activation_state='queued',updated_at=?"
            " WHERE id=?", (now, order["id"]))
        self.notice(c, order["customer_id"], "reseller_bulk",
                    "خرید گروهی ثبت شد",
                    f"{len(items)} حساب در فاکتور {order['code']} در "
                    "حال فعال‌سازی است؛ فهرست یوزرنیم/رمز در بخش "
                    "نماینده است.", now=now)
        return {"scheduled": False, "bulk_items": len(items)}

    def reseller_bulk_buy(self, reseller_id, plan_id, count,
                          discount_code="", now=None) -> dict:
        """Bulk purchase (spec §3.6): 1..50 accounts of one assigned
        plan on ONE invoice, paid from the reseller balance (card
        remainder only if the operator enabled it). Cap + allowed
        plan + range + balance are all checked in one transaction;
        each account gets its own username/password + subscription
        on the plan's main-panel service."""
        now = now or int(time.time())
        s = self.settings()
        reseller = self._require_active_reseller(reseller_id, s)
        plan = self.plan(int(plan_id or 0))
        if plan and plan["kind"] != "subscription":
            raise ShopError("خرید گروهی فقط برای پلن اشتراک است.")
        caps = self._check_reseller_plan(reseller, plan, s)
        try:
            count = int(float(count))
        except (TypeError, ValueError):
            raise ShopError("تعداد حساب گروهی را درست وارد کن.")
        bulk_max = min(caps["max_bulk_per_order"],
                       int(s["reseller_group_buy_max"]))
        if count < int(s["reseller_bulk_min"]) or count > bulk_max:
            raise ShopError(
                f"خرید گروهی در یک فاکتور بین "
                f"{s['reseller_bulk_min']} تا {bulk_max} حساب است.", 422)
        code_text = self.normalize_code(discount_code)
        if code_text and not s["reseller_allow_discount_codes"]:
            raise ShopError("کد تخفیف برای خرید نماینده در تنظیمات "
                            "خاموش است.", 403)
        snap = self.plan_snapshot(plan)
        list_amount = snap["price_toman"] * count
        prefix = re.sub(r"[^A-Za-z0-9-]", "", s["order_code_prefix"]) \
            or "ORD"
        accounts = []
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            # re-check caps inside the transaction (spec §4)
            reseller_row = dict(c.execute(
                "SELECT * FROM resellers WHERE customer_id=?",
                (reseller_id,)).fetchone())
            reseller_row["plan_ids"] = [r["plan_id"] for r in c.execute(
                "SELECT plan_id FROM reseller_plans"
                " WHERE reseller_customer_id=?", (reseller_id,))]
            if reseller_row["status"] != "active":
                raise ShopError("نمایندگی‌ات فعال نیست؛ فروش تازه "
                                "بسته است.", 403)
            self._check_reseller_plan(reseller_row, plan, s)
            caps = self._check_reseller_cap_room(c, reseller_row, count, s)
            payer = dict(c.execute("SELECT * FROM customers WHERE id=?",
                                   (reseller_id,)).fetchone())
            code = self._validate_discount(
                c, code_text, reseller_id, "reseller_bulk", plan["id"],
                list_amount, now, s) if code_text else None
            price = self._price_order(
                s, payer, "reseller_bulk", list_amount, code,
                caps["discount_percent"])
            remainder = price["remainder_toman"]
            balance = int(payer.get("wallet_balance_toman") or 0)
            wallet_use = min(balance, remainder)
            payable = remainder - wallet_use
            if payable > 0 and not s["reseller_allow_card_remainder"]:
                raise ShopError(
                    f"موجودی‌ات کافی نیست: این فاکتور "
                    f"{fmt_toman(remainder)} تومان است و موجودی‌ات "
                    f"{fmt_toman(balance)} تومان. اول کیف پولت را "
                    "شارژ کن.", 409)
            if payable > 0 and not s["pay_card_to_card"]:
                raise ShopError("پرداخت کارت‌به‌کارت در تنظیمات خاموش "
                                "است.", 403)
            instant = payable == 0
            cur = c.execute(
                "INSERT INTO orders(code,customer_id,plan_id,kind,"
                "amount_toman,plan_snapshot_json,payment_method,status,"
                "card_number,card_holder,list_amount_toman,loyalty_percent,"
                "loyalty_discount_toman,discount_code_id,"
                "discount_code_text,code_discount_toman,wallet_used_toman,"
                "reviewed_by,reviewed_at,created_at,expires_at,updated_at,"
                "payer_customer_id,reseller_customer_id,bulk_count,"
                "reseller_discount_percent,reseller_discount_toman)"
                " VALUES('pending',?,?,'reseller_bulk',?,?,?,?,?,?,?,?,?,"
                "?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (reseller_id, plan["id"], payable,
                 json.dumps({**snap, "bulk_count": count},
                            ensure_ascii=False),
                 "wallet" if instant else "card_to_card",
                 "approved" if instant else "awaiting_receipt",
                 s["card_number"], s["card_holder"], list_amount,
                 price["loyalty_percent"], price["loyalty_discount_toman"],
                 code["id"] if code else None, code_text,
                 price["code_discount_toman"], wallet_use,
                 "wallet" if instant else None, now if instant else None,
                 now, now + int(s["order_expiry_hours"]) * 3600, now,
                 reseller_id, reseller_id, count,
                 price["reseller_discount_percent"],
                 price["reseller_discount_toman"]))
            order_id = int(cur.lastrowid)
            code_str = f"{prefix}-{order_id:06d}"
            c.execute("UPDATE orders SET code=? WHERE id=?",
                      (code_str, order_id))
            if code:
                c.execute(
                    "INSERT INTO discount_redemptions(code_id,customer_id,"
                    "order_id,discount_toman,status,created_at,redeemed_at)"
                    " VALUES(?,?,?,?,?,?,?)",
                    (code["id"], reseller_id, order_id,
                     price["code_discount_toman"],
                     "redeemed" if instant else "reserved", now,
                     now if instant else None))
            if wallet_use:
                self._ledger_post(
                    c, reseller_id, -wallet_use, "purchase",
                    f"خرید گروهی {count} حساب فاکتور {code_str}",
                    order_id=order_id, actor=payer["username"],
                    idempotency_key=f"order-wallet:{order_id}", now=now)
            # create the accounts: own username/password, linked to the
            # reseller, subscription on the plan's service
            user_prefix = re.sub(r"[^a-z0-9]", "",
                                 str(s["reseller_bulk_username_prefix"])
                                 .lower()) or "r"
            pw_len = int(s["reseller_bulk_password_length"])
            for _ in range(count):
                while True:
                    username = (f"{user_prefix}"
                                f"{secrets.token_hex(4)}")[:32]
                    if not c.execute(
                            "SELECT 1 FROM customers WHERE username=?",
                            (username,)).fetchone():
                        break
                password = secrets.token_urlsafe(pw_len)[:pw_len]
                email = f"{username}@bulk.local"
                cur = c.execute(
                    "INSERT INTO customers(email,email_canonical,username,"
                    "password_hash,email_verified,invite_code,created_at)"
                    " VALUES(?,?,?,?,1,?,?)",
                    (email, email, username, hash_password(password),
                     self._new_invite_code(c, s), now))
                account_id = int(cur.lastrowid)
                c.execute(
                    "INSERT INTO reseller_links(reseller_customer_id,"
                    "customer_id,source,status,created_by,created_at)"
                    " VALUES(?,?,'bulk','active',?,?)",
                    (reseller_id, account_id, payer["username"], now))
                c.execute(
                    "INSERT INTO reseller_bulk_accounts("
                    "reseller_customer_id,customer_id,order_id,username,"
                    "password_enc,created_at) VALUES(?,?,?,?,?,?)",
                    (reseller_id, account_id, order_id, username,
                     encrypt_secret(self.store.key, password), now))
                cur = c.execute(
                    "INSERT INTO subscriptions(customer_id,plan_id,"
                    "main_username,service_id,volume_bytes,"
                    "daily_cap_bytes,device_limit,starts_at,expires_at,"
                    "status,created_at,updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,'pending_activation',?,?)",
                    (account_id, snap["plan_id"], username,
                     snap["service_id"], snap["volume_bytes"],
                     snap["daily_cap_bytes"], snap["device_limit"], now,
                     now + snap["duration_days"] * 86400, now, now))
                sub_id = int(cur.lastrowid)
                c.execute(
                    "INSERT INTO reseller_order_items(order_id,customer_id,"
                    "subscription_id,status,created_at,updated_at)"
                    " VALUES(?,?,?,'queued',?,?)",
                    (order_id, account_id, sub_id, now, now))
                self.notice(c, account_id, "welcome",
                            "حسابت ساخته شد",
                            f"یوزرنیم تو: {username}", now=now)
                accounts.append({"customer_id": account_id,
                                 "username": username,
                                 "password": password,
                                 "subscription_id": sub_id})
            order = dict(c.execute("SELECT * FROM orders WHERE id=?",
                                   (order_id,)).fetchone())
            if instant:
                self._finalize_payment_locked(c, order, now)
                self._activate_bulk_locked(c, order, snap, now)
        self.store.audit(payer["username"], "reseller.bulk_buy",
                         f"{code_str} count={count} list={list_amount} "
                         f"payable={payable} wallet={wallet_use}")
        return {"order": self.order(order_id), "accounts": accounts,
                "count": count}

    def reseller_pay_for_linked(self, reseller_id, customer_id, plan_id,
                                kind="renewal", renewal_mode=None,
                                discount_code="", now=None) -> dict:
        """Reseller pays/renews for a linked customer from own balance
        (spec §3.6). The customer keeps identity and subscription."""
        now = now or int(time.time())
        s = self.settings()
        reseller = self._require_active_reseller(reseller_id, s)
        link = self.reseller_link_of_customer(int(customer_id))
        if not link or link["status"] != "active" \
                or link["reseller_customer_id"] != reseller_id:
            raise ShopError("این مشتری به تو لینک نیست؛ اول لینکش کن.",
                            403)
        if kind not in ("purchase", "renewal", "topup", "plan_change"):
            raise ShopError("نوع پرداخت معتبر نیست.")
        if kind == "topup" and not s["reseller_allow_topup"]:
            raise ShopError("افزودن حجم توسط نماینده در تنظیمات "
                            "خاموش است.", 403)
        if kind == "plan_change" and not s["reseller_allow_plan_change"]:
            raise ShopError("تغییر پلن توسط نماینده در تنظیمات خاموش "
                            "است.", 403)
        plan = self.plan(int(plan_id or 0))
        caps = self._check_reseller_plan(reseller, plan, s)
        code_text = self.normalize_code(discount_code)
        if code_text and not s["reseller_allow_discount_codes"]:
            raise ShopError("کد تخفیف برای خرید نماینده در تنظیمات "
                            "خاموش است.", 403)
        # balance-only unless operator allowed a card remainder: ask
        # create_order for the full remainder from the wallet; its
        # conditional debit aborts if the balance cannot cover it
        wallet_use = None
        if not s["reseller_allow_card_remainder"]:
            snap = self.plan_snapshot(plan)
            payer = self.customer(reseller_id)
            price = self._price_order(
                s, payer, kind, snap["price_toman"], None,
                caps["discount_percent"])
            wallet_use = price["remainder_toman"]
            if int(payer.get("wallet_balance_toman") or 0) < wallet_use:
                raise ShopError(
                    f"موجودی‌ات کافی نیست: این پرداخت "
                    f"{fmt_toman(wallet_use)} تومان است و موجودی‌ات "
                    f"{fmt_toman(payer.get('wallet_balance_toman') or 0)}"
                    " تومان. اول کیف پولت را شارژ کن.", 409)
        order = self.create_order(
            int(customer_id), plan["id"], kind=kind,
            renewal_mode=renewal_mode, now=now, discount_code=code_text,
            wallet_use_toman=wallet_use, payer_customer_id=reseller_id,
            reseller_customer_id=reseller_id,
            reseller_discount_percent=caps["discount_percent"])
        return {"order": order}

    def reseller_info(self, customer_id, operator=False) -> dict | None:
        reseller = self.reseller_for(customer_id)
        if not reseller:
            return None
        s = self.settings()
        cust = self.customer(customer_id)
        caps = self._reseller_caps(reseller, s)
        plans = []
        for plan in self.plans(active_only=False):
            allowed = plan["id"] in reseller["plan_ids"] or (
                not reseller["plan_ids"]
                and s["reseller_empty_plans_means_all"])
            if allowed and plan["active"]:
                price = self._price_order(
                    s, cust, "renewal" if plan["kind"] == "subscription"
                    else "topup", plan["price_toman"], None,
                    caps["discount_percent"])
                plans.append({
                    "id": plan["id"], "name": plan["name"],
                    "kind": plan["kind"], "volume_gb": plan["volume_gb"],
                    "duration_days": plan["duration_days"],
                    "device_limit": plan["device_limit"]
                    or s["default_device_limit"],
                    "service_id": plan["service_id"],
                    "service_name": plan.get("service_name"),
                    "list_price_toman": plan["price_toman"],
                    "reseller_price_toman": price["remainder_toman"],
                    "loyalty_percent": price["loyalty_percent"],
                    "reseller_discount_percent":
                        price["reseller_discount_percent"]})
        with self.store.conn() as c:
            linked = [dict(r) for r in c.execute(
                "SELECT l.id AS link_id,l.source,l.status,l.created_at,"
                "cu.id AS customer_id,cu.username,cu.email,cu.status AS"
                " customer_status FROM reseller_links l"
                " JOIN customers cu ON cu.id=l.customer_id"
                " WHERE l.reseller_customer_id=?"
                " AND l.status IN ('active','pending')"
                " ORDER BY l.id DESC", (customer_id,))]
            bulk = [dict(r) for r in c.execute(
                "SELECT * FROM reseller_bulk_accounts"
                " WHERE reseller_customer_id=? ORDER BY id DESC LIMIT 200",
                (customer_id,))]
            orders = [dict(r) for r in c.execute(
                "SELECT * FROM orders WHERE payer_customer_id=?"
                " AND reseller_customer_id IS NOT NULL"
                " ORDER BY id DESC LIMIT 50", (customer_id,))]
            totals = c.execute(
                "SELECT COUNT(*) n,"
                " COALESCE(SUM(amount_toman+wallet_used_toman),0) paid"
                " FROM orders WHERE payer_customer_id=?"
                " AND reseller_customer_id IS NOT NULL"
                " AND status='approved'", (customer_id,)).fetchone()
        for row in linked:
            sub = self.current_subscription(row["customer_id"])
            row["subscription_state"] = self.subscription_state(sub)
            row["used_bytes"] = sub["used_bytes"] if sub else 0
            row["volume_bytes"] = sub["volume_bytes"] if sub else None
            row["expires_at"] = sub["expires_at"] if sub else None
            row["online"] = bool(sub["online"]) if sub else False
        bulk_accounts = []
        for row in bulk:
            sub = self.current_subscription(row["customer_id"])
            password = None
            if s["reseller_bulk_password_reveal"] \
                    and row.get("password_enc"):
                try:
                    password = decrypt_secret(self.store.key,
                                              row["password_enc"])
                except Exception:
                    password = None
            bulk_accounts.append({
                "customer_id": row["customer_id"],
                "username": row["username"], "password": password,
                "order_id": row["order_id"],
                "subscription_state": self.subscription_state(sub),
                "used_bytes": sub["used_bytes"] if sub else 0,
                "volume_bytes": sub["volume_bytes"] if sub else None,
                "expires_at": sub["expires_at"] if sub else None,
                "created_at": row["created_at"]})
        return {
            "customer_id": customer_id, "username": cust["username"],
            "email": cust["email"], "status": reseller["status"],
            "note": reseller.get("note") or "",
            "caps": caps, "plan_ids": reseller["plan_ids"],
            "allowed_plans": plans,
            "customer_count": len(linked),
            "wallet": self.wallet_info(customer_id),
            "linked_customers": linked,
            "bulk_accounts": bulk_accounts,
            "orders": orders,
            "totals": {"approved_orders": totals["n"],
                       "paid_toman": totals["paid"]},
            "created_at": reseller["created_at"],
            "updated_at": reseller["updated_at"]}

    def resellers_list(self) -> list:
        with self.store.conn() as c:
            ids = [r["customer_id"] for r in c.execute(
                "SELECT customer_id FROM resellers ORDER BY created_at")]
        return [self.reseller_info(i, operator=True) for i in ids]

    def reseller_stats(self) -> dict:
        with self.store.conn() as c:
            rows = c.execute(
                "SELECT status,COUNT(*) n FROM resellers"
                " GROUP BY status").fetchall()
            linked = c.execute(
                "SELECT COUNT(*) n FROM reseller_links"
                " WHERE status='active'").fetchone()["n"]
            bulk = c.execute(
                "SELECT COUNT(*) n FROM reseller_bulk_accounts"
            ).fetchone()["n"]
            paid = c.execute(
                "SELECT COALESCE(SUM(amount_toman+wallet_used_toman),0) n"
                " FROM orders WHERE reseller_customer_id IS NOT NULL"
                " AND status='approved'").fetchone()["n"]
        by_status = {r["status"]: r["n"] for r in rows}
        return {"total": sum(by_status.values()),
                "active": by_status.get("active", 0),
                "restricted": by_status.get("restricted", 0),
                "disabled": by_status.get("disabled", 0),
                "disabled_full": by_status.get("disabled_full", 0),
                "linked_customers": linked, "bulk_accounts": bulk,
                "paid_toman": paid}


    # ------------------------------------------- section 4: free trial
    # the operator's rule (spec §3.2): ONE free trial per phone/device, forever —
    # not per Gmail. A second Gmail on the same phone is rejected and the
    # attempt is recorded. Device identity = Android ID / iOS vendor id /
    # app device id, backed by an app fingerprint (factory-reset defence)
    # and attestation signals (Play Integrity / App Attest) sent by the
    # app/bot via API. Only HMAC hashes are stored, never raw identifiers
    # or attestation tokens. The one exception path is the operator's,
    # recorded in trial_exceptions and consumed atomically.
    TRIAL_COUNTED = ("pending_activation", "active", "ended", "converted")
    TRIAL_REASON_FA = {
        "granted": "تست رایگان فعال شد ✓",
        "already_active": "تست رایگانت همین حالا فعال است.",
        "device_reused": "این گوشی قبلاً تست رایگان گرفته؛ تست فقط یک‌بار "
                         "برای هر گوشی است. برای ادامه یک پلن بخر.",
        "fingerprint_reused": "این دستگاه قبلاً تست رایگان گرفته؛ تست فقط "
                              "یک‌بار برای هر گوشی است. برای ادامه یک "
                              "پلن بخر.",
        "customer_reused": "حسابت قبلاً تست رایگان گرفته است. برای ادامه "
                           "یک پلن بخر.",
        "device_blocked": "این دستگاه برای تست رایگان مسدود شده؛ با "
                          "پشتیبانی تماس بگیر.",
        "attestation_failed": "گواهی سلامت دستگاه تأیید نشد؛ تست روی این "
                              "دستگاه ممکن نیست.",
        "emulator": "تست رایگان روی شبیه‌ساز ممکن نیست؛ با گوشی واقعی "
                    "امتحان کن.",
        "rooted": "تست رایگان روی گوشی روت‌شده ممکن نیست.",
        "missing_device": "شناسه دستگاه فرستاده نشد؛ تست فقط داخل اپ یا "
                          "ربات ممکن است.",
        "trial_disabled": "تست رایگان در حال حاضر خاموش است.",
        "channel_disabled": "تست رایگان از این مسیر فعال نیست؛ داخل اپ یا "
                            "ربات امتحان کن.",
        "active_subscription": "اشتراک فعال داری؛ نیازی به تست نیست.",
        "not_new_customer": "تست رایگان فقط برای مشتری تازه است.",
        "email_unverified": "اول ایمیلت را تأیید کن، بعد تست بگیر.",
        "rate_limited": "تلاش‌های تست زیاد شد؛ فردا دوباره امتحان کن یا "
                        "با پشتیبانی تماس بگیر.",
        "config_error": "تنظیمات تست کامل نیست؛ با پشتیبانی تماس بگیر.",
        "account_inactive": "حساب فعال نیست.",
        "deleted_account": "این جیمیل قبلاً حساب داشته و حذفش کرده؛ "
                           "تست رایگان دوباره ممکن نیست. برای ادامه "
                           "یک پلن بخر.",
    }

    def _hash_signal(self, kind, value):
        value = str(value or "").strip().lower()
        if not value:
            return None
        return hmac.new(self.store.key, f"{kind}:{value}".encode(),
                        hashlib.sha256).hexdigest()

    @staticmethod
    def _as_bool(value) -> bool:
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)

    def _trial_service_id(self, s):
        service_id = int(s["trial_service_id"] or 0)
        if service_id:
            return service_id
        services = self.services()
        return int(services[0]["id"]) if services else 0

    def trial_offer(self, s=None) -> dict:
        s = s or self.settings()
        return {
            "enabled": bool(s["trial_enabled"]),
            "volume_gb": float(s["trial_gb"]),
            "duration_days": float(s["trial_days"]),
            "daily_cap_gb": float(s["trial_daily_cap_gb"]),
            "device_limit": int(s["trial_device_limit"]),
            "service_id": self._trial_service_id(s),
            "once_per_device": bool(s["trial_once_per_device"]),
            "once_per_customer": bool(s["trial_once_per_customer"]),
            "channels": {"app": bool(s["trial_app_enabled"]),
                         "bot": bool(s["trial_bot_enabled"]),
                         "web": bool(s["trial_web_enabled"])},
            "attestation_mode": s["trial_attestation_mode"],
        }

    def _trial_public(self, row, operator=False) -> dict:
        if not row:
            return None
        flags = json.loads(row.get("abuse_flags_json") or "[]")
        result = {
            "id": row["id"], "status": row["status"],
            "reason": row.get("reason") or "",
            "message": self.TRIAL_REASON_FA.get(row.get("reason") or "",
                                                ""),
            "channel": row.get("channel"),
            "platform": row.get("platform") or "",
            "model": row.get("model") or "",
            "attestation_status": row.get("attestation_status"),
            "volume_bytes": row.get("volume_bytes"),
            "daily_cap_bytes": row.get("daily_cap_bytes"),
            "device_limit": row.get("device_limit"),
            "service_id": row.get("service_id"),
            "starts_at": row.get("starts_at"),
            "expires_at": row.get("expires_at"),
            "subscription_id": row.get("subscription_id"),
            "exception_used": bool(row.get("exception_id")),
            "abuse_flags": flags,
            "created_at": row.get("created_at"),
            "ended_at": row.get("ended_at"),
            "converted_at": row.get("converted_at"),
        }
        if operator:
            result.update({
                "customer_id": row["customer_id"],
                "username": row.get("username"),
                "email": row.get("email"),
                "device_hash": (row.get("device_hash") or "")[:16],
                "fingerprint_hash": (row.get("fingerprint_hash")
                                     or "")[:16],
                "device_id_kind": row.get("device_id_kind") or "",
                "manufacturer": row.get("manufacturer") or "",
                "os_version": row.get("os_version") or "",
                "app_version": row.get("app_version") or "",
                "is_emulator": bool(row.get("is_emulator")),
                "is_rooted": bool(row.get("is_rooted")),
                "exception_id": row.get("exception_id"),
            })
        return result

    def trial_status(self, customer_id, now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        counted = ",".join("?" * len(self.TRIAL_COUNTED))
        with self.store.conn() as c:
            latest = c.execute(
                "SELECT * FROM trial_ledger WHERE customer_id=?"
                " ORDER BY id DESC LIMIT 1", (customer_id,)).fetchone()
            used = c.execute(
                f"SELECT COUNT(*) n FROM trial_ledger WHERE customer_id=?"
                f" AND status IN ({counted})",
                (customer_id, *self.TRIAL_COUNTED)).fetchone()["n"]
            active = c.execute(
                "SELECT * FROM trial_ledger WHERE customer_id=? AND status"
                " IN ('pending_activation','active') ORDER BY id DESC"
                " LIMIT 1", (customer_id,)).fetchone()
            exception = c.execute(
                "SELECT COUNT(*) n FROM trial_exceptions WHERE customer_id=?"
                " AND status='active' AND used_count<max_uses"
                " AND (expires_at IS NULL OR expires_at>?)",
                (customer_id, now)).fetchone()["n"]
        sub = self.current_subscription(customer_id)
        return {"offer": self.trial_offer(s),
                "has_used_trial": bool(used),
                "active_trial": self._trial_public(
                    dict(active) if active else None),
                "latest_attempt": self._trial_public(
                    dict(latest) if latest else None),
                "exception_available": bool(exception),
                "subscription_is_trial": bool(sub and sub.get("is_trial"))}

    def claim_trial(self, customer_id, payload=None, ip="", now=None) -> dict:
        """Grant or reject one free-trial attempt; every attempt lands in
        the ledger. Check+grant run in one BEGIN IMMEDIATE transaction, so
        two simultaneous claims from the same phone cannot both win."""
        now = now or int(time.time())
        payload = payload if isinstance(payload, dict) else {}
        device = payload.get("device") if isinstance(
            payload.get("device"), dict) else payload
        att = payload.get("attestation") if isinstance(
            payload.get("attestation"), dict) else {}
        s = self.settings()
        channel = str(payload.get("channel") or device.get("channel")
                      or "app").strip().lower()
        if channel not in ("app", "bot", "web"):
            channel = "app"
        # --- device identity (hashed; raw values never stored) ---
        device_id, device_kind = "", ""
        for field, kind in (("android_id", "android_id"),
                            ("ios_vendor_id", "ios_vendor_id"),
                            ("vendor_id", "ios_vendor_id"),
                            ("device_id", "device_id"),
                            ("installation_id", "installation_id")):
            if str(device.get(field) or "").strip():
                device_id = str(device[field]).strip()
                device_kind = kind
                break
        fingerprint = str(device.get("fingerprint")
                          or payload.get("fingerprint") or "").strip()
        if not fingerprint:
            signals = [str(device.get(k) or "").strip() for k in
                       ("manufacturer", "model", "platform", "screen",
                        "timezone", "language", "hardware_concurrency",
                        "touch_points")]
            if sum(1 for x in signals if x) >= 4:
                fingerprint = "|".join(signals)
        device_hash = self._hash_signal("device", device_id)
        fingerprint_hash = self._hash_signal("fingerprint", fingerprint)
        ip_hash = self._hash_signal("ip", ip)
        platform = str(device.get("platform") or "")[:40]
        model = str(device.get("model") or "")[:80]
        manufacturer = str(device.get("manufacturer") or "")[:80]
        is_emulator = self._as_bool(device.get("is_emulator",
                                               att.get("is_emulator")))
        is_rooted = self._as_bool(device.get("is_rooted",
                                             att.get("is_rooted")))
        # --- attestation signals (verdict as reported by the app; the
        # token itself is only hashed. Server-side Play Integrity / App
        # Attest verification needs the app + store keys — section 8.) ---
        verdict = str(att.get("verdict") or "").strip().lower()
        integrity = att.get("device_integrity") or att.get(
            "deviceIntegrity") or []
        if isinstance(integrity, str):
            integrity = [integrity]
        integrity = [str(x)[:60] for x in integrity][:8] \
            if isinstance(integrity, list) else []
        if not verdict and integrity:
            verdict = "pass" if any("MEETS_" in x for x in integrity) \
                else "fail"
        if s["trial_attestation_mode"] == "off":
            att_status = "off"
        elif not att:
            att_status = "none"
        elif verdict in ("pass", "passed", "ok", "valid"):
            att_status = "pass_claimed"
        elif verdict in ("fail", "failed", "invalid"):
            att_status = "fail"
        else:
            att_status = "recorded"
        att_detail = {
            "provider": str(att.get("provider") or "")[:40],
            "verdict": verdict[:20], "device_integrity": integrity,
            "app_integrity": str(att.get("app_integrity") or "")[:60],
            "token_hash": self._hash_signal("attestation_token",
                                            att.get("token")) or "",
        }
        volume_bytes = int(float(s["trial_gb"]) * GIB) \
            if float(s["trial_gb"]) > 0 else 0
        duration = int(float(s["trial_days"]) * 86400) \
            if float(s["trial_days"]) > 0 else 0
        daily_cap = int(float(s["trial_daily_cap_gb"]) * GIB) \
            if float(s["trial_daily_cap_gb"]) > 0 else 0
        service_id = self._trial_service_id(s)
        idempotency_key = str(payload.get("idempotency_key") or "")[:120] \
            or None
        counted = ",".join("?" * len(self.TRIAL_COUNTED))
        window_start = now - int(s["trial_abuse_window_hours"]) * 3600
        threshold = int(s["trial_abuse_reject_threshold"])

        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            cust_row = c.execute("SELECT * FROM customers WHERE id=?",
                                 (customer_id,)).fetchone()
            if not cust_row:
                raise ShopError("مشتری پیدا نشد.", 404)
            cust = dict(cust_row)
            if idempotency_key:
                prior = c.execute(
                    "SELECT * FROM trial_ledger WHERE idempotency_key=?"
                    " AND customer_id=?", (idempotency_key,
                                           customer_id)).fetchone()
                if prior:
                    row = dict(prior)
                    return {"granted": row["status"] in self.TRIAL_COUNTED,
                            "already_active": row["status"] in
                            ("pending_activation", "active"),
                            "status": row["status"],
                            "reason": row["reason"],
                            "message": self.TRIAL_REASON_FA.get(
                                row["reason"], ""),
                            "trial": self._trial_public(row),
                            "idempotent_replay": True}
            # ---- abuse flags from history (before this attempt) ----
            flags = []
            if att_status == "fail":
                flags.append("attestation_fail")
            if is_emulator:
                flags.append("emulator")
            if is_rooted:
                flags.append("rooted")
            device_prior = fingerprint_prior = customer_prior = None
            if device_hash:
                device_prior = c.execute(
                    f"SELECT * FROM trial_ledger WHERE device_hash=?"
                    f" AND status IN ({counted}) ORDER BY id LIMIT 1",
                    (device_hash, *self.TRIAL_COUNTED)).fetchone()
            if fingerprint_hash:
                fingerprint_prior = c.execute(
                    f"SELECT * FROM trial_ledger WHERE fingerprint_hash=?"
                    f" AND status IN ({counted}) ORDER BY id LIMIT 1",
                    (fingerprint_hash, *self.TRIAL_COUNTED)).fetchone()
            customer_prior = c.execute(
                f"SELECT * FROM trial_ledger WHERE customer_id=?"
                f" AND status IN ({counted}) ORDER BY id LIMIT 1",
                (customer_id, *self.TRIAL_COUNTED)).fetchone()
            if device_prior and device_prior["customer_id"] != customer_id:
                flags.append("multiple_accounts_device")
            if fingerprint_prior and fingerprint_prior["device_hash"] \
                    and device_hash \
                    and fingerprint_prior["device_hash"] != device_hash:
                flags.append("fingerprint_device_mismatch")
            if device_prior and device_prior["fingerprint_hash"] \
                    and fingerprint_hash \
                    and device_prior["fingerprint_hash"] != fingerprint_hash:
                flags.append("device_fingerprint_changed")
            if customer_prior and device_hash \
                    and customer_prior["device_hash"] != device_hash:
                flags.append("multiple_devices_customer")
            rapid = c.execute(
                "SELECT COUNT(*) n FROM trial_ledger WHERE created_at>=?"
                " AND (customer_id=? OR (device_hash IS NOT NULL"
                " AND device_hash=?) OR (ip_hash IS NOT NULL"
                " AND ip_hash=?))",
                (window_start, customer_id, device_hash, ip_hash)
            ).fetchone()["n"]
            if rapid + 1 >= threshold:
                flags.append("rapid_attempts")
            if ip_hash:
                ip_accounts = c.execute(
                    "SELECT COUNT(DISTINCT customer_id) n FROM trial_ledger"
                    " WHERE ip_hash=? AND created_at>=?",
                    (ip_hash, window_start)).fetchone()["n"]
                if ip_accounts >= threshold:
                    flags.append("ip_many_accounts")

            def record(status, reason, sub_id=None, exception_id=None,
                       starts=None, expires=None):
                cur = c.execute(
                    "INSERT INTO trial_ledger(customer_id,device_hash,"
                    "fingerprint_hash,device_id_kind,platform,model,"
                    "manufacturer,os_version,app_version,channel,"
                    "attestation_status,attestation_detail_json,"
                    "is_emulator,is_rooted,ip_hash,status,reason,"
                    "volume_bytes,daily_cap_bytes,device_limit,service_id,"
                    "starts_at,expires_at,subscription_id,exception_id,"
                    "abuse_flags_json,idempotency_key,created_at,updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
                    "?,?,?,?,?,?,?,?)",
                    (customer_id, device_hash, fingerprint_hash,
                     device_kind, platform, model, manufacturer,
                     str(device.get("os_version") or "")[:40],
                     str(device.get("app_version") or "")[:40], channel,
                     att_status, json.dumps(att_detail, ensure_ascii=False),
                     1 if is_emulator else 0, 1 if is_rooted else 0,
                     ip_hash, status, reason, volume_bytes or None,
                     daily_cap, int(s["trial_device_limit"]),
                     service_id or None, starts, expires, sub_id,
                     exception_id,
                     json.dumps(sorted(set(flags)), ensure_ascii=False),
                     idempotency_key, now, now))
                return int(cur.lastrowid)

            def reject(reason):
                ledger_id = record("rejected", reason)
                row = dict(c.execute("SELECT * FROM trial_ledger"
                                     " WHERE id=?", (ledger_id,)).fetchone())
                c.execute("INSERT INTO audit(actor,action,detail,created_at)"
                          " VALUES(?,?,?,?)",
                          (cust["username"], "trial.rejected",
                           f"{reason} channel={channel}", now))
                return {"granted": False, "already_active": False,
                        "status": "rejected", "reason": reason,
                        "message": self.TRIAL_REASON_FA.get(reason, ""),
                        "trial": self._trial_public(row)}

            # ---- eligibility, in order ----
            if cust["status"] != "active":
                return reject("account_inactive")
            if not s["trial_enabled"]:
                return reject("trial_disabled")
            if not s[f"trial_{channel}_enabled"]:
                return reject("channel_disabled")
            if s["trial_require_email_verified"] \
                    and not cust["email_verified"]:
                return reject("email_unverified")
            if not volume_bytes or not duration or not service_id:
                return reject("config_error")
            services = self.services()
            if services and service_id not in {int(x["id"])
                                               for x in services}:
                return reject("config_error")
            if s["trial_require_device_id"] and not device_hash \
                    and not fingerprint_hash:
                return reject("missing_device")
            blocked = c.execute(
                "SELECT id FROM trial_device_blocks WHERE active=1 AND"
                " ((device_hash IS NOT NULL AND device_hash=?) OR"
                "  (fingerprint_hash IS NOT NULL AND fingerprint_hash=?))"
                " LIMIT 1", (device_hash, fingerprint_hash)).fetchone()
            if blocked:
                flags.append("device_blocked")
                return reject("device_blocked")
            if s["trial_attestation_mode"] == "require_pass" \
                    and att_status != "pass_claimed":
                return reject("attestation_failed")
            if is_emulator and not s["trial_allow_emulator"]:
                return reject("emulator")
            if is_rooted and not s["trial_allow_rooted"]:
                return reject("rooted")
            sub_row = c.execute(
                "SELECT * FROM subscriptions WHERE customer_id=?"
                " ORDER BY id DESC LIMIT 1", (customer_id,)).fetchone()
            sub = dict(sub_row) if sub_row else None
            state = self.subscription_state(sub, now)
            # app retry while its own trial is live: return it, don't
            # record a rejection and don't burn anything
            if sub and sub.get("is_trial") and state in (
                    "active", "daily_capped", "pending_activation") \
                    and customer_prior \
                    and customer_prior["status"] in (
                        "pending_activation", "active") \
                    and (not device_hash
                         or customer_prior["device_hash"] == device_hash):
                row = dict(customer_prior)
                return {"granted": True, "already_active": True,
                        "status": row["status"],
                        "reason": "already_active",
                        "message": self.TRIAL_REASON_FA["already_active"],
                        "trial": self._trial_public(row)}
            if state == "pending_activation":
                return reject("active_subscription")
            if state in ("active", "grace", "daily_capped") \
                    and not s["trial_allow_active_subscription"]:
                return reject("active_subscription")
            if s["trial_only_new_customers"]:
                paid = c.execute(
                    "SELECT 1 FROM orders WHERE customer_id=?"
                    " AND status='approved' AND kind<>'wallet_charge'"
                    " LIMIT 1", (customer_id,)).fetchone()
                if paid:
                    return reject("not_new_customer")
            max_attempts = int(s["trial_max_attempts_per_day"])
            if max_attempts:
                attempts = c.execute(
                    "SELECT COUNT(*) n FROM trial_ledger"
                    " WHERE created_at>=? AND (customer_id=? OR"
                    " (device_hash IS NOT NULL AND device_hash=?))",
                    (now - 86400, customer_id, device_hash)
                ).fetchone()["n"]
                if attempts >= max_attempts:
                    return reject("rate_limited")
            # ---- the once-per-phone rule ----
            # Section 7 cross-binding: a trial first claimed in the bot
            # (Telegram account only) must still block a second account
            # on the same phone once the mini-app device is known, and
            # vice versa. telegram_links remembers the mini-app device
            # hash per customer, so check it against counted trials too.
            link_device_prior = None
            if device_hash:
                link_device_prior = c.execute(
                    f"SELECT tl.customer_id FROM telegram_links tl"
                    f" JOIN trial_ledger t"
                    f" ON t.customer_id=tl.customer_id"
                    f" AND t.status IN ({counted})"
                    f" WHERE tl.miniapp_device_hash=? LIMIT 1",
                    (*self.TRIAL_COUNTED, device_hash)).fetchone()
            reuse_reason = None
            if self.deleted_trial_block(cust):
                # spec §3.11: hashed Gmail kept after deletion stops
                # delete-and-re-register trial farming (operator
                # exception below can still override, recorded)
                reuse_reason = "deleted_account"
            elif s["trial_once_per_device"] and device_prior:
                reuse_reason = "device_reused"
            elif s["trial_once_per_device"] \
                    and s["trial_fingerprint_block"] and (
                        fingerprint_prior or link_device_prior):
                reuse_reason = "fingerprint_reused"
            elif s["trial_once_per_customer"] and customer_prior:
                reuse_reason = "customer_reused"
            exception_id = None
            if reuse_reason:
                flags.append(reuse_reason)
                exc = c.execute(
                    "SELECT * FROM trial_exceptions WHERE customer_id=?"
                    " AND status='active' AND used_count<max_uses"
                    " AND (expires_at IS NULL OR expires_at>?)"
                    " AND (device_hash IS NULL OR device_hash=?)"
                    " AND (fingerprint_hash IS NULL OR fingerprint_hash=?)"
                    " ORDER BY id LIMIT 1",
                    (customer_id, now, device_hash,
                     fingerprint_hash)).fetchone()
                if not exc:
                    return reject(reuse_reason)
                cur = c.execute(
                    "UPDATE trial_exceptions SET used_count=used_count+1,"
                    "used_at=?,status=CASE WHEN used_count+1>=max_uses"
                    " THEN 'used' ELSE 'active' END WHERE id=?"
                    " AND status='active' AND used_count<max_uses",
                    (now, exc["id"]))
                if not cur.rowcount:
                    return reject(reuse_reason)
                exception_id = int(exc["id"])
                flags.append("operator_exception")
            # ---- grant: subscription + ledger + one outbox command ----
            starts, expires = now, now + duration
            extend_active = bool(sub and state in (
                "active", "grace", "daily_capped"))
            if extend_active:
                # operator allowed trial on top of a live subscription:
                # add the trial volume, never shorten the paid period
                new_volume = None if sub["volume_bytes"] is None else \
                    sub["volume_bytes"] + volume_bytes
                expires = max(sub["expires_at"] or expires, expires)
                starts = sub["starts_at"] or now
                c.execute(
                    "UPDATE subscriptions SET volume_bytes=?,expires_at=?,"
                    "status='pending_activation',updated_at=? WHERE id=?",
                    (new_volume, expires, now, sub["id"]))
                sub_id = sub["id"]
                apply_volume = new_volume
                apply_daily = sub["daily_cap_bytes"]
                apply_device = sub["device_limit"]
            elif sub:
                c.execute(
                    "UPDATE subscriptions SET plan_id=NULL,service_id=?,"
                    "volume_bytes=?,daily_cap_bytes=?,device_limit=?,"
                    "starts_at=?,expires_at=?,status='pending_activation',"
                    "used_bytes=0,daily_date=NULL,daily_baseline_used=0,"
                    "daily_suspended=0,grace_until=NULL,"
                    "grace_for_expires_at=NULL,pending_plan_json=NULL,"
                    "pending_order_id=NULL,volume_warned_for=NULL,"
                    "is_trial=1,trial_ledger_id=NULL,updated_at=?"
                    " WHERE id=?",
                    (service_id, volume_bytes, daily_cap,
                     int(s["trial_device_limit"]), starts, expires, now,
                     sub["id"]))
                sub_id = sub["id"]
                apply_volume, apply_daily = volume_bytes, daily_cap
                apply_device = int(s["trial_device_limit"])
            else:
                cur = c.execute(
                    "INSERT INTO subscriptions(customer_id,plan_id,"
                    "main_username,service_id,volume_bytes,daily_cap_bytes,"
                    "device_limit,starts_at,expires_at,status,is_trial,"
                    "created_at,updated_at) VALUES(?,NULL,?,?,?,?,?,?,?,"
                    "'pending_activation',1,?,?)",
                    (customer_id, cust["username"], service_id,
                     volume_bytes, daily_cap,
                     int(s["trial_device_limit"]), starts, expires,
                     now, now))
                sub_id = int(cur.lastrowid)
                apply_volume, apply_daily = volume_bytes, daily_cap
                apply_device = int(s["trial_device_limit"])
            ledger_id = record("pending_activation", "granted",
                               sub_id=sub_id, exception_id=exception_id,
                               starts=starts, expires=expires)
            if not extend_active:
                c.execute("UPDATE subscriptions SET trial_ledger_id=?"
                          " WHERE id=?", (ledger_id, sub_id))
            if exception_id:
                c.execute("UPDATE trial_exceptions SET last_ledger_id=?"
                          " WHERE id=?", (ledger_id, exception_id))
            payload = {"username": cust["username"],
                       "service_id": service_id,
                       "data_limit": apply_volume, "expire": expires,
                       "device_limit": apply_device, "status": "active",
                       "reset_usage": not extend_active,
                       "_meta": {"trial_ledger_id": ledger_id,
                                 "subscription_id": sub_id,
                                 "customer_id": customer_id,
                                 "kind": "trial",
                                 "note": "sales-panel free trial"}}
            outbox_id = self.worker.enqueue("apply_subscription", payload,
                                            conn=c)
            c.execute(
                "INSERT INTO tracked_users(username,service_id,created_at)"
                " VALUES(?,?,?) ON CONFLICT(username) DO NOTHING",
                (cust["username"], service_id, now))
            self.notice(c, customer_id, "trial_granted",
                        "تست رایگان فعال شد 🎁",
                        f"{float(s['trial_gb']):g} گیگ برای "
                        f"{float(s['trial_days']):g} روز"
                        + (f" (سقف روزانه "
                           f"{float(s['trial_daily_cap_gb']):g} گیگ)"
                           if daily_cap else "")
                        + "؛ بعد از تست می‌توانی پلن بخری.",
                        dedupe_key=f"trial-granted:{ledger_id}", now=now)
            row = dict(c.execute("SELECT * FROM trial_ledger WHERE id=?",
                                 (ledger_id,)).fetchone())
        self.store.audit(cust["username"], "trial.granted",
                         f"channel={channel} exception={exception_id} "
                         f"flags={','.join(sorted(set(flags)))}")
        self._emit("trial_granted", customer_id=customer_id,
                   channel=channel)
        return {"granted": True, "already_active": False,
                "status": "pending_activation", "reason": "granted",
                "message": self.TRIAL_REASON_FA["granted"],
                "trial": self._trial_public(row),
                "outbox_id": outbox_id,
                "exception_used": bool(exception_id)}

    # ---- operator: exception / device block / abuse page data ----
    def grant_trial_exception(self, customer_id, operator, reason="",
                              device_ledger_id=None, valid_days=None,
                              max_uses=1, now=None) -> dict:
        """The ONLY way past once-per-phone: an operator exception,
        recorded with reason, optionally bound to the exact device from
        a rejected ledger row, consumed atomically by the next claim."""
        now = now or int(time.time())
        s = self.settings()
        reason = (reason or "").strip()
        if s["trial_exception_requires_reason"] and not reason:
            raise ShopError("دلیل استثنا را بنویس تا در دفتر بماند.")
        cust = self.customer(customer_id)
        if not cust:
            raise ShopError("مشتری پیدا نشد.", 404)
        device_hash = fingerprint_hash = None
        if device_ledger_id:
            with self.store.conn() as c:
                row = c.execute("SELECT * FROM trial_ledger WHERE id=?",
                                (int(device_ledger_id),)).fetchone()
            if not row:
                raise ShopError("رکورد دفتر تست پیدا نشد.", 404)
            device_hash = row["device_hash"]
            fingerprint_hash = row["fingerprint_hash"]
        days = int(s["trial_exception_valid_days"]) \
            if valid_days in (None, "") else int(valid_days)
        expires = now + days * 86400 if days > 0 else None
        max_uses = max(1, min(int(max_uses or 1), 100))
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "INSERT INTO trial_exceptions(customer_id,device_hash,"
                "fingerprint_hash,reason,operator,max_uses,expires_at,"
                "created_at) VALUES(?,?,?,?,?,?,?,?)",
                (customer_id, device_hash, fingerprint_hash, reason,
                 operator, max_uses, expires, now))
            exception_id = int(cur.lastrowid)
            self.notice(c, customer_id, "trial_exception",
                        "استثنای تست رایگان برایت ثبت شد",
                        "حالا می‌توانی یک‌بار دیگر تست رایگان بگیری.",
                        now=now)
        self.store.audit(operator, "trial.exception.grant",
                         f"customer={cust['username']} id={exception_id} "
                         f"device_ledger={device_ledger_id} {reason}")
        return {"exception_id": exception_id, "customer_id": customer_id,
                "username": cust["username"], "max_uses": max_uses,
                "expires_at": expires, "reason": reason,
                "device_bound": bool(device_hash or fingerprint_hash)}

    def revoke_trial_exception(self, exception_id, operator, now=None):
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "UPDATE trial_exceptions SET status='revoked',revoked_by=?,"
                "revoked_at=? WHERE id=? AND status='active'",
                (operator, now, int(exception_id)))
            if not cur.rowcount:
                raise ShopError("استثنای فعال پیدا نشد.", 404)
        self.store.audit(operator, "trial.exception.revoke",
                         f"id={exception_id}")
        return {"exception_id": int(exception_id), "status": "revoked"}

    def block_trial_device(self, operator, reason="", ledger_id=None,
                           now=None) -> dict:
        now = now or int(time.time())
        if not ledger_id:
            raise ShopError("رکورد دفتر تست را انتخاب کن.")
        with self.store.lock, self.store.conn() as c:
            row = c.execute("SELECT * FROM trial_ledger WHERE id=?",
                            (int(ledger_id),)).fetchone()
            if not row or not (row["device_hash"]
                               or row["fingerprint_hash"]):
                raise ShopError("این رکورد شناسه دستگاه ندارد.", 404)
            cur = c.execute(
                "INSERT INTO trial_device_blocks(device_hash,"
                "fingerprint_hash,reason,operator,created_at)"
                " VALUES(?,?,?,?,?)",
                (row["device_hash"], row["fingerprint_hash"],
                 (reason or "").strip(), operator, now))
            block_id = int(cur.lastrowid)
        self.store.audit(operator, "trial.device.block",
                         f"ledger={ledger_id} block={block_id} {reason}")
        return {"block_id": block_id, "ledger_id": int(ledger_id)}

    def unblock_trial_device(self, block_id, operator, now=None):
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "UPDATE trial_device_blocks SET active=0,revoked_by=?,"
                "revoked_at=? WHERE id=? AND active=1",
                (operator, now, int(block_id)))
            if not cur.rowcount:
                raise ShopError("مسدودی فعال پیدا نشد.", 404)
        self.store.audit(operator, "trial.device.unblock",
                         f"block={block_id}")
        return {"block_id": int(block_id), "active": False}

    def trial_ledger_rows(self, limit=200, status="", flagged=False,
                          query="", customer_id=None) -> list:
        q = ("SELECT t.*, cu.username, cu.email FROM trial_ledger t"
             " JOIN customers cu ON cu.id=t.customer_id WHERE 1=1")
        args = []
        if status:
            q += " AND t.status=?"
            args.append(status)
        if flagged:
            q += " AND t.abuse_flags_json<>'[]'"
        if customer_id:
            q += " AND t.customer_id=?"
            args.append(int(customer_id))
        if query:
            q += (" AND (cu.username LIKE ? OR cu.email LIKE ?"
                  " OR t.model LIKE ? OR t.reason LIKE ?)")
            args += [f"%{query}%"] * 4
        q += " ORDER BY t.id DESC LIMIT ?"
        args.append(int(limit))
        with self.store.conn() as c:
            return [dict(r) for r in c.execute(q, args)]

    def trial_stats(self, now=None) -> dict:
        now = now or int(time.time())
        with self.store.conn() as c:
            by_status = {r["status"]: r["n"] for r in c.execute(
                "SELECT status, COUNT(*) n FROM trial_ledger"
                " GROUP BY status")}
            exceptions_active = c.execute(
                "SELECT COUNT(*) n FROM trial_exceptions"
                " WHERE status='active' AND used_count<max_uses"
                " AND (expires_at IS NULL OR expires_at>?)",
                (now,)).fetchone()["n"]
            exceptions_used = c.execute(
                "SELECT COALESCE(SUM(used_count),0) n"
                " FROM trial_exceptions").fetchone()["n"]
            blocks = c.execute(
                "SELECT COUNT(*) n FROM trial_device_blocks"
                " WHERE active=1").fetchone()["n"]
            flagged = c.execute(
                "SELECT COUNT(*) n FROM trial_ledger"
                " WHERE abuse_flags_json<>'[]'").fetchone()["n"]
        granted = sum(by_status.get(k, 0) for k in self.TRIAL_COUNTED)
        converted = by_status.get("converted", 0)
        return {"by_status": by_status, "granted": granted,
                "active": by_status.get("active", 0)
                + by_status.get("pending_activation", 0),
                "ended": by_status.get("ended", 0),
                "converted": converted,
                "rejected": by_status.get("rejected", 0),
                "flagged": flagged,
                "exceptions_active": exceptions_active,
                "exceptions_used": exceptions_used,
                "device_blocks": blocks,
                "conversion_percent": round(100 * converted / granted, 1)
                if granted else 0}

    def trial_abuse_summary(self) -> dict:
        """Aggregates for the abuse-flags page: phones/accounts/IPs with
        repeated rejected attempts or many accounts (threshold from
        settings). Hashes are shown shortened; raw ids do not exist."""
        s = self.settings()
        threshold = int(s["trial_abuse_reject_threshold"])
        with self.store.conn() as c:
            devices = [dict(r) for r in c.execute(
                "SELECT device_hash, COUNT(*) attempts,"
                " SUM(status='rejected') rejected,"
                " COUNT(DISTINCT customer_id) customers,"
                " MAX(model) model, MAX(created_at) last_at,"
                " MAX(id) last_ledger_id FROM trial_ledger"
                " WHERE device_hash IS NOT NULL GROUP BY device_hash"
                " HAVING rejected>=? OR customers>=?"
                " ORDER BY rejected DESC, attempts DESC LIMIT 50",
                (threshold, threshold))]
            accounts = [dict(r) for r in c.execute(
                "SELECT t.customer_id, cu.username, cu.email,"
                " COUNT(*) attempts, SUM(t.status='rejected') rejected,"
                " COUNT(DISTINCT t.device_hash) devices,"
                " MAX(t.created_at) last_at FROM trial_ledger t"
                " JOIN customers cu ON cu.id=t.customer_id"
                " GROUP BY t.customer_id"
                " HAVING rejected>=? OR devices>=?"
                " ORDER BY rejected DESC, attempts DESC LIMIT 50",
                (threshold, threshold))]
            exceptions = [dict(r) for r in c.execute(
                "SELECT e.*, cu.username, cu.email FROM trial_exceptions e"
                " JOIN customers cu ON cu.id=e.customer_id"
                " ORDER BY e.id DESC LIMIT 100")]
            blocks = [dict(r) for r in c.execute(
                "SELECT * FROM trial_device_blocks ORDER BY id DESC"
                " LIMIT 100")]
        for row in devices:
            row["device_hash"] = (row["device_hash"] or "")[:16]
        for row in exceptions:
            row["device_hash"] = (row["device_hash"] or "")[:16]
            row["fingerprint_hash"] = (row["fingerprint_hash"] or "")[:16]
        for row in blocks:
            row["device_hash"] = (row["device_hash"] or "")[:16]
            row["fingerprint_hash"] = (row["fingerprint_hash"] or "")[:16]
        return {"threshold": threshold, "devices": devices,
                "accounts": accounts, "exceptions": exceptions,
                "blocks": blocks}

    # ------------------------------------------------- outbox callbacks

    # ---------------- section 7: app password + support tickets ----
    # App password is separate from the account password (spec §3.9):
    # generated by the system, stored encrypted (for the self-deleting
    # display in bot/mini-app) + hashed (for the app API in section 8).
    # Rotating it optionally revokes the subscription link via outbox.
    def app_password(self, customer_id, rotate=False, now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        cust = self.customer(customer_id)
        if not cust:
            raise ShopError("حساب پیدا نشد.", 404)
        if cust.get("app_password_enc") and not rotate:
            return {"password": decrypt_secret(self.store.key,
                                               cust["app_password_enc"]),
                    "username": cust["username"], "rotated": False,
                    "updated_at": cust.get("app_password_updated_at")}
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789"
        password = "".join(secrets.choice(alphabet) for _ in
                           range(int(s["app_password_length"])))
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE customers SET app_password_hash=?,"
                      "app_password_enc=?,app_password_updated_at=?"
                      " WHERE id=?",
                      (hash_password(password),
                       encrypt_secret(self.store.key, password), now,
                       customer_id))
            if rotate:
                # spec §3.9: a fresh app password kills the old world —
                # app tokens + config grants here, subscription link and
                # per-customer proxy secrets on the main panel (outbox).
                # Each leg is operator-configurable.
                c.execute("UPDATE customers SET"
                          " app_config_revision=app_config_revision+1"
                          " WHERE id=?", (customer_id,))
                if s.get("app_password_rotate_revokes_tokens", True):
                    keep = getattr(self, "_app_keep_session_id", None) \
                        if s.get("app_password_rotate_keep_current") \
                        else None
                    if keep:
                        c.execute(
                            "UPDATE app_sessions SET revoked_at=?,"
                            "revoked_reason='app_password_rotate'"
                            " WHERE customer_id=? AND revoked_at IS NULL"
                            " AND id<>?", (now, customer_id, keep))
                    else:
                        c.execute(
                            "UPDATE app_sessions SET revoked_at=?,"
                            "revoked_reason='app_password_rotate'"
                            " WHERE customer_id=? AND revoked_at IS NULL",
                            (now, customer_id))
                    c.execute(
                        "UPDATE app_config_grants SET used_at=?"
                        " WHERE customer_id=? AND used_at IS NULL",
                        (now, customer_id))
                sub = c.execute(
                    "SELECT main_username FROM subscriptions"
                    " WHERE customer_id=? ORDER BY id DESC LIMIT 1",
                    (customer_id,)).fetchone()
                if sub and s["app_password_rotate_revokes_sub"]:
                    self.worker.enqueue(
                        "revoke_sub", {"username": sub["main_username"]},
                        conn=c)
                if sub and s.get("app_password_rotate_revokes_proxy",
                                 True):
                    self.worker.enqueue(
                        "rotate_proxy_secrets",
                        {"username": sub["main_username"]}, conn=c)
        self.store.audit(cust["username"], "app_password.rotate"
                         if rotate else "app_password.create")
        return {"password": password, "username": cust["username"],
                "rotated": bool(rotate), "updated_at": now}

    def create_ticket(self, customer_id, message, channel="bot",
                      telegram_user_id=None, subject="", now=None,
                      connection_code="", app_device_id=None,
                      attachment=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        message = (message or "").strip()[:4000]
        if not message:
            raise ShopError("متن پیام پشتیبانی را بنویس.")
        attach = {}
        if attachment:
            data = attachment if isinstance(attachment, bytes) else b""
            if len(data) > int(s.get("app_ticket_attachment_max_mb", 5)) \
                    * 1024 * 1024:
                raise ShopError("عکس پیوست تیکت بزرگ‌تر از سقف تنظیمات است.")
            kind = sniff_image(data)
            if kind is None:
                raise ShopError("پیوست تیکت فقط عکس (JPG/PNG/WEBP) قبول است.")
            mime, ext = kind
            digest = hashlib.sha256(data).hexdigest()
            rel = f"ticket-attachments/{digest}.{ext}"
            path = self.store.data_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_bytes(data)
                os.chmod(path, 0o600)
            attach = {"attachment_path": rel, "attachment_mime": mime,
                      "attachment_size": len(data),
                      "attachment_hash": digest}
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "INSERT INTO support_tickets(customer_id,"
                "telegram_user_id,channel,subject,message,"
                "connection_code,app_device_id,attachment_path,"
                "attachment_mime,attachment_size,attachment_hash,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (customer_id, telegram_user_id, channel,
                 (subject or "")[:200], message,
                 (connection_code or "")[:40], app_device_id,
                 attach.get("attachment_path"),
                 attach.get("attachment_mime"),
                 attach.get("attachment_size"),
                 attach.get("attachment_hash"), now, now))
            ticket_id = int(cur.lastrowid)
        ticket = self.ticket(ticket_id)
        self._emit("ticket_created", ticket=ticket)
        return ticket

    def ticket(self, ticket_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute(
                "SELECT t.*, cu.username FROM support_tickets t"
                " LEFT JOIN customers cu ON cu.id=t.customer_id"
                " WHERE t.id=?", (ticket_id,)).fetchone()
        return dict(row) if row else None

    def tickets(self, limit=50, status="") -> list:
        query = ("SELECT t.*, cu.username FROM support_tickets t"
                 " LEFT JOIN customers cu ON cu.id=t.customer_id")
        args = []
        if status:
            query += " WHERE t.status=?"
            args.append(status)
        query += " ORDER BY t.id DESC LIMIT ?"
        args.append(int(limit))
        with self.store.conn() as c:
            return [dict(r) for r in c.execute(query, args)]

    def reply_ticket(self, ticket_id, operator, reply, close=False,
                     now=None) -> dict:
        now = now or int(time.time())
        reply = (reply or "").strip()[:4000]
        if not reply and not close:
            raise ShopError("متن پاسخ را بنویس.")
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "UPDATE support_tickets SET operator_reply=?,"
                "replied_by=?,status=?,updated_at=? WHERE id=?",
                (reply, operator, "closed" if close else "answered",
                 now, ticket_id))
            if not cur.rowcount:
                raise ShopError("تیکت پیدا نشد.", 404)
        self.store.audit(operator, "ticket.reply", f"#{ticket_id}")
        ticket = self.ticket(ticket_id)
        self._emit("ticket_replied", ticket=ticket, operator=operator)
        return ticket

    # ---------------- section 8: app API core (spec §1.3/§3.9) -------
    # The app talks ONLY to the sales panel. Identity (Gmail/username/
    # password) and money live here; configs live on the main panel and
    # are fetched through the bridge at delivery time, then sealed into
    # a one-time, device-bound envelope. An expired/limited customer is
    # never locked out of the app itself (spec §1.3 / feasibility G2):
    # login, profile, usage, plans, wallet, tickets and buying all keep
    # working; only config delivery is withheld, with a clear status.
    def _app_device_cap(self, customer_id, s=None) -> int:
        s = s or self.settings()
        cap = int(s.get("app_device_cap_default") or 0)
        if not cap:
            sub = self.current_subscription(customer_id)
            cap = int((sub or {}).get("device_limit") or 0) or int(
                s["default_device_limit"])
        return max(1, min(cap, int(s.get("app_device_hard_cap") or 10)))

    def _new_connection_code(self, conn, s) -> str:
        length = int(s.get("app_connection_code_length") or 8)
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        for _ in range(50):
            code = "".join(secrets.choice(alphabet)
                           for _ in range(length))
            if not conn.execute(
                    "SELECT 1 FROM app_devices WHERE connection_code=?"
                    " AND revoked_at IS NULL", (code,)).fetchone():
                return code
        return "".join(secrets.choice(alphabet) for _ in range(length + 4))

    def app_device_public(self, row, current_device_id=None) -> dict:
        route = {}
        try:
            route = json.loads(row.get("last_route_json") or "{}")
        except Exception:
            route = {}
        return {"id": row["id"], "platform": row.get("platform") or "",
                "model": row.get("model") or "",
                "app_version": row.get("app_version") or "",
                "connection_code": row.get("connection_code") or "",
                "created_at": row.get("created_at"),
                "last_seen_at": row.get("last_seen_at"),
                "revoked": bool(row.get("revoked_at")),
                "is_current": row["id"] == current_device_id,
                "last_successful_route": route or None}

    def app_devices(self, customer_id, current_device_id=None,
                    include_revoked=False) -> list:
        query = ("SELECT * FROM app_devices WHERE customer_id=?")
        if not include_revoked:
            query += " AND revoked_at IS NULL"
        query += " ORDER BY id"
        with self.store.conn() as c:
            rows = [dict(r) for r in c.execute(query, (customer_id,))]
        return [self.app_device_public(r, current_device_id)
                for r in rows]

    def _app_enroll_device(self, customer_id, device, now=None,
                           replace_device_id=None) -> dict:
        """Enrol (or recognise) one app device under the cap.

        Device identity = client device_id (HMAC-hashed at rest) +
        X25519 public key. Same device_id with a DIFFERENT key is a
        hard refusal (key changed = possible clone); the customer
        removes the old device first. Beyond the cap: 409 with the
        device list, or replace one old device when allowed.
        """
        now = now or int(time.time())
        s = self.settings()
        device = device if isinstance(device, dict) else {}
        device_id = str(device.get("device_id") or "").strip()
        if not device_id:
            raise ShopError("شناسه دستگاه لازم است.", 422)
        pub_b64 = str(device.get("public_key") or "").strip()
        try:
            pub = base64.b64decode(pub_b64, validate=True)
        except Exception:
            pub = b""
        if len(pub) != 32:
            raise ShopError(
                "کلید عمومی دستگاه معتبر نیست؛ اپ را به‌روزرسانی کن.", 422)
        device_hash = self._hash_signal("device", device_id)
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT * FROM app_devices WHERE customer_id=?"
                " AND device_hash=?", (customer_id, device_hash)).fetchone()
            if row and not row["revoked_at"]:
                if not hmac.compare_digest(row["public_key"], pub_b64):
                    raise ShopError(
                        "کلید این دستگاه عوض شده؛ اول دستگاه قبلی را از"
                        " فهرست دستگاه‌ها حذف کن، بعد دوباره وارد شو.",
                        409)
                c.execute(
                    "UPDATE app_devices SET platform=?,model=?,"
                    "app_version=?,last_seen_at=? WHERE id=?",
                    (str(device.get("platform") or "")[:40],
                     str(device.get("model") or "")[:80],
                     str(device.get("app_version") or "")[:40],
                     now, row["id"]))
                return dict(c.execute(
                    "SELECT * FROM app_devices WHERE id=?",
                    (row["id"],)).fetchone())
            active = [dict(r) for r in c.execute(
                "SELECT * FROM app_devices WHERE customer_id=?"
                " AND revoked_at IS NULL ORDER BY id", (customer_id,))]
            cap = self._app_device_cap(customer_id, s)
            if len(active) >= cap:
                if replace_device_id and s.get(
                        "app_device_replace_allowed", True):
                    victim = next(
                        (d for d in active
                         if d["id"] == int(replace_device_id)), None)
                    if victim is None:
                        raise ShopError("دستگاه جایگزین پیدا نشد.", 404)
                    self._app_revoke_device_locked(
                        c, victim["id"], now, "replaced")
                    active = [d for d in active
                              if d["id"] != victim["id"]]
                else:
                    err = ShopError(
                        f"سقف دستگاه ({cap}) پر شده؛ یک دستگاه قدیمی را"
                        " حذف کن تا این گوشی وارد شود.", 409)
                    err.devices = [self.app_device_public(d)
                                   for d in active]
                    err.device_cap = cap
                    raise err
            code = self._new_connection_code(c, s) if s.get(
                "app_connection_code_enabled", True) else ""
            if row:  # previously revoked device re-enrols fresh
                c.execute(
                    "UPDATE app_devices SET public_key=?,platform=?,"
                    "model=?,app_version=?,connection_code=?,"
                    "last_route_json='{}',route_stats_json='{}',"
                    "created_at=?,last_seen_at=?,revoked_at=NULL,"
                    "revoked_reason='' WHERE id=?",
                    (pub_b64, str(device.get("platform") or "")[:40],
                     str(device.get("model") or "")[:80],
                     str(device.get("app_version") or "")[:40],
                     code, now, now, row["id"]))
                device_pk = row["id"]
            else:
                cur = c.execute(
                    "INSERT INTO app_devices(customer_id,device_hash,"
                    "public_key,platform,model,app_version,"
                    "connection_code,created_at,last_seen_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    (customer_id, device_hash, pub_b64,
                     str(device.get("platform") or "")[:40],
                     str(device.get("model") or "")[:80],
                     str(device.get("app_version") or "")[:40],
                     code, now, now))
                device_pk = int(cur.lastrowid)
            return dict(c.execute(
                "SELECT * FROM app_devices WHERE id=?",
                (device_pk,)).fetchone())

    def _app_revoke_device_locked(self, c, device_pk, now, reason):
        c.execute("UPDATE app_devices SET revoked_at=?,revoked_reason=?"
                  " WHERE id=? AND revoked_at IS NULL",
                  (now, reason, device_pk))
        c.execute("UPDATE app_sessions SET revoked_at=?,revoked_reason=?"
                  " WHERE device_id=? AND revoked_at IS NULL",
                  (now, f"device_{reason}", device_pk))
        c.execute("UPDATE app_config_grants SET used_at=?"
                  " WHERE device_id=? AND used_at IS NULL",
                  (now, device_pk))

    def app_remove_device(self, customer_id, device_pk, now=None,
                          operator="") -> dict:
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            row = c.execute(
                "SELECT * FROM app_devices WHERE id=? AND customer_id=?"
                " AND revoked_at IS NULL",
                (device_pk, customer_id)).fetchone()
            if not row:
                raise ShopError("دستگاه پیدا نشد.", 404)
            self._app_revoke_device_locked(c, device_pk, now, "removed")
        cust = self.customer(customer_id)
        self.store.audit(operator or (cust or {}).get("username", "?"),
                         "app.device.remove", f"device={device_pk}")
        return {"removed": True, "device_id": device_pk}

    def app_issue_tokens(self, customer_id, device_pk, now=None,
                         family=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        access = "app_" + secrets.token_urlsafe(32)
        refresh = "appr_" + secrets.token_urlsafe(32)
        access_exp = now + int(s["app_access_token_minutes"]) * 60
        refresh_exp = now + int(s["app_refresh_token_days"]) * 86400
        family = family or secrets.token_hex(16)
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "INSERT INTO app_sessions(customer_id,device_id,family,"
                "access_hash,refresh_hash,access_expires_at,"
                "refresh_expires_at,created_at,last_used_at)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (customer_id, device_pk, family,
                 hashlib.sha256(access.encode()).hexdigest(),
                 hashlib.sha256(refresh.encode()).hexdigest(),
                 access_exp, refresh_exp, now, now))
            session_id = int(cur.lastrowid)
            c.execute("UPDATE app_devices SET last_seen_at=? WHERE id=?",
                      (now, device_pk))
        return {"access_token": access, "refresh_token": refresh,
                "token_type": "Bearer",
                "access_expires_at": access_exp,
                "access_expires_in": access_exp - now,
                "refresh_expires_at": refresh_exp,
                "session_id": session_id, "device_id": device_pk}

    def app_authenticate(self, access_token, now=None) -> dict:
        now = now or int(time.time())
        token = (access_token or "").strip()
        if not token:
            raise ShopError("ورود لازم است.", 401)
        digest = hashlib.sha256(token.encode()).hexdigest()
        with self.store.conn() as c:
            row = c.execute(
                "SELECT s.*, d.connection_code, d.platform AS d_platform,"
                " d.model AS d_model, d.revoked_at AS d_revoked_at"
                " FROM app_sessions s JOIN app_devices d"
                " ON d.id=s.device_id WHERE s.access_hash=?",
                (digest,)).fetchone()
        if not row or row["revoked_at"] or row["d_revoked_at"] \
                or row["access_expires_at"] <= now:
            raise ShopError("نشست اپ تمام شده؛ دوباره وارد شو.", 401)
        cust = self.customer(row["customer_id"])
        if not cust or cust["status"] != "active":
            raise ShopError("حساب تو غیرفعال شده؛ با پشتیبانی تماس بگیر.",
                            403)
        with self.store.lock, self.store.conn() as c:
            c.execute("UPDATE app_sessions SET last_used_at=? WHERE id=?",
                      (now, row["id"]))
            c.execute("UPDATE app_devices SET last_seen_at=? WHERE id=?",
                      (now, row["device_id"]))
        return {"customer": cust, "session": dict(row),
                "device_id": row["device_id"]}

    def app_refresh(self, refresh_token, device_id="", now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        digest = hashlib.sha256(
            (refresh_token or "").strip().encode()).hexdigest()
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT s.*, d.device_hash, d.revoked_at AS d_revoked_at"
                " FROM app_sessions s JOIN app_devices d"
                " ON d.id=s.device_id WHERE s.refresh_hash=?",
                (digest,)).fetchone()
            if not row:
                raise ShopError("توکن تمدید معتبر نیست؛ دوباره وارد شو.",
                                401)
            if row["revoked_at"]:
                # rotated/revoked refresh presented again = reuse
                if row["revoked_reason"] == "rotated" and s.get(
                        "app_refresh_reuse_revokes_all", True):
                    c.execute(
                        "UPDATE app_sessions SET revoked_at=?,"
                        "revoked_reason='refresh_reuse'"
                        " WHERE customer_id=? AND revoked_at IS NULL",
                        (now, row["customer_id"]))
                    # audit AFTER this transaction commits (a second
                    # connection writing inside BEGIN IMMEDIATE would
                    # block on the database lock)
                    reuse_customer = row["customer_id"]
                if 'reuse_customer' in locals():
                    c.commit()
                    self.store.audit("system", "app.refresh_reuse",
                                     f"customer={reuse_customer}")
                raise ShopError(
                    "این نشست باطل شده؛ برای امنیت دوباره وارد شو.", 401)
            if row["d_revoked_at"] or row["refresh_expires_at"] <= now:
                raise ShopError("نشست اپ تمام شده؛ دوباره وارد شو.", 401)
            if device_id and not hmac.compare_digest(
                    row["device_hash"],
                    self._hash_signal("device", device_id)):
                raise ShopError("توکن به دستگاه دیگری بسته است.", 401)
            c.execute("UPDATE app_sessions SET revoked_at=?,"
                      "revoked_reason='rotated' WHERE id=?",
                      (now, row["id"]))
            customer_id, device_pk, family = (
                row["customer_id"], row["device_id"], row["family"])
        return self.app_issue_tokens(customer_id, device_pk, now=now,
                                     family=family)

    def app_logout(self, session_id, now=None, all_devices=False,
                   customer_id=None) -> dict:
        now = now or int(time.time())
        with self.store.lock, self.store.conn() as c:
            if all_devices and customer_id:
                cur = c.execute(
                    "UPDATE app_sessions SET revoked_at=?,"
                    "revoked_reason='logout_all' WHERE customer_id=?"
                    " AND revoked_at IS NULL", (now, customer_id))
                c.execute(
                    "UPDATE app_config_grants SET used_at=?"
                    " WHERE customer_id=? AND used_at IS NULL",
                    (now, customer_id))
            else:
                cur = c.execute(
                    "UPDATE app_sessions SET revoked_at=?,"
                    "revoked_reason='logout' WHERE id=?"
                    " AND revoked_at IS NULL", (now, session_id))
            return {"logged_out": True, "sessions_revoked": cur.rowcount}

    # ---- entitlement: expired != locked (spec §1.3) ------------------
    def app_entitlement(self, customer_id, now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        sub = self.current_subscription(customer_id)
        state = self.subscription_state(sub, now)
        messages = {
            "none": "اشتراکی نداری؛ تست رایگان بگیر یا پلن بخر.",
            "pending_activation": "اشتراکت در حال فعال‌سازی است؛ کمی صبر کن.",
            "active": "اشتراکت فعال است.",
            "grace": "اشتراکت تمام شده ولی در مهلت اضافه‌ای؛ زود تمدید کن.",
            "expired": "اشتراکت منقضی شده؛ برای وصل‌شدن تمدید کن. حسابت و سابقه‌ات سر جایش است.",
            "limited": "حجمت تمام شده؛ افزودن حجم یا تمدید کن. حسابت و سابقه‌ات سر جایش است.",
            "daily_capped": "سقف روزانه‌ات تمام شده؛ فردا خودکار وصل می‌شوی.",
        }
        can_connect = state in ("active", "grace")
        if state == "daily_capped" and not s.get(
                "app_withhold_daily_capped", True):
            can_connect = True
        return {"state": state, "can_connect": can_connect,
                "can_login": True, "can_buy": True,
                "message_fa": messages.get(state, state),
                "is_trial": bool(sub and sub.get("is_trial")),
                "subscription": sub}

    def app_profile(self, customer_id, now=None,
                    live_sync=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        cust = self.customer(customer_id)
        ent = self.app_entitlement(customer_id, now)
        sub = ent["subscription"]
        # live usage from the main panel (source of truth, spec §1.1);
        # failure keeps the cached values and says so honestly.
        live = {"ok": False, "at": None}
        if sub and (s.get("app_profile_live_sync", True)
                    if live_sync is None else live_sync):
            try:
                user = self.worker.client.get_user(sub["main_username"])
                self.worker._track(user, {})
                live = {"ok": True, "at": now,
                        "main_status": user.get("status"),
                        "online": bool(user.get("is_online")
                                       or user.get("online"))}
                sub = self.current_subscription(customer_id)
                ent = self.app_entitlement(customer_id, now)
            except Exception as e:
                live = {"ok": False, "at": now, "error": str(e)[:200]}
        remaining_seconds = None
        if sub and sub.get("expires_at"):
            remaining_seconds = max(sub["expires_at"] - now, 0)
        return {
            "customer": {"id": cust["id"], "email": cust["email"],
                         "username": cust["username"],
                         "email_verified": bool(cust["email_verified"]),
                         "created_at": cust["created_at"]},
            "entitlement": {k: ent[k] for k in
                            ("state", "can_connect", "can_login",
                             "can_buy", "message_fa", "is_trial")},
            "subscription": None if not sub else {
                "state": ent["state"],
                "plan_id": sub.get("plan_id"),
                "volume_bytes": sub.get("volume_bytes"),
                "used_bytes": sub.get("used_bytes") or 0,
                "remaining_bytes": None
                if sub.get("volume_bytes") is None else max(
                    sub["volume_bytes"] - (sub.get("used_bytes") or 0), 0),
                "daily_cap_bytes": sub.get("daily_cap_bytes") or 0,
                "device_limit": self._app_device_cap(customer_id, s),
                "starts_at": sub.get("starts_at"),
                "expires_at": sub.get("expires_at"),
                "remaining_seconds": remaining_seconds,
                "remaining_days": None if remaining_seconds is None
                else remaining_seconds // 86400,
                "remaining_hours": None if remaining_seconds is None
                else (remaining_seconds % 86400) // 3600,
                "online": bool(sub.get("online")),
                "is_trial": bool(sub.get("is_trial")),
                "grace_until": sub.get("grace_until")},
            "wallet": self.wallet_info(customer_id),
            "trial": self.trial_status(customer_id, now),
            "live_sync": live,
            "config_revision": cust.get("app_config_revision") or 1,
            "config_poll_seconds": int(s.get("app_config_poll_seconds")
                                       or 300)}

    # ---- config parsing / server list --------------------------------
    @staticmethod
    def _safe_config_name(name: str, fallback: str) -> str:
        """Entry name/label must NEVER carry config or key material.

        Some links put the whole credential document in the URL
        fragment (veilway://doc#v1.<signed doc incl. private_key>),
        and the fragment is where share links normally carry the
        display name — copying it verbatim leaked the signed doc
        into the entry name, which the server-list metadata exposes
        OUTSIDE the encrypted envelope. Anything that looks like a
        document/token/key (or is simply too long to be a title)
        falls back to the generic protocol label. The config itself
        stays only in the encrypted, device-bound envelope.
        """
        name = (name or "").strip()
        if not name or len(name) > 100:
            return fallback
        lowered = name.lower()
        if any(marker in lowered for marker in (
                "private_key", "privatekey", "password", "secret=",
                "://", "[interface]", "{", "}", "\n", "\r", "\t")) \
                or lowered.startswith("v1."):
            return fallback
        # A long unbroken token run (base64/hex/JWT/signed-doc
        # segment) is key material, not a title — even embedded in
        # an otherwise innocent-looking name.
        if re.search(r"[A-Za-z0-9+/=_.\-]{40,}", name):
            return fallback
        if any(ord(ch) < 32 for ch in name):
            return fallback
        return name

    def _parse_config_link(self, link: str, *, name_override: str = "",
                           protocol_override: str = "",
                           discriminator: str = "",
                           filename: str = "",
                           kind_override: str = "",
                           fields: list | None = None,
                           files: list | None = None) -> dict | None:
        link = (link or "").strip()
        if not link:
            return None
        name, host, port, scheme = "", "", None, ""
        if "\n" in link or link.startswith("[Interface]"):
            if "[Interface]" in link:
                # AmneziaWG .conf carries obfuscation params a plain
                # WireGuard profile never has (Jc/Jmin/…/I1-I5,
                # HeaderProtectionKey) — label it honestly; the app
                # LinkParser reads the same text either way.
                scheme = "amneziawg" if re.search(
                    r"(?im)^\s*(Jc|Jmin|Jmax|S1|S2|S3|S4|H1|H2|H3|H4|"
                    r"I1|I2|I3|I4|I5|HeaderProtectionKey)\s*=", link) \
                    else "wireguard"
            else:
                scheme = "openvpn"
            match = re.search(
                r"(?im)^\s*Endpoint\s*=\s*(?:\[([^\]]+)\]|([^:\s]+))"
                r":(\d+)", link) \
                or re.search(r"(?m)^\s*remote\s+(\S+)\s+(\d+)", link)
            if match:
                groups = [g for g in match.groups() if g is not None]
                host, port = groups[0], int(groups[1])
            name = {"wireguard": "WireGuard", "amneziawg": "AmneziaWG",
                    "openvpn": "OpenVPN"}[scheme]
        else:
            parsed = urllib.parse.urlparse(link)
            scheme = (parsed.scheme or "").lower()
            name = urllib.parse.unquote(parsed.fragment or "")
            host = parsed.hostname or ""
            try:
                port = parsed.port
            except ValueError:
                port = None
            query = urllib.parse.parse_qs(parsed.query)
            if scheme == "tg":
                # tg://proxy?server=&port=&secret= (MTProto) and
                # tg://webproxy?... (telegram web proxy): the secret
                # stays ONLY inside the encrypted envelope.
                host = (query.get("server") or [""])[0]
                try:
                    port = int((query.get("port") or [443])[0])
                except ValueError:
                    port = 443
            elif scheme == "vmess":
                try:
                    raw = link.split("://", 1)[1].split("#")[0]
                    raw += "=" * (-len(raw) % 4)
                    data = json.loads(base64.b64decode(raw))
                    host = str(data.get("add") or "")
                    port = int(data.get("port") or 0) or None
                    name = name or str(data.get("ps") or "")
                except Exception:
                    pass
        if protocol_override:
            scheme = protocol_override
        if name_override:
            name = name_override
        # Veilway/Mieru/OpenVPN run in-app (bundled sidecar engines):
        # kind="config" with a real connect button. IKEv2/MASQUE stay
        # kind="copy" (system profile / external client).
        kind = kind_override or (
            "mtproto" if link.startswith("tg://proxy") else
            "telegram_webproxy" if link.startswith("tg://webproxy") else
            "copy" if scheme in () else
            "config")
        # An unknown scheme is attacker/panel-controlled text too —
        # only a plain scheme-shaped token may become protocol/label.
        safe_scheme = scheme if re.fullmatch(
            r"[a-z][a-z0-9+.\-]{0,31}", scheme or "") else ""
        info = APP_PROTOCOLS.get(scheme) or {
            "protocol": safe_scheme or "unknown",
            "label": safe_scheme or "نامشخص",
            "engine": "unknown", "mobile_feasible": False,
            "windows_only": False, "platforms": ["windows"],
            "reason_fa": "این روش در نسخه فعلی اپ شناخته‌شده نیست؛ اپ را به‌روزرسانی کن."}
        if kind == "telegram_webproxy":
            info = {**info, "protocol": "telegram_webproxy",
                    "label": "وب‌پروکسی تلگرام", "engine": "telegram",
                    "mobile_feasible": True,
                    "platforms": ["android", "ios", "windows"]}
        # scheme included: one web-proxy inbound delivers BOTH an
        # http:// and a socks5:// link with identical protocol/host/
        # port/name — without the scheme their ids collided and the
        # delivery map silently dropped one (live proof, section 8).
        # discriminator (core/inbound of a FILE/FIELDS section) keeps
        # two same-host inbounds distinct without changing the ids of
        # plain link entries (learning/auto history stays valid).
        safe_name = self._safe_config_name(name, info["label"])
        id_material = (f"{scheme}|{info['protocol']}|{host}|{port}|"
                       f"{safe_name}")
        if safe_name != (name or "").strip():
            # Name was replaced (e.g. veilway signed doc in the
            # fragment): keep distinct documents distinct via a
            # one-way hash of the config — never the config itself.
            id_material += "|" + hashlib.sha256(
                link.encode()).hexdigest()[:16]
        if discriminator:
            id_material += f"|{discriminator}"
        config_id = hashlib.sha256(id_material.encode()).hexdigest()[:16]
        safe_filename = self._safe_config_name(
            os.path.basename((filename or "").strip()), "")
        entry = {"config_id": config_id, "kind": kind,
                 "protocol": info["protocol"], "label": info["label"],
                 "engine": info["engine"],
                 "mobile_feasible": info["mobile_feasible"],
                 "windows_only": info["windows_only"],
                 "platforms": info["platforms"],
                 "reason_fa": info.get("reason_fa", ""),
                 "name": safe_name, "host": host,
                 "port": port, "config": link,
                 "filename": safe_filename}
        # Complete FIELDS/FILE material (IKEv2 CA, MASQUE JSON, ...)
        # rides ONLY inside the encrypted envelope payload — the
        # metadata server list strips these keys (see
        # _app_server_entries / app_config_delivery).
        if fields:
            entry["fields"] = fields
        if files:
            entry["files"] = files
        return entry

    def _app_delivery_entries(self, sections) -> tuple[list, list]:
        """Main-panel FILE/FIELDS sections -> app envelope entries.

        WG/AWG: the .conf profile text itself (kind=config; the app
        LinkParser parses [Interface]/[Peer] incl. AWG params).
        OpenConnect: credential fields folded into the
        ``openconnect://user:pass@host:port`` link LinkParser parses
        (kind=config). OpenVPN: the .ovpn profile with credentials
        embedded inline (kind=config — bundled in-app OpenVPN
        engine). IKEv2/MASQUE/
        SoftEther: complete fields + files, kind=copy. Anything malformed
        is skipped with a note, never fabricated.
        """
        entries: list = []
        notes: list = []
        for section in sections or []:
            if not isinstance(section, dict):
                continue
            protocol = str(section.get("protocol") or "").lower()
            title = str(section.get("title") or "").strip()
            discriminator = "/".join(str(x) for x in (
                section.get("core_id") or "",
                section.get("inbound_tag") or "") if x)
            artifacts = [a for a in (section.get("artifacts") or [])
                         if isinstance(a, dict)]
            fields: dict = {}
            for artifact in artifacts:
                for field in artifact.get("fields") or []:
                    if isinstance(field, dict) and field.get("key"):
                        fields.setdefault(str(field["key"]).lower(),
                                          str(field.get("value") or ""))
            files = [a for a in artifacts
                     if str(a.get("kind") or "").lower() == "file"
                     and str(a.get("content") or "").strip()]
            if protocol in ("wireguard", "amneziawg"):
                profile = next(
                    (a for a in files
                     if "[Interface]" in str(a.get("content") or "")),
                    None)
                if profile is None:
                    notes.append(f"{title or protocol}: no .conf profile")
                    continue
                entry = self._parse_config_link(
                    str(profile["content"]), name_override=title,
                    protocol_override=protocol,
                    discriminator=discriminator,
                    filename=str(profile.get("filename") or ""))
            elif protocol == "openconnect":
                server = (fields.get("server") or fields.get("host")
                          or "").strip()
                username = (fields.get("username") or "").strip()
                password = fields.get("password") or ""
                host, port = server, 443
                match = re.match(r"^(?:\[([^\]]+)\]|([^:]+))(?::(\d+))?$",
                                 server)
                if match:
                    host = match.group(1) or match.group(2) or ""
                    port = int(match.group(3) or 443)
                if not host or not username or not password:
                    notes.append(
                        f"{title or protocol}: incomplete credentials")
                    continue
                host_part = f"[{host}]" if ":" in host else host
                link = "openconnect://{}:{}@{}:{}".format(
                    urllib.parse.quote(username, safe=""),
                    urllib.parse.quote(password, safe=""),
                    host_part, port)
                oc_params = {"sni": fields.get("sni") or "zagros-openconnect",
                             "insecure": fields.get("insecure") or "1"}
                if fields.get("auth_group"):
                    oc_params["auth_group"] = fields["auth_group"]
                link += "?" + urllib.parse.urlencode(oc_params)
                if title:
                    link += "#" + urllib.parse.quote(title, safe="")
                entry = self._parse_config_link(
                    link, name_override=title,
                    discriminator=discriminator)
            elif protocol in ("ovpn", "openvpn"):
                profile = next(
                    (a for a in files
                     if "remote " in str(a.get("content") or "")),
                    files[0] if files else None)
                if profile is None:
                    notes.append(f"{title or protocol}: no .ovpn profile")
                    continue
                text = str(profile["content"]).strip()
                username = re.sub(r"[\r\n]+", "",
                                  fields.get("username") or "")
                password = re.sub(r"[\r\n]+", "",
                                  fields.get("password") or "")
                if username and password:
                    # Inline credentials: the copied profile imports
                    # ready-to-connect in an external OpenVPN app
                    # instead of prompting for a password the customer
                    # was never shown. Same trust boundary as the WG
                    # private key — envelope-encrypted, device-bound.
                    block = ("<auth-user-pass>\n"
                             f"{username}\n{password}\n"
                             "</auth-user-pass>")
                    if re.search(r"(?m)^\s*auth-user-pass\s*$", text):
                        text = re.sub(r"(?m)^\s*auth-user-pass\s*$",
                                      block, text, count=1)
                    else:
                        text = text + "\n" + block
                entry = self._parse_config_link(
                    text, name_override=title,
                    protocol_override="openvpn",
                    discriminator=discriminator,
                    filename=str(profile.get("filename") or ""))
            elif protocol in ("ikev2", "masque", "softether", "l2tp",
                              "l2tp_raw", "sstp", "etherip"):
                # FIELDS/FILE-only protocols: complete material in
                # the envelope as kind=copy (no in-app engine — the
                # app must offer copy/import, never a dead connect
                # button). config = a self-describing link/text
                # carrying every field; fields[]/files[] carry the
                # structured originals (IKEv2 CA PEM, MASQUE JSON).
                field_list = []
                for artifact in artifacts:
                    for field in artifact.get("fields") or []:
                        if isinstance(field, dict) and field.get("key"):
                            field_list.append({
                                "key": str(field["key"]),
                                "label": str(field.get("label")
                                             or field["key"]),
                                "value": str(field.get("value") or ""),
                                "secret": bool(field.get("secret"))})
                file_list = [{
                    "filename": self._safe_config_name(
                        os.path.basename(
                            str(a.get("filename") or "").strip()),
                        f"{protocol}.txt"),
                    "mime": str(a.get("mime") or "text/plain"),
                    "content": str(a.get("content") or ""),
                } for a in files]
                server = (fields.get("server") or fields.get("host")
                          or "").strip()
                username = (fields.get("username") or "").strip()
                password = fields.get("password") or ""
                raw_port = str(fields.get("port") or "").strip()
                port_match = re.search(r"(\d{1,5})", raw_port)
                port = int(port_match.group(1)) if port_match else (
                    500 if protocol == "ikev2" else 443)
                if not server or not username or not password:
                    notes.append(
                        f"{title or protocol}: incomplete credentials")
                    continue
                host_part = f"[{server}]" if ":" in server else server
                params = {}
                for key in ("authentication", "type", "transport",
                            "security", "sni", "alpn", "path",
                            "masque_mode", "masque_address",
                            "masque_mtu", "allow_insecure",
                            "pinned_peer_cert_sha256", "hub",
                            "ipsec_psk"):
                    if fields.get(key):
                        params[key] = fields[key]
                if protocol == "ikev2":
                    params.setdefault("nat_port", "4500")
                    params.setdefault("auth", "EAP-MSCHAPv2")
                    ca = next((f for f in file_list
                               if "BEGIN CERTIFICATE" in f["content"]),
                              None)
                    if ca:
                        params["ca_file"] = ca["filename"]
                query = urllib.parse.urlencode(params)
                scheme = {"l2tp_raw": "l2tp"}.get(protocol, protocol)
                link = "{}://{}:{}@{}:{}{}{}".format(
                    scheme,
                    urllib.parse.quote(username, safe=""),
                    urllib.parse.quote(password, safe=""),
                    host_part, port,
                    ("?" + query) if query else "",
                    ("#" + urllib.parse.quote(title, safe=""))
                    if title else "")
                if protocol == "masque" and file_list:
                    # The Xray JSON is the importable artifact; it
                    # becomes config itself (link params above are
                    # all inside it + fields[]).
                    config_text = file_list[0]["content"]
                    entry = self._parse_config_link(
                        link, name_override=title,
                        protocol_override="masque",
                        discriminator=discriminator,
                        kind_override="config",
                        filename=file_list[0]["filename"],
                        fields=field_list, files=file_list)
                    if entry:
                        entry["config"] = config_text
                        entry["link"] = link
                else:
                    entry = self._parse_config_link(
                        link, name_override=title,
                        protocol_override=protocol,
                        discriminator=discriminator,
                        kind_override=("config" if protocol in ("ikev2", "masque") else "copy"),
                        fields=field_list, files=file_list)
                    if entry and file_list:
                        entry["filename"] = file_list[0]["filename"]
            else:
                continue
            if entry:
                entries.append(entry)
        return entries, notes

    def _fetch_app_delivery_entries(self, username: str) -> tuple[list, list]:
        """Best-effort FILE/FIELDS fetch: an older main panel without
        the app-delivery route (or a transient failure) must not break
        delivery of the link configs that already work — the gap is
        reported in notes instead of silently pretending completeness.
        """
        try:
            data = self.worker.client.app_delivery(username)
        except Exception as e:  # noqa: BLE001 — links still deliver
            return [], [f"app-delivery unavailable: {str(e)[:160]}"]
        entries, notes = self._app_delivery_entries(
            data.get("sections") if isinstance(data, dict) else [])
        if isinstance(data, dict):
            notes = [str(n) for n in (data.get("notes") or [])] + notes
        return entries, notes

    def app_fetch_configs(self, customer_id, now=None) -> dict:
        """Fetch the customer's configs from the main panel (bridge).

        Raises ShopError with the entitlement status when withheld —
        expired/limited customers get NO config and NO proxy secret.
        """
        now = now or int(time.time())
        s = self.settings()
        ent = self.app_entitlement(customer_id, now)
        if not ent["can_connect"]:
            err = ShopError(ent["message_fa"], 403)
            err.entitlement = {k: ent[k] for k in
                               ("state", "can_connect", "can_login",
                                "can_buy", "message_fa", "is_trial")}
            raise err
        sub = ent["subscription"]
        try:
            user = self.worker.client.get_user(sub["main_username"])
        except MainPanelError as e:
            raise ShopError(
                "پنل اصلی در دسترس نیست؛ کمی بعد دوباره تلاش کن. "
                "اتصال فعلی‌ات دست نمی‌خورد.", 502) from e
        self.worker._track(user, {})
        main_status = str(user.get("status") or "").lower()
        if main_status in ("disabled", "expired", "limited"):
            err = ShopError(
                "اشتراکت در پنل اصلی فعال نیست؛ تمدید کن تا کانفیگ‌ها"
                " برگردند.", 403)
            err.entitlement = {**{k: ent[k] for k in
                                  ("state", "can_login", "can_buy",
                                   "is_trial")},
                               "can_connect": False,
                               "message_fa": str(err)}
            raise err
        entries = []
        for link in user.get("links") or []:
            entry = self._parse_config_link(link)
            if not entry:
                continue
            if entry["kind"] == "mtproto" and not s.get(
                    "app_mtproto_enabled", True):
                continue
            if entry["kind"] == "telegram_webproxy" and not s.get(
                    "app_webproxy_enabled", True):
                continue
            if entry["windows_only"] and not s.get(
                    "app_windows_protocols_visible", True):
                continue
            entries.append(entry)
        # FILE/FIELDS protocols (WG/AWG/OpenConnect/OpenVPN) never ride
        # links[] — fold in the main panel's app-delivery sections so
        # they finally reach the envelope (audit finding 7). Deduped
        # against link entries by id and by exact config text.
        delivery_entries, delivery_notes = \
            self._fetch_app_delivery_entries(sub["main_username"])
        seen_ids = {e["config_id"] for e in entries}
        seen_configs = {e["config"] for e in entries}
        for entry in delivery_entries:
            if entry["config_id"] in seen_ids \
                    or entry["config"] in seen_configs:
                continue
            if entry["windows_only"] and not s.get(
                    "app_windows_protocols_visible", True):
                continue
            seen_ids.add(entry["config_id"])
            seen_configs.add(entry["config"])
            entries.append(entry)
        cust = self.customer(customer_id)
        revision = hashlib.sha256(json.dumps(
            {"links": sorted(e["config"] for e in entries),
             "rev": cust.get("app_config_revision") or 1,
             "state": ent["state"]}, ensure_ascii=False).encode()
        ).hexdigest()[:24]
        plan = self.plan(sub["plan_id"]) if sub.get("plan_id") else None
        return {"entries": entries, "revision": revision,
                "delivery_notes": delivery_notes,
                "entitlement": ent, "main_user": {
                    "status": user.get("status"),
                    "used_traffic": user.get("used_traffic"),
                    "data_limit": user.get("data_limit"),
                    "expire": user.get("expire"),
                    "online": bool(user.get("is_online")
                                   or user.get("online"))},
                "plan_name": plan["name"] if plan else
                ("تست رایگان" if sub.get("is_trial") else "")}

    _ping_cache: dict = {}

    def _server_ping_ms(self, host, port, s) -> int | None:
        if not host or not port or not s.get(
                "app_server_ping_enabled", True):
            return None
        cache_seconds = int(s.get("app_server_ping_cache_seconds") or 0)
        key = (host, int(port))
        cached = self._ping_cache.get(key)
        if cached and cache_seconds and \
                time.time() - cached[0] < cache_seconds:
            return cached[1]
        import socket as _socket
        started = time.time()
        try:
            with _socket.create_connection(
                    (host, int(port)),
                    timeout=int(s["app_server_ping_timeout_ms"]) / 1000):
                ping = int((time.time() - started) * 1000)
        except Exception:
            ping = None
        self._ping_cache[key] = (time.time(), ping)
        return ping

    def app_servers(self, customer_id, device_pk=None, now=None) -> dict:
        """Server list metadata (NO secrets): ping/load/plan/code/auto."""
        now = now or int(time.time())
        s = self.settings()
        ent = self.app_entitlement(customer_id, now)
        base = {"entitlement": {k: ent[k] for k in
                                ("state", "can_connect", "can_login",
                                 "can_buy", "message_fa", "is_trial")},
                "servers": [], "auto_config_id": None,
                "learning": {"enabled": bool(s.get(
                    "app_learning_auto_enabled", True)),
                    "last_successful_route": None}}
        device = None
        if device_pk:
            with self.store.conn() as c:
                row = c.execute(
                    "SELECT * FROM app_devices WHERE id=? AND"
                    " customer_id=?", (device_pk, customer_id)).fetchone()
            device = dict(row) if row else None
        if device:
            try:
                route = json.loads(device.get("last_route_json") or "{}")
            except Exception:
                route = {}
            base["learning"]["last_successful_route"] = route or None
            base["connection_code"] = device.get("connection_code") or ""
        if not ent["can_connect"]:
            if not s.get("app_expired_show_servers"):
                return base
            try:
                fetched = self._app_servers_metadata_only(
                    customer_id, ent, s)
            except Exception:
                return base
            base["servers"] = fetched
            return base
        fetched = self.app_fetch_configs(customer_id, now)
        base["revision"] = fetched["revision"]
        base["servers"] = self._app_server_entries(
            fetched, device, s, available=True)
        auto = self._app_auto_config_id(base["servers"], device, s)
        base["auto_config_id"] = auto
        for entry in base["servers"]:
            entry["is_auto_recommended"] = entry["config_id"] == auto
        return base

    def _app_servers_metadata_only(self, customer_id, ent, s):
        # expired + operator opted to show greyed servers: metadata from
        # the main panel, credentials stripped before anything leaves.
        sub = ent["subscription"]
        if not sub:
            return []
        user = self.worker.client.get_user(sub["main_username"])
        entries = []
        for link in user.get("links") or []:
            entry = self._parse_config_link(link)
            if entry:
                entries.append(entry)
        # Same FILE/FIELDS sections as the live path — metadata only
        # leaves (_app_server_entries strips config), so an expired
        # customer sees WG/OpenConnect/OpenVPN greyed too, honestly.
        delivery_entries, _notes = self._fetch_app_delivery_entries(
            sub["main_username"])
        seen_ids = {e["config_id"] for e in entries}
        for entry in delivery_entries:
            if entry["config_id"] not in seen_ids:
                seen_ids.add(entry["config_id"])
                entries.append(entry)
        fetched = {"entries": entries, "plan_name": "",
                   "main_user": {"online": False}}
        return self._app_server_entries(fetched, None, s,
                                        available=False)

    def _app_server_entries(self, fetched, device, s, available):
        sub_service = None
        online_users = users_count = None
        conn = self.store.connection() or {}
        try:
            services = json.loads(conn.get("services_json") or "[]")
        except Exception:
            services = []
        if services:
            users_count = sum(int(x.get("users_count") or 0)
                              for x in services if isinstance(x, dict))
        with self.store.conn() as c:
            online_users = c.execute(
                "SELECT COUNT(*) n FROM tracked_users WHERE online=1"
            ).fetchone()["n"]
        load_percent = None
        if users_count:
            load_percent = min(100, round(
                100 * (online_users or 0) / max(users_count, 1)))
        code = (device or {}).get("connection_code") or ""
        out = []
        for idx, entry in enumerate(fetched["entries"], 1):
            out.append({
                "config_id": entry["config_id"], "kind": entry["kind"],
                "protocol": entry["protocol"], "label": entry["label"],
                "engine": entry["engine"],
                # metadata leaves WITHOUT the envelope — re-sanitize
                # here too so no future entry constructor can leak
                # config/key material through the display name.
                "name": self._safe_config_name(entry["name"],
                                               entry["label"]),
                "host": entry["host"], "port": entry["port"],
                "mobile_feasible": entry["mobile_feasible"],
                "windows_only": entry["windows_only"],
                "platforms": entry["platforms"],
                "reason_fa": entry["reason_fa"],
                # kind="copy" (IKEv2/MASQUE) is delivered for
                # copy/import — never "available" to connect in-app,
                # and auto-pick already only chooses config.
                "available": bool(available
                                  and entry["mobile_feasible"]
                                  and entry["kind"] != "copy"),
                "filename": entry.get("filename") or "",
                "ping_ms": self._server_ping_ms(
                    entry["host"], entry["port"], s) if available
                else None,
                "ping_source": "sales_panel",
                "load": {"online_users": online_users,
                         "users_count": users_count,
                         "load_percent": load_percent},
                "plan_name": fetched.get("plan_name") or "",
                "connection_code": f"{code}-{idx:02d}" if code
                and s.get("app_connection_code_enabled", True) else "",
                "is_auto_recommended": False})
        return out

    def _app_auto_config_id(self, servers, device, s):
        mobile = [x for x in servers if x["mobile_feasible"]
                  and x["kind"] == "config"]
        if not mobile:
            return None
        if s.get("app_learning_auto_enabled", True) and device:
            try:
                route = json.loads(device.get("last_route_json") or "{}")
            except Exception:
                route = {}
            last = route.get("config_id")
            if last and any(x["config_id"] == last for x in mobile):
                return last
        return min(mobile, key=lambda x: (
            x["ping_ms"] is None, x["ping_ms"] or 10 ** 9))["config_id"]

    def app_config_grant(self, customer_id, device_pk, session_id,
                         now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        fetched = self.app_fetch_configs(customer_id, now)  # entitlement
        grant = "grant_" + secrets.token_urlsafe(32)
        expires = now + int(s["app_config_grant_seconds"])
        with self.store.lock, self.store.conn() as c:
            c.execute(
                "INSERT INTO app_config_grants(customer_id,device_id,"
                "session_id,grant_hash,revision,created_at,expires_at)"
                " VALUES(?,?,?,?,?,?,?)",
                (customer_id, device_pk, session_id,
                 hashlib.sha256(grant.encode()).hexdigest(),
                 fetched["revision"], now, expires))
        return {"grant": grant, "expires_at": expires,
                "expires_in": expires - now,
                "revision": fetched["revision"]}

    def app_config_delivery(self, customer_id, device_pk, grant,
                            now=None) -> dict:
        """Redeem a one-time grant -> device-bound encrypted envelope."""
        now = now or int(time.time())
        s = self.settings()
        digest = hashlib.sha256((grant or "").strip().encode()).hexdigest()
        with self.store.lock, self.store.conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT * FROM app_config_grants WHERE grant_hash=?",
                (digest,)).fetchone()
            if not row or row["customer_id"] != customer_id \
                    or row["device_id"] != device_pk:
                raise ShopError("بلیت تحویل کانفیگ معتبر نیست.", 403)
            if row["used_at"]:
                raise ShopError(
                    "این بلیت قبلاً استفاده شده؛ بلیت تازه بگیر.", 409)
            if row["expires_at"] <= now:
                raise ShopError("بلیت تحویل کانفیگ منقضی شده؛ تازه بگیر.",
                                410)
            cur = c.execute(
                "UPDATE app_config_grants SET used_at=? WHERE id=?"
                " AND used_at IS NULL", (now, row["id"]))
            if not cur.rowcount:
                raise ShopError("این بلیت قبلاً استفاده شده.", 409)
            grant_id = row["id"]
            device = dict(c.execute(
                "SELECT * FROM app_devices WHERE id=?",
                (device_pk,)).fetchone())
        fetched = self.app_fetch_configs(customer_id, now)
        servers = self._app_server_entries(fetched, device, s,
                                           available=True)
        auto = self._app_auto_config_id(servers, device, s)
        by_id = {e["config_id"]: e for e in fetched["entries"]}
        payload_servers = []
        for meta in servers:
            entry = by_id[meta["config_id"]]
            item = {**meta, "config": entry["config"],
                    "is_auto_recommended": meta["config_id"] == auto}
            for extra_key in ("fields", "files", "link"):
                if entry.get(extra_key):
                    item[extra_key] = entry[extra_key]
            payload_servers.append(item)
        cust = self.customer(customer_id)
        payload = {
            "api_version": APP_API_VERSION,
            "username": cust["username"],
            "revision": fetched["revision"],
            "issued_at": now,
            "cache_until": now + int(s["app_config_cache_seconds"]),
            "entitlement": {k: fetched["entitlement"][k] for k in
                            ("state", "can_connect", "message_fa",
                             "is_trial")},
            "plan_name": fetched["plan_name"],
            "auto_config_id": auto,
            "connection_code": device.get("connection_code") or "",
            "servers": payload_servers,
            "mtproto": [x for x in payload_servers
                        if x["kind"] == "mtproto"],
            "telegram_webproxy": [x for x in payload_servers
                                  if x["kind"] == "telegram_webproxy"],
        }
        aad = f"{customer_id}:{device_pk}:{grant_id}:" \
              f"{fetched['revision']}".encode()
        envelope = encrypt_app_envelope(
            base64.b64decode(device["public_key"]),
            json.dumps(payload, ensure_ascii=False).encode(), aad)
        self.store.audit(cust["username"], "app.config.delivered",
                         f"device={device_pk} servers="
                         f"{len(payload_servers)} rev="
                         f"{fetched['revision'][:8]}")
        return {"envelope": envelope, "revision": fetched["revision"],
                "issued_at": now,
                "cache_until": payload["cache_until"],
                "server_count": len(payload_servers)}

    def app_report_route(self, customer_id, device_pk, config_id,
                         success, latency_ms=None, network="",
                         now=None) -> dict:
        """Learning auto mode: remember the last successful route."""
        now = now or int(time.time())
        s = self.settings()
        if not s.get("app_learning_auto_enabled", True):
            return {"recorded": False, "reason": "learning_disabled"}
        with self.store.lock, self.store.conn() as c:
            row = c.execute(
                "SELECT * FROM app_devices WHERE id=? AND customer_id=?",
                (device_pk, customer_id)).fetchone()
            if not row:
                raise ShopError("دستگاه پیدا نشد.", 404)
            try:
                stats = json.loads(row["route_stats_json"] or "{}")
            except Exception:
                stats = {}
            stat = stats.get(config_id) or {"ok": 0, "fail": 0}
            stat["ok" if success else "fail"] += 1
            stat["last_latency_ms"] = latency_ms
            stat["last_at"] = now
            stats[config_id] = stat
            route_json = row["last_route_json"]
            if success:
                route_json = json.dumps({
                    "config_id": config_id, "latency_ms": latency_ms,
                    "network": str(network or "")[:40], "at": now},
                    ensure_ascii=False)
            c.execute("UPDATE app_devices SET last_route_json=?,"
                      "route_stats_json=?,last_seen_at=? WHERE id=?",
                      (route_json, json.dumps(stats, ensure_ascii=False),
                       now, device_pk))
        return {"recorded": True, "success": bool(success),
                "config_id": config_id}

    def app_resolve_connection_code(self, customer_id, code,
                                    now=None) -> dict:
        """Short connection code -> own route metadata (no secret)."""
        code = (code or "").strip().upper()
        if not code:
            raise ShopError("کد اتصال را وارد کن.", 422)
        device_code, _, suffix = code.rpartition("-")
        with self.store.conn() as c:
            row = c.execute(
                "SELECT * FROM app_devices WHERE customer_id=?"
                " AND connection_code=? AND revoked_at IS NULL",
                (customer_id, device_code or code)).fetchone()
        if not row:
            raise ShopError(
                "این کد اتصال برای حساب تو نیست یا باطل شده؛ حالت"
                " خودکار را روشن کن.", 404)
        result = {"connection_code": code,
                  "device": self.app_device_public(dict(row)),
                  "fallback": "auto"}
        if suffix.isdigit():
            servers = self.app_servers(customer_id, row["id"], now)
            idx = int(suffix) - 1
            if 0 <= idx < len(servers["servers"]):
                result["server"] = servers["servers"][idx]
            else:
                result["server"] = None
                result["message_fa"] = (
                    "این سرور دیگر در فهرستت نیست؛ حالت خودکار بهترین"
                    " مسیر را انتخاب می‌کند.")
        return result

    def app_admin_stats(self) -> dict:
        now = int(time.time())
        with self.store.conn() as c:
            devices = [dict(r) for r in c.execute(
                "SELECT d.*, cu.username FROM app_devices d"
                " JOIN customers cu ON cu.id=d.customer_id"
                " WHERE d.revoked_at IS NULL ORDER BY d.last_seen_at DESC"
                " LIMIT 100")]
            counts = {
                "devices": c.execute(
                    "SELECT COUNT(*) n FROM app_devices"
                    " WHERE revoked_at IS NULL").fetchone()["n"],
                "sessions": c.execute(
                    "SELECT COUNT(*) n FROM app_sessions"
                    " WHERE revoked_at IS NULL AND access_expires_at>?"
                    , (now,)).fetchone()["n"],
                "grants_today": c.execute(
                    "SELECT COUNT(*) n FROM app_config_grants"
                    " WHERE created_at>?", (now - 86400,)).fetchone()["n"],
                "deliveries_today": c.execute(
                    "SELECT COUNT(*) n FROM app_config_grants"
                    " WHERE used_at>?", (now - 86400,)).fetchone()["n"],
            }
        return {"counts": counts,
                "devices": [{**self.app_device_public(d),
                             "username": d["username"],
                             "customer_id": d["customer_id"]}
                            for d in devices]}


    # ---------------- section 9: reports / backup / privacy ----------
    # Financial reports (spec §6): every number is computed from the
    # order/refund/commission/trial records + the append-only wallet
    # ledger, and the report carries its own reconciliation block so
    # the operator (and the proof) can check it against the ledger.
    # Definitions (also shown on the report page): gross sales =
    # approved non-wallet-charge orders, amount actually payable after
    # discounts (card remainder + wallet share); wallet charges are
    # cash-in, not sales (configurable), so one Toman is never counted
    # twice; net = gross - refunds in range (configurable).

    def _report_tz(self, s=None):
        s = s or self.settings()
        try:
            return ZoneInfo(s["timezone"])
        except Exception:
            return ZoneInfo("Asia/Tehran")

    def report_range(self, preset="", start="", end="", now=None):
        """Resolve preset/custom dates to (start_ts, end_ts) in the
        operator timezone. Dates are Gregorian YYYY-MM-DD (the page
        shows the Jalali twin); end date is inclusive."""
        now = now or int(time.time())
        s = self.settings()
        tz = self._report_tz(s)
        today = _dt.datetime.fromtimestamp(now, tz).date()
        if start or end:
            try:
                d1 = _dt.date.fromisoformat(start) if start else today
                d2 = _dt.date.fromisoformat(end) if end else today
            except ValueError:
                raise ShopError("تاریخ گزارش را درست وارد کن (YYYY-MM-DD).")
            if d2 < d1:
                raise ShopError("تاریخ پایان گزارش قبل از شروع است.")
        else:
            days = {"today": 1, "7d": 7, "30d": 30, "90d": 90,
                    "365d": 365}.get(preset or "",
                                     int(s["report_default_range_days"]))
            d2 = today
            d1 = today - _dt.timedelta(days=days - 1)
        span = (d2 - d1).days + 1
        if span > int(s["report_max_range_days"]):
            raise ShopError(
                f"بازه گزارش حداکثر {s['report_max_range_days']} روز است"
                " (از تنظیمات قابل تغییر است).")
        start_ts = int(_dt.datetime(d1.year, d1.month, d1.day,
                                    tzinfo=tz).timestamp())
        end_ts = int(_dt.datetime(d2.year, d2.month, d2.day,
                                  tzinfo=tz).timestamp()) + 86400
        return start_ts, end_ts

    def financial_report(self, start_ts, end_ts, now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        tz = self._report_tz(s)
        basis = ("COALESCE(o.reviewed_at, o.created_at)"
                 if s["report_date_basis"] == "reviewed_at"
                 else "o.created_at")
        with self.store.conn() as c:
            orders = [dict(r) for r in c.execute(
                f"SELECT o.*, cu.username AS customer_username,"
                f" cu.email AS customer_email,"
                f" pu.username AS payer_username,"
                f" ru.username AS reseller_username"
                f" FROM orders o"
                f" JOIN customers cu ON cu.id=o.customer_id"
                f" LEFT JOIN customers pu ON pu.id=o.payer_customer_id"
                f" LEFT JOIN customers ru"
                f"   ON ru.id=o.reseller_customer_id"
                f" WHERE {basis}>=? AND {basis}<? ORDER BY {basis}, o.id",
                (start_ts, end_ts))]
            refunds = [dict(r) for r in c.execute(
                "SELECT r.*, o.kind AS order_kind, o.code AS order_code"
                " FROM refunds r JOIN orders o ON o.id=r.order_id"
                " WHERE r.created_at>=? AND r.created_at<?"
                " ORDER BY r.created_at, r.id", (start_ts, end_ts))]
            commissions = [dict(r) for r in c.execute(
                "SELECT * FROM invite_commissions"
                " WHERE created_at>=? AND created_at<?"
                " ORDER BY created_at, id", (start_ts, end_ts))]
            settled = [dict(r) for r in c.execute(
                "SELECT * FROM invite_commissions"
                " WHERE settled_at>=? AND settled_at<?"
                " ORDER BY settled_at, id", (start_ts, end_ts))]
            pending_now = c.execute(
                "SELECT COUNT(*) n, COALESCE(SUM(amount_toman"
                "-reversed_toman),0) total FROM invite_commissions"
                " WHERE status='pending'").fetchone()
            trials = [dict(r) for r in c.execute(
                "SELECT * FROM trial_ledger WHERE created_at>=?"
                " AND created_at<? ORDER BY created_at, id",
                (start_ts, end_ts))]
            liability = c.execute(
                "SELECT COALESCE(SUM(wallet_balance_toman),0) total,"
                " COUNT(*) n FROM customers"
                " WHERE wallet_balance_toman>0").fetchone()
            ledger_total = c.execute(
                "SELECT COALESCE(SUM(amount_toman),0) total"
                " FROM wallet_ledger").fetchone()["total"]
            ledger_range = [dict(r) for r in c.execute(
                "SELECT kind, COUNT(*) n, SUM(amount_toman) total"
                " FROM wallet_ledger WHERE created_at>=?"
                " AND created_at<? GROUP BY kind ORDER BY kind",
                (start_ts, end_ts))]
            new_customers = c.execute(
                "SELECT COUNT(*) n FROM customers WHERE created_at>=?"
                " AND created_at<?", (start_ts, end_ts)).fetchone()["n"]

        def paid(o):
            return int(o["amount_toman"] or 0) + int(
                o["wallet_used_toman"] or 0)

        approved = [o for o in orders if o["status"] == "approved"]
        sales = [o for o in approved if o["kind"] != "wallet_charge"]
        charges = [o for o in approved if o["kind"] == "wallet_charge"]
        gross = sum(paid(o) for o in sales)
        charge_cash = sum(int(o["charge_amount_toman"] or 0)
                          for o in charges)
        if s["report_count_wallet_charge_as_revenue"]:
            gross += charge_cash
        purchase_refunds = sum(int(r["amount_toman"]) for r in refunds
                               if r["order_kind"] != "wallet_charge")
        charge_refunds = sum(int(r["amount_toman"]) for r in refunds
                             if r["order_kind"] == "wallet_charge")
        net = gross - (purchase_refunds
                       if s["report_net_subtract_refunds"] else 0)
        summary = {
            "orders_total": len(orders),
            "orders_approved": len(approved),
            "orders_sales_approved": len(sales),
            "unique_buyers": len({o["customer_id"] for o in sales}),
            "new_customers": new_customers,
            "gross_sales_toman": gross,
            "list_amount_toman": sum(int(o["list_amount_toman"] or 0)
                                     for o in sales),
            "loyalty_discount_toman": sum(
                int(o["loyalty_discount_toman"] or 0) for o in sales),
            "code_discount_toman": sum(
                int(o["code_discount_toman"] or 0) for o in sales),
            "reseller_discount_toman": sum(
                int(o.get("reseller_discount_toman") or 0) for o in sales),
            "wallet_used_toman": sum(int(o["wallet_used_toman"] or 0)
                                     for o in sales),
            "card_due_toman": sum(int(o["amount_toman"] or 0)
                                  for o in sales),
            "wallet_charge_cash_toman": charge_cash,
            "wallet_charge_bonus_toman": sum(
                int(o["bonus_toman"] or 0) for o in charges),
            "refunds_toman": purchase_refunds,
            "wallet_charge_refunds_toman": charge_refunds,
            "refunds_count": len(refunds),
            "net_revenue_toman": net,
            "average_order_toman": round(gross / len(sales))
            if sales else 0,
            "wallet_liability_toman": int(liability["total"]),
            "wallet_liability_customers": int(liability["n"]),
            "commission_created_toman": sum(
                int(x["amount_toman"]) for x in commissions),
            "commission_pending_toman": int(pending_now["total"]),
            "commission_pending_count": int(pending_now["n"]),
            "commission_settled_toman": sum(
                int(x["amount_toman"]) - int(x["reversed_toman"] or 0)
                for x in settled),
            "commission_settled_count": len(settled),
            "commission_reversed_toman": sum(
                int(x["reversed_toman"] or 0) for x in commissions),
            "commission_clawback_toman": sum(
                int(x["clawback_pending_toman"] or 0)
                for x in commissions),
        }
        # trial conversion: in-range counts + cohort rate (granted in
        # range, converted within the configured window)
        window = int(s["report_trial_conversion_window_days"]) * 86400
        granted_rows = [t for t in trials
                        if t["status"] in self.TRIAL_COUNTED]
        cohort_converted = sum(
            1 for t in granted_rows if t.get("converted_at")
            and t["converted_at"] - t["created_at"] <= window)
        summary["trial"] = {
            "attempts": len(trials),
            "granted": len(granted_rows),
            "rejected": sum(1 for t in trials
                            if t["status"] == "rejected"),
            "converted_in_range": sum(
                1 for t in trials if t.get("converted_at")
                and start_ts <= t["converted_at"] < end_ts),
            "cohort_converted": cohort_converted,
            "conversion_percent": round(
                100 * cohort_converted / len(granted_rows), 1)
            if granted_rows else 0,
            "window_days": int(s["report_trial_conversion_window_days"]),
        }

        def bucket(rows, key_fn, label_fn=None):
            out = {}
            for o in rows:
                k = key_fn(o)
                row = out.setdefault(k, {
                    "key": str(k),
                    "label": label_fn(o) if label_fn else str(k),
                    "orders": 0, "gross_toman": 0, "wallet_toman": 0,
                    "card_toman": 0, "refunded_toman": 0})
                row["orders"] += 1
                row["gross_toman"] += paid(o)
                row["wallet_toman"] += int(o["wallet_used_toman"] or 0)
                row["card_toman"] += int(o["amount_toman"] or 0)
                row["refunded_toman"] += int(o["refunded_toman"] or 0)
            return sorted(out.values(),
                          key=lambda r: -r["gross_toman"])

        def order_ts(o):
            if s["report_date_basis"] == "reviewed_at":
                return o.get("reviewed_at") or o["created_at"]
            return o["created_at"]

        by_day_map = {}
        for o in sales:
            d = _dt.datetime.fromtimestamp(order_ts(o), tz).date()
            row = by_day_map.setdefault(d.isoformat(), {
                "date": d.isoformat(),
                "jalali": jalali(int(_dt.datetime(
                    d.year, d.month, d.day, 12, tzinfo=tz).timestamp())),
                "orders": 0, "gross_toman": 0, "wallet_toman": 0,
                "card_toman": 0, "refunds_toman": 0, "net_toman": 0})
            row["orders"] += 1
            row["gross_toman"] += paid(o)
            row["wallet_toman"] += int(o["wallet_used_toman"] or 0)
            row["card_toman"] += int(o["amount_toman"] or 0)
        for r in refunds:
            if r["order_kind"] == "wallet_charge":
                continue
            d = _dt.datetime.fromtimestamp(
                r["created_at"], tz).date().isoformat()
            if d in by_day_map:
                by_day_map[d]["refunds_toman"] += int(r["amount_toman"])
        by_day = [by_day_map[k] for k in sorted(by_day_map)]
        for row in by_day:
            row["net_toman"] = row["gross_toman"] - (
                row["refunds_toman"]
                if s["report_net_subtract_refunds"] else 0)

        def plan_label(o):
            try:
                return json.loads(o["plan_snapshot_json"]).get(
                    "name") or "—"
            except Exception:
                return "—"

        def reseller_key(o):
            return o.get("reseller_username") or (
                o.get("payer_username")
                if o.get("payer_customer_id")
                and o["payer_customer_id"] != o["customer_id"]
                else "direct")

        # payment method split: card remainder vs wallet share are
        # separate money streams; a fully-wallet order is wallet.
        by_method = []
        method_totals = {}
        for o in sales:
            streams = []
            if int(o["amount_toman"] or 0) > 0:
                streams.append((o.get("payment_method")
                                or "card_to_card",
                                int(o["amount_toman"])))
            if int(o["wallet_used_toman"] or 0) > 0:
                streams.append(("wallet",
                                int(o["wallet_used_toman"])))
            if not streams:
                streams.append((o.get("payment_method")
                                or "card_to_card", 0))
            for method, amount in streams:
                row = method_totals.setdefault(method, {
                    "key": method, "label": method, "orders": 0,
                    "gross_toman": 0})
                row["orders"] += 1
                row["gross_toman"] += amount
        by_method = sorted(method_totals.values(),
                           key=lambda r: -r["gross_toman"])

        verify = self.verify_wallet()
        reconciliation = {
            "ledger_total_toman": int(ledger_total),
            "balances_total_toman": int(liability["total"])
            + self._wallet_negative_total(),
            "wallet_verify_ok": verify["ok"],
            "wallet_problems": verify["problems"][:5],
            "by_day_gross_toman": sum(r["gross_toman"] for r in by_day),
            "by_plan_gross_toman": 0,  # filled below
            "by_method_gross_toman": sum(r["gross_toman"]
                                         for r in by_method),
            "gross_sales_toman": gross
            - (charge_cash
               if s["report_count_wallet_charge_as_revenue"] else 0),
        }
        by_plan = bucket(sales, lambda o: o.get("plan_id") or 0,
                         plan_label)
        reconciliation["by_plan_gross_toman"] = sum(
            r["gross_toman"] for r in by_plan)
        reconciliation["ok"] = bool(
            verify["ok"]
            and reconciliation["ledger_total_toman"]
            == reconciliation["balances_total_toman"]
            and reconciliation["by_day_gross_toman"]
            == reconciliation["gross_sales_toman"]
            and reconciliation["by_plan_gross_toman"]
            == reconciliation["gross_sales_toman"]
            and reconciliation["by_method_gross_toman"]
            == reconciliation["gross_sales_toman"])
        max_rows = int(s["report_export_max_rows"])
        order_rows = []
        for o in orders[:max_rows]:
            ts = order_ts(o)
            row = {
                "code": o["code"], "kind": o["kind"],
                "status": o["status"],
                "customer": o["customer_username"],
                "payer": o.get("payer_username") or "",
                "reseller": o.get("reseller_username") or "",
                "plan": plan_label(o),
                "payment_method": o.get("payment_method") or "",
                "source_channel": o.get("source_channel") or "",
                "list_toman": int(o["list_amount_toman"] or 0),
                "discount_toman": int(o["loyalty_discount_toman"] or 0)
                + int(o["code_discount_toman"] or 0)
                + int(o.get("reseller_discount_toman") or 0),
                "wallet_used_toman": int(o["wallet_used_toman"] or 0),
                "card_due_toman": int(o["amount_toman"] or 0),
                "paid_toman": paid(o)
                if o["kind"] != "wallet_charge"
                else int(o["charge_amount_toman"] or 0),
                "refunded_toman": int(o["refunded_toman"] or 0),
                "date_gregorian": _dt.datetime.fromtimestamp(
                    ts, tz).strftime("%Y-%m-%d %H:%M"),
                "date_jalali": jalali(ts),
                "created_at": o["created_at"],
                "reviewed_at": o.get("reviewed_at"),
            }
            if s["report_export_include_customer_email"]:
                row["customer_email"] = o["customer_email"]
            order_rows.append(row)
        return {
            "range": {"start_ts": start_ts, "end_ts": end_ts,
                      "start_gregorian": _dt.datetime.fromtimestamp(
                          start_ts, tz).strftime("%Y-%m-%d"),
                      "end_gregorian": _dt.datetime.fromtimestamp(
                          end_ts - 1, tz).strftime("%Y-%m-%d"),
                      "start_jalali": jalali(start_ts),
                      "end_jalali": jalali(end_ts - 1),
                      "timezone": str(tz),
                      "date_basis": s["report_date_basis"]},
            "summary": summary,
            "by_day": by_day,
            "by_plan": by_plan,
            "by_reseller": bucket(
                sales, reseller_key,
                lambda o: "مستقیم (بدون نماینده)"
                if reseller_key(o) == "direct" else reseller_key(o)),
            "by_payment_method": by_method,
            "by_kind": bucket(sales, lambda o: o["kind"]),
            "by_source_channel": bucket(
                sales, lambda o: o.get("source_channel") or "web"),
            "orders_by_status": {
                st: sum(1 for o in orders if o["status"] == st)
                for st in sorted({o["status"] for o in orders})},
            "ledger_by_kind": ledger_range,
            "reconciliation": reconciliation,
            "orders": order_rows,
            "orders_truncated": len(orders) > max_rows,
            "generated_at": now,
            "currency": s["currency_label"],
        }

    def _wallet_negative_total(self) -> int:
        with self.store.conn() as c:
            return int(c.execute(
                "SELECT COALESCE(SUM(wallet_balance_toman),0) n"
                " FROM customers WHERE wallet_balance_toman<=0"
            ).fetchone()["n"])

    @staticmethod
    def _report_sheets(report: dict):
        """(sheet_name, headers, rows) for CSV/XLSX export. Jalali and
        Gregorian dates side by side (spec §6)."""
        sm = report["summary"]
        summary_rows = [
            ["بازه (میلادی)", f"{report['range']['start_gregorian']} تا "
             f"{report['range']['end_gregorian']}"],
            ["بازه (شمسی)", f"{report['range']['start_jalali']} تا "
             f"{report['range']['end_jalali']}"],
            ["فروش تأییدشده ناخالص (تومان)", sm["gross_sales_toman"]],
            ["بازپرداخت (تومان)", sm["refunds_toman"]],
            ["درآمد خالص (تومان)", sm["net_revenue_toman"]],
            ["سهم کیف پول در فروش (تومان)", sm["wallet_used_toman"]],
            ["قابل پرداخت کارت/درگاه (تومان)", sm["card_due_toman"]],
            ["شارژ کیف پول، پول ورودی (تومان)",
             sm["wallet_charge_cash_toman"]],
            ["پاداش شارژ (تومان)", sm["wallet_charge_bonus_toman"]],
            ["بدهی کیف پول مشتری‌ها (تومان)",
             sm["wallet_liability_toman"]],
            ["کمیسیون در انتظار (تومان)", sm["commission_pending_toman"]],
            ["کمیسیون تسویه‌شده در بازه (تومان)",
             sm["commission_settled_toman"]],
            ["تست داده‌شده", sm["trial"]["granted"]],
            ["تبدیل تست به خرید (٪)", sm["trial"]["conversion_percent"]],
            ["سفارش تأییدشده", sm["orders_approved"]],
            ["خریدار یکتا", sm["unique_buyers"]],
            ["مشتری تازه", sm["new_customers"]],
            ["تطبیق دفتر پول", "سالم" if report["reconciliation"]["ok"]
             else "ناسازگار"],
        ]

        def breakdown(title, rows, first_col):
            return (title,
                    [first_col, "سفارش", "فروش (تومان)",
                     "از کیف پول (تومان)", "کارت/درگاه (تومان)",
                     "بازپرداخت‌شده (تومان)"],
                    [[r["label"], r["orders"], r["gross_toman"],
                      r.get("wallet_toman", 0), r.get("card_toman", 0),
                      r.get("refunded_toman", 0)] for r in rows])

        sheets = [("خلاصه", ["شاخص", "مقدار"], summary_rows),
                  ("فروش روزانه",
                   ["تاریخ میلادی", "تاریخ شمسی", "سفارش",
                    "فروش (تومان)", "بازپرداخت (تومان)",
                    "خالص (تومان)"],
                   [[r["date"], r["jalali"], r["orders"],
                     r["gross_toman"], r["refunds_toman"],
                     r["net_toman"]] for r in report["by_day"]]),
                  breakdown("به تفکیک پلن", report["by_plan"], "پلن"),
                  breakdown("به تفکیک نماینده", report["by_reseller"],
                            "نماینده"),
                  ("به تفکیک روش پرداخت",
                   ["روش پرداخت", "تراکنش", "مبلغ (تومان)"],
                   [[r["label"], r["orders"], r["gross_toman"]]
                    for r in report["by_payment_method"]]),
                  breakdown("به تفکیک نوع سفارش", report["by_kind"],
                            "نوع"),
                  ("سفارش‌ها",
                   ["کد پیگیری", "نوع", "وضعیت", "مشتری", "پرداخت‌کننده",
                    "نماینده", "پلن", "روش پرداخت", "کانال",
                    "قیمت لیست (تومان)", "تخفیف (تومان)",
                    "از کیف پول (تومان)", "کارت/درگاه (تومان)",
                    "پرداخت‌شده (تومان)", "بازپرداخت (تومان)",
                    "تاریخ میلادی", "تاریخ شمسی"],
                   [[o["code"], o["kind"], o["status"], o["customer"],
                     o["payer"], o["reseller"], o["plan"],
                     o["payment_method"], o["source_channel"],
                     o["list_toman"], o["discount_toman"],
                     o["wallet_used_toman"], o["card_due_toman"],
                     o["paid_toman"], o["refunded_toman"],
                     o["date_gregorian"], o["date_jalali"]]
                    for o in report["orders"]])]
        return sheets

    def report_csv(self, report: dict) -> bytes:
        """Excel-friendly CSV: UTF-8 BOM + all sections in one file."""
        buf = io.StringIO()
        writer = csv.writer(buf)
        for title, headers, rows in self._report_sheets(report):
            writer.writerow([f"## {title}"])
            writer.writerow(headers)
            writer.writerows(rows)
            writer.writerow([])
        return b"\xef\xbb\xbf" + buf.getvalue().encode("utf-8")

    def report_xlsx(self, report: dict) -> bytes:
        """Real .xlsx (OOXML) with one sheet per breakdown, built with
        stdlib zip+xml only — no pip dependency on the sales host."""
        def esc_xml(v):
            return (str(v).replace("&", "&amp;").replace("<", "&lt;")
                    .replace(">", "&gt;").replace('"', "&quot;"))

        def col_name(n):
            name = ""
            n += 1
            while n:
                n, rem = divmod(n - 1, 26)
                name = chr(65 + rem) + name
            return name

        sheets = self._report_sheets(report)
        sheet_xmls = []
        for _title, headers, rows in sheets:
            all_rows = [headers] + rows
            xml_rows = []
            for r_idx, row in enumerate(all_rows, 1):
                cells = []
                for c_idx, value in enumerate(row):
                    ref = f"{col_name(c_idx)}{r_idx}"
                    if isinstance(value, (int, float)) and not \
                            isinstance(value, bool):
                        cells.append(f'<c r="{ref}"><v>{value}</v></c>')
                    else:
                        cells.append(
                            f'<c r="{ref}" t="inlineStr"><is><t>'
                            f"{esc_xml(value)}</t></is></c>")
                xml_rows.append(f'<row r="{r_idx}">'
                                + "".join(cells) + "</row>")
            sheet_xmls.append(
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/'
                'spreadsheetml/2006/main"><sheetViews><sheetView '
                'workbookViewId="0" rightToLeft="1"/></sheetViews>'
                "<sheetData>" + "".join(xml_rows)
                + "</sheetData></worksheet>")
        workbook_sheets = "".join(
            f'<sheet name="{esc_xml(title[:31])}" sheetId="{i + 1}" '
            f'r:id="rId{i + 1}"/>'
            for i, (title, _h, _r) in enumerate(sheets))
        workbook = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/'
            'spreadsheetml/2006/main" xmlns:r="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships">'
            f"<sheets>{workbook_sheets}</sheets></workbook>")
        rels = "".join(
            f'<Relationship Id="rId{i + 1}" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/'
            f'worksheet" Target="worksheets/sheet{i + 1}.xml"/>'
            for i in range(len(sheets)))
        workbook_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/'
            f'package/2006/relationships">{rels}</Relationships>')
        overrides = "".join(
            f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument'
            '.spreadsheetml.worksheet+xml"/>'
            for i in range(len(sheets)))
        content_types = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/'
            '2006/content-types"><Default Extension="rels" '
            'ContentType="application/vnd.openxmlformats-package.'
            'relationships+xml"/><Default Extension="xml" '
            'ContentType="application/xml"/><Override '
            'PartName="/xl/workbook.xml" ContentType="application/vnd.'
            'openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            f"{overrides}</Types>")
        root_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/'
            'package/2006/relationships"><Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/'
            '2006/relationships/officeDocument" '
            'Target="xl/workbook.xml"/></Relationships>')
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("[Content_Types].xml", content_types)
            z.writestr("_rels/.rels", root_rels)
            z.writestr("xl/workbook.xml", workbook)
            z.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
            for i, xml in enumerate(sheet_xmls, 1):
                z.writestr(f"xl/worksheets/sheet{i}.xml", xml)
        return buf.getvalue()

    # ---------------------------------------------------- full backup
    # Format: SALESBK1 header (JSON: scrypt params + salt + nonce) +
    # HMAC-CTR ciphertext + HMAC tag (encrypt-then-MAC). Payload is a
    # tar.gz: manifest.json, sales.db (online-backup copy), receipts/,
    # ticket-attachments/, .secret, bot-config.json. The bot token and
    # bridge key only ever travel inside this encrypted payload
    # (spec §5: never in an unencrypted backup).

    @staticmethod
    def _backup_stream(key: bytes, nonce: bytes, data: bytes) -> bytes:
        out = bytearray()
        counter = 0
        for off in range(0, len(data), 32):
            block = hmac.new(key, nonce + struct.pack(">Q", counter),
                             hashlib.sha256).digest()
            chunk = data[off:off + 32]
            out.extend(a ^ b for a, b in zip(chunk, block))
            counter += 1
        return bytes(out)

    @classmethod
    def _encrypt_backup(cls, payload: bytes, passphrase: str) -> bytes:
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        n = 32768
        key = hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=8,
                             p=1, dklen=32, maxmem=128 * 1024 * 1024)
        cipher = cls._backup_stream(key, nonce, payload)
        header = {"format": "SALESBK1", "kdf": "scrypt", "n": n,
                  "r": 8, "p": 1, "salt": base64.b64encode(salt).decode(),
                  "nonce": base64.b64encode(nonce).decode(),
                  "created_at": int(time.time()), "version": VERSION}
        header_bytes = json.dumps(header).encode()
        tag = hmac.new(key, b"sales-backup-tag" + header_bytes + cipher,
                       hashlib.sha256).digest()
        return (b"SALESBK1\n" + struct.pack(">I", len(header_bytes))
                + header_bytes + tag + cipher)

    @classmethod
    def _decrypt_backup(cls, data: bytes, passphrase: str) -> bytes:
        try:
            if not data.startswith(b"SALESBK1\n"):
                raise ShopError(
                    "این فایل بکاپ پنل فروش نیست (سربرگ SALESBK1 ندارد).")
            off = len(b"SALESBK1\n")
            (hlen,) = struct.unpack(">I", data[off:off + 4])
            off += 4
            header = json.loads(data[off:off + hlen])
            off += hlen
            tag, cipher = data[off:off + 32], data[off + 32:]
            salt = base64.b64decode(header["salt"])
            nonce = base64.b64decode(header["nonce"])
            key = hashlib.scrypt(passphrase.encode(), salt=salt,
                                 n=int(header["n"]), r=int(header["r"]),
                                 p=int(header["p"]), dklen=32,
                                 maxmem=128 * 1024 * 1024)
            expect = hmac.new(
                key, b"sales-backup-tag" + data[off - hlen:off] + cipher,
                hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expect):
                raise ShopError(
                    "رمز بکاپ درست نیست یا فایل خراب شده؛ هیچ چیزی "
                    "تغییر نکرد.")
            return cls._backup_stream(key, nonce, cipher)
        except ShopError:
            raise
        except Exception:
            raise ShopError(
                "فایل بکاپ خوانا نیست یا خراب شده؛ هیچ چیزی تغییر نکرد.")

    def _backup_db_copy(self, dest: Path, s: dict):
        src = sqlite3.connect(self.store.db_path)
        dst = sqlite3.connect(dest)
        with dst:
            src.backup(dst)
        dst.close()
        src.close()
        # hygiene on the copy only (live DB untouched)
        c = sqlite3.connect(dest)
        try:
            if not s["backup_include_sessions"]:
                for table in ("sessions", "customer_sessions",
                              "app_sessions", "app_config_grants"):
                    c.execute(f"DELETE FROM {table}")
            if not s["backup_include_bot_config"]:
                c.execute("UPDATE bot_config SET token_enc=NULL,"
                          " alert_token_enc=NULL")
            c.commit()
            ok = c.execute("PRAGMA integrity_check").fetchone()[0]
            if ok != "ok":
                raise ShopError(f"سلامت دیتابیس بکاپ تأیید نشد: {ok}")
        finally:
            c.close()

    def create_backup(self, passphrase: str, kind="manual", actor="",
                      store_file=False, now=None) -> dict:
        now = now or int(time.time())
        s = self.settings()
        if not s["backup_enabled"]:
            raise ShopError("بکاپ در تنظیمات خاموش است.", 403)
        if len(passphrase or "") < int(s["backup_min_passphrase_length"]):
            raise ShopError(
                f"رمز بکاپ حداقل {s['backup_min_passphrase_length']} "
                "حرف باشد؛ بدون این رمز بازیابی ممکن نیست.")
        data_dir = self.store.data_dir
        tmp_dir = data_dir / "backups" / ".tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        stamp = _dt.datetime.fromtimestamp(
            now, self._report_tz(s)).strftime("%Y%m%d-%H%M%S")
        filename = f"sales-backup-{kind}-{stamp}.salesbk"
        db_copy = tmp_dir / f"db-{secrets.token_hex(6)}.db"
        includes = {
            "receipts": bool(s["backup_include_receipts"]),
            "ticket_attachments": bool(
                s["backup_include_ticket_attachments"]),
            "bot_config": bool(s["backup_include_bot_config"]),
            "local_secret": bool(s["backup_include_local_secret"]),
            "sessions": bool(s["backup_include_sessions"]),
        }
        try:
            with self.store.lock:
                self._backup_db_copy(db_copy, s)
            # counts come from the copied DB itself, so a live write
            # during backup cannot make verification disagree
            copy_conn = sqlite3.connect(db_copy)
            copy_conn.row_factory = sqlite3.Row
            try:
                counts = {t: copy_conn.execute(
                    f"SELECT COUNT(*) n FROM {t}").fetchone()["n"]
                    for t in ("customers", "orders", "plans",
                              "wallet_ledger", "operators",
                              "subscriptions", "trial_ledger")}
                bot_row = copy_conn.execute(
                    "SELECT bot_username, admin_telegram_id, status"
                    " FROM bot_config WHERE id=1").fetchone()
            finally:
                copy_conn.close()
            manifest = {
                "format": "sales-panel-backup", "version": VERSION,
                "created_at": now, "kind": kind, "includes": includes,
                "counts": counts,
                "db_sha256": hashlib.sha256(
                    db_copy.read_bytes()).hexdigest(),
                "bot": dict(bot_row) if bot_row else None,
            }
            payload_buf = io.BytesIO()
            with tarfile.open(fileobj=payload_buf, mode="w:gz") as tar:
                def add_bytes(name, data):
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    info.mtime = now
                    info.mode = 0o600
                    tar.addfile(info, io.BytesIO(data))

                add_bytes("manifest.json", json.dumps(
                    manifest, ensure_ascii=False, indent=1).encode())
                tar.add(db_copy, arcname="sales.db")
                if includes["local_secret"] and \
                        (data_dir / ".secret").exists():
                    tar.add(data_dir / ".secret", arcname=".secret")
                for sub, enabled in (
                        ("receipts", includes["receipts"]),
                        ("ticket-attachments",
                         includes["ticket_attachments"])):
                    folder = data_dir / sub
                    if enabled and folder.exists():
                        for f in sorted(folder.rglob("*")):
                            if f.is_file():
                                tar.add(f, arcname=f"{sub}/"
                                        + str(f.relative_to(folder)))
                # bot config summary (token itself is inside sales.db,
                # encrypted at rest; this file is only a label)
                add_bytes("bot-config.json", json.dumps(
                    manifest["bot"] or {}, ensure_ascii=False).encode())
            blob = self._encrypt_backup(payload_buf.getvalue(),
                                        passphrase)
            if s["backup_verify_after_create"]:
                # prove the artefact opens with this passphrase and the
                # DB inside is intact before calling it a backup
                check = self._inspect_backup(blob, passphrase)
                if check["manifest"]["counts"] != counts:
                    raise ShopError("بررسی بکاپ تازه ناسازگار بود.")
            path = ""
            if store_file:
                dest = data_dir / "backups" / filename
                dest.write_bytes(blob)
                os.chmod(dest, 0o600)
                path = f"backups/{filename}"
            digest = hashlib.sha256(blob).hexdigest()
            with self.store.lock, self.store.conn() as c:
                cur = c.execute(
                    "INSERT INTO backup_records(filename,path,kind,"
                    "size_bytes,sha256,includes_json,status,created_by,"
                    "created_at) VALUES(?,?,?,?,?,?, 'done',?,?)",
                    (filename, path, kind, len(blob), digest,
                     json.dumps(includes), actor, now))
                record_id = int(cur.lastrowid)
            self.store.audit(actor or "system", "backup.create",
                             f"{kind} {filename} {len(blob)}B")
            return {"id": record_id, "filename": filename, "kind": kind,
                    "size_bytes": len(blob), "sha256": digest,
                    "includes": includes, "counts": counts,
                    "created_at": now, "data": blob, "path": path}
        finally:
            db_copy.unlink(missing_ok=True)

    def _inspect_backup(self, data: bytes, passphrase: str) -> dict:
        """Decrypt + validate WITHOUT touching anything. Wrong
        passphrase / corrupt file fails here, clean (spec §9.9)."""
        payload = self._decrypt_backup(data, passphrase)
        try:
            tar = tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz")
            names = tar.getnames()
            if "sales.db" not in names or "manifest.json" not in names:
                raise ShopError(
                    "داخل بکاپ دیتابیس یا مشخصاتش نیست؛ بازیابی نشد.")
            manifest = json.loads(
                tar.extractfile("manifest.json").read().decode())
            db_bytes = tar.extractfile("sales.db").read()
        except ShopError:
            raise
        except Exception:
            raise ShopError(
                "محتوای بکاپ خراب است؛ هیچ چیزی تغییر نکرد.")
        if hashlib.sha256(db_bytes).hexdigest() != \
                manifest.get("db_sha256"):
            raise ShopError(
                "هش دیتابیس داخل بکاپ با مشخصاتش نمی‌خواند؛ "
                "بازیابی نشد.")
        # integrity + required tables on a throwaway copy
        tmp = self.store.data_dir / "backups" / ".tmp"
        tmp.mkdir(parents=True, exist_ok=True)
        probe = tmp / f"probe-{secrets.token_hex(6)}.db"
        try:
            probe.write_bytes(db_bytes)
            c = sqlite3.connect(probe)
            try:
                ok = c.execute("PRAGMA integrity_check").fetchone()[0]
                tables = {r[0] for r in c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
            finally:
                c.close()
        finally:
            probe.unlink(missing_ok=True)
        required = {"customers", "orders", "plans", "operators",
                    "settings", "wallet_ledger"}
        if ok != "ok" or not required.issubset(tables):
            raise ShopError(
                "دیتابیس داخل بکاپ سالم نیست؛ هیچ چیزی تغییر نکرد.")
        return {"manifest": manifest, "names": names,
                "payload": payload}

    def restore_backup_to_dir(self, data: bytes, passphrase: str,
                              target_dir) -> dict:
        """Restore onto a FRESH directory (new server / proof): the
        shop then runs standalone from that dir. Nothing in the live
        data dir is touched."""
        inspected = self._inspect_backup(data, passphrase)
        target = Path(target_dir)
        target.mkdir(parents=True, exist_ok=True)
        tar = tarfile.open(
            fileobj=io.BytesIO(inspected["payload"]), mode="r:gz")
        for member in tar.getmembers():
            name = member.name
            # path-traversal guard: only known payload paths
            if name.startswith("/") or ".." in Path(name).parts:
                raise ShopError("مسیر ناامن داخل بکاپ؛ بازیابی نشد.")
            if name not in ("sales.db", ".secret", "manifest.json",
                            "bot-config.json") and not name.startswith(
                                ("receipts/", "ticket-attachments/")):
                continue
            if member.isfile():
                dest = target / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(tar.extractfile(member).read())
                os.chmod(dest, 0o600)
        # sessions were stripped at backup time unless configured;
        # either way a restored shop starts with no live sessions
        c = sqlite3.connect(target / "sales.db")
        try:
            for table in ("sessions", "customer_sessions",
                          "app_sessions", "app_config_grants"):
                c.execute(f"DELETE FROM {table}")
            c.commit()
        finally:
            c.close()
        return {"manifest": inspected["manifest"],
                "target_dir": str(target)}

    def restore_backup_in_place(self, data: bytes, passphrase: str,
                                actor="", now=None) -> dict:
        """In-place restore (owner only at the route): validate first,
        snapshot current state, then swap DB + files under the store
        lock. A bad file/passphrase changes nothing."""
        now = now or int(time.time())
        s = self.settings()
        if len(data) > int(s["backup_restore_max_mb"]) * 1024 * 1024:
            raise ShopError("فایل بکاپ از سقف حجم تنظیمات بزرگ‌تر است.")
        inspected = self._inspect_backup(data, passphrase)
        snapshot = None
        if s["backup_pre_restore_snapshot"]:
            snapshot = self.create_backup(
                passphrase, kind="pre-restore", actor=actor,
                store_file=True, now=now)
        staging = self.store.data_dir / "backups" / (
            f".restore-{secrets.token_hex(6)}")
        try:
            self.restore_backup_to_dir(data, passphrase, staging)
            with self.store.lock:
                # checkpoint + close WAL sidecars before the swap
                try:
                    c = sqlite3.connect(self.store.db_path)
                    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                    c.close()
                except Exception:
                    pass
                for suffix in ("-wal", "-shm"):
                    Path(str(self.store.db_path) + suffix).unlink(
                        missing_ok=True)
                os.replace(staging / "sales.db", self.store.db_path)
                if (staging / ".secret").exists():
                    os.replace(staging / ".secret",
                               self.store.data_dir / ".secret")
                    os.chmod(self.store.data_dir / ".secret", 0o600)
                    self.store.key = _secret_key(self.store.data_dir)
                for sub in ("receipts", "ticket-attachments"):
                    src = staging / sub
                    if src.exists():
                        dest = self.store.data_dir / sub
                        dest.mkdir(parents=True, exist_ok=True)
                        for f in src.rglob("*"):
                            if f.is_file():
                                target = dest / f.relative_to(src)
                                target.parent.mkdir(parents=True,
                                                    exist_ok=True)
                                os.replace(f, target)
            # re-run migrations/settings seeding on the restored DB
            Store(self.store.data_dir)
            self.store.audit(actor or "system", "backup.restore",
                             f"manifest created_at="
                             f"{inspected['manifest'].get('created_at')}")
            return {"manifest": inspected["manifest"],
                    "pre_restore_backup": (
                        snapshot["filename"] if snapshot else None)}
        finally:
            import shutil as _shutil
            _shutil.rmtree(staging, ignore_errors=True)

    def list_backups(self, limit=50) -> list:
        with self.store.conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM backup_records ORDER BY id DESC"
                " LIMIT ?", (limit,))]

    def backup_record_file(self, record_id: int) -> tuple[dict, bytes]:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM backup_records WHERE id=?",
                            (record_id,)).fetchone()
        if not row or not row["path"]:
            raise ShopError("این بکاپ روی سرور نگه داشته نشده؛ "
                            "فقط دانلودی بوده است.", 404)
        path = (self.store.data_dir / row["path"]).resolve()
        if self.store.data_dir.resolve() not in path.parents or \
                not path.exists():
            raise ShopError("فایل بکاپ پیدا نشد.", 404)
        return dict(row), path.read_bytes()

    def delete_backup_record(self, record_id: int, actor="") -> dict:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM backup_records WHERE id=?",
                            (record_id,)).fetchone()
        if not row:
            raise ShopError("بکاپ پیدا نشد.", 404)
        if row["path"]:
            path = (self.store.data_dir / row["path"]).resolve()
            if self.store.data_dir.resolve() in path.parents:
                path.unlink(missing_ok=True)
        with self.store.lock, self.store.conn() as c:
            c.execute("DELETE FROM backup_records WHERE id=?",
                      (record_id,))
        self.store.audit(actor or "system", "backup.delete",
                         row["filename"])
        return {"deleted": record_id, "filename": row["filename"]}

    def set_backup_schedule_passphrase(self, passphrase: str,
                                       actor="") -> dict:
        s = self.settings()
        if len(passphrase or "") < int(s["backup_min_passphrase_length"]):
            raise ShopError(
                f"رمز بکاپ حداقل {s['backup_min_passphrase_length']} "
                "حرف باشد.")
        # stored encrypted with the local key (like the bot token) so
        # the unattended daily backup can encrypt; never shown again
        self.store.set_secret("backup_schedule_passphrase", passphrase)
        self.store.audit(actor or "system",
                         "backup.schedule_passphrase_set")
        return {"ok": True}

    def backup_schedule_status(self) -> dict:
        s = self.settings()
        with self.store.conn() as c:
            last = c.execute(
                "SELECT * FROM backup_records WHERE kind='scheduled'"
                " ORDER BY id DESC LIMIT 1").fetchone()
        return {"enabled": bool(s["backup_enabled"]
                                and s["backup_schedule_enabled"]),
                "time": s["backup_schedule_time"],
                "passphrase_set": bool(self.store.get_secret(
                    "backup_schedule_passphrase")),
                "retention_count": s["backup_retention_count"],
                "retention_days": s["backup_retention_days"],
                "last_scheduled": dict(last) if last else None}

    def scheduled_backup_tick(self, now=None) -> dict | None:
        """Daily scheduled backup + retention (called from
        maintenance every minute; once per operator-tz day)."""
        now = now or int(time.time())
        s = self.settings()
        if not (s["backup_enabled"] and s["backup_schedule_enabled"]):
            return None
        tz = self._report_tz(s)
        local = _dt.datetime.fromtimestamp(now, tz)
        try:
            hh, mm = (int(x) for x in
                      str(s["backup_schedule_time"]).split(":"))
        except Exception:
            hh, mm = 3, 30
        if (local.hour, local.minute) < (hh, mm):
            return None
        day_key = f"backup-scheduled:{local.strftime('%Y-%m-%d')}"
        with self.store.conn() as c:
            done = c.execute(
                "SELECT value FROM bot_state WHERE key=?",
                (day_key,)).fetchone()
        if done:
            return None
        passphrase = self.store.get_secret("backup_schedule_passphrase")
        if not passphrase:
            # Not a failure yet: the operator simply has not set the
            # scheduled-backup passphrase. Do not record a failed
            # backup or alert every day; once it is set, today's
            # backup runs on the next maintenance tick.
            return {"ok": False, "skipped": "passphrase_not_set",
                    "day": local.strftime("%Y-%m-%d")}
        result = {"day": local.strftime("%Y-%m-%d")}
        try:
            made = self.create_backup(passphrase, kind="scheduled",
                                      actor="system", store_file=True,
                                      now=now)
            result.update({"ok": True, "filename": made["filename"],
                           "size_bytes": made["size_bytes"]})
            self._emit("backup_done",
                       text=f"✅ بکاپ روزانه پنل فروش ساخته شد: "
                            f"{made['filename']}")
        except Exception as e:
            result.update({"ok": False, "error": str(e)[:300]})
            with self.store.lock, self.store.conn() as c:
                c.execute(
                    "INSERT INTO backup_records(filename,kind,status,"
                    "detail,created_by,created_at) VALUES(?,"
                    "'scheduled','failed',?,'system',?)",
                    (f"scheduled-{local.strftime('%Y%m%d')}",
                     str(e)[:300], now))
            self._emit("backup_failed",
                       text=f"⚠️ بکاپ روزانه پنل فروش شکست خورد: {e}")
            self.store.audit("system", "backup.scheduled_failed",
                             str(e)[:300])
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT OR REPLACE INTO bot_state VALUES(?,?)",
                      (day_key, json.dumps(result)))
        self._prune_scheduled_backups(now)
        return result

    def _prune_scheduled_backups(self, now=None) -> int:
        now = now or int(time.time())
        s = self.settings()
        keep_count = int(s["backup_retention_count"])
        keep_days = int(s["backup_retention_days"])
        with self.store.conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM backup_records WHERE kind='scheduled'"
                " AND status='done' ORDER BY created_at DESC, id DESC")]
        removed = 0
        for idx, row in enumerate(rows):
            too_many = keep_count and idx >= keep_count
            too_old = keep_days and \
                row["created_at"] < now - keep_days * 86400
            if too_many or too_old:
                try:
                    self.delete_backup_record(row["id"], actor="system")
                    removed += 1
                except ShopError:
                    pass
        return removed

    # ------------------------------------------------------ privacy
    def customer_data_export(self, customer_id: int) -> dict:
        """Customer data export (spec §3.11): orders + transactions +
        profile/subscription/trial/invite/tickets. No password hashes,
        no device raw ids, no secrets."""
        s = self.settings()
        if not s["data_export_enabled"]:
            raise ShopError("خروجی داده در تنظیمات خاموش است.", 403)
        cust = self.customer(customer_id)
        if not cust:
            raise ShopError("مشتری پیدا نشد.", 404)
        with self.store.conn() as c:
            def rows(q, args=(customer_id,)):
                return [dict(r) for r in c.execute(q, args)]

            orders = rows(
                "SELECT code,kind,status,payment_method,source_channel,"
                "list_amount_toman,amount_toman,wallet_used_toman,"
                "charge_amount_toman,bonus_toman,refunded_toman,"
                "created_at,reviewed_at FROM orders"
                " WHERE customer_id=? OR payer_customer_id=?"
                " ORDER BY id", (customer_id, customer_id))
            ledger = rows(
                "SELECT amount_toman,balance_after,kind,reason,order_id,"
                "created_at FROM wallet_ledger WHERE customer_id=?"
                " ORDER BY id")
            subs = rows(
                "SELECT main_username,volume_bytes,used_bytes,"
                "starts_at,expires_at,status,is_trial,created_at"
                " FROM subscriptions WHERE customer_id=? ORDER BY id")
            trials = rows(
                "SELECT status,reason,channel,platform,model,"
                "starts_at,expires_at,created_at,converted_at"
                " FROM trial_ledger WHERE customer_id=? ORDER BY id")
            commissions = rows(
                "SELECT kind,base_amount_toman,percent,amount_toman,"
                "reversed_toman,status,settlement_due_at,settled_at,"
                "created_at FROM invite_commissions"
                " WHERE inviter_customer_id=? ORDER BY id")
            tickets = rows(
                "SELECT subject,message,status,operator_reply,channel,"
                "created_at,updated_at FROM support_tickets"
                " WHERE customer_id=? ORDER BY id") \
                if s["data_export_include_tickets"] else []
            devices = rows(
                "SELECT platform,model,app_version,created_at,"
                "last_seen_at,revoked_at FROM app_devices"
                " WHERE customer_id=? ORDER BY id")
        for row in orders + ledger + subs + trials + commissions:
            for key in ("created_at", "reviewed_at", "starts_at",
                        "expires_at", "converted_at", "settled_at",
                        "settlement_due_at"):
                if row.get(key):
                    row[key + "_jalali"] = jalali(row[key])
        return {
            "exported_at": int(time.time()),
            "customer": {"username": cust["username"],
                         "email": cust["email"],
                         "status": cust["status"],
                         "created_at": cust["created_at"],
                         "created_at_jalali": jalali(cust["created_at"]),
                         "wallet_balance_toman":
                             cust["wallet_balance_toman"],
                         "lifetime_spent_toman":
                             cust["lifetime_spent_toman"],
                         "invite_code": cust.get("invite_code")},
            "orders": orders, "wallet_ledger": ledger,
            "subscriptions": subs, "trials": trials,
            "invite_commissions": commissions, "tickets": tickets,
            "devices": devices,
        }

    def delete_customer_account(self, customer_id: int, password="",
                                actor="", reason="", force=False,
                                now=None) -> dict:
        """Account deletion (spec §3.11): subscription cut on the main
        panel via outbox, every session/device/token revoked, Gmail +
        device hashes kept (hashed only) so the free trial cannot be
        farmed by delete-and-re-register, finance rows stay anonymised
        for accounting. The customer is told exactly this on the page.
        """
        now = now or int(time.time())
        s = self.settings()
        if not s["account_deletion_enabled"] and not force:
            raise ShopError("حذف حساب در تنظیمات خاموش است.", 403)
        cust = self.customer(customer_id)
        if not cust or cust["status"] == "deleted":
            raise ShopError("حساب پیدا نشد یا قبلاً حذف شده.", 404)
        if not actor and s["account_deletion_requires_password"]:
            if not check_password(password or "", cust["password_hash"]):
                raise ShopError("رمز درست نیست؛ حذف حساب انجام نشد.", 401)
        if not force:
            if s["account_deletion_block_if_wallet_balance"] and \
                    int(cust["wallet_balance_toman"] or 0) > 0:
                raise ShopError(
                    "موجودی کیف پول داری؛ اول تکلیف پول را با پشتیبانی "
                    "روشن کن، بعد حساب حذف می‌شود.")
            if s["account_deletion_block_if_pending_order"]:
                with self.store.conn() as c:
                    pending = c.execute(
                        "SELECT COUNT(*) n FROM orders"
                        " WHERE customer_id=? AND status IN"
                        " ('awaiting_receipt','awaiting_review')",
                        (customer_id,)).fetchone()["n"]
                if pending:
                    raise ShopError(
                        "سفارش در انتظار بررسی داری؛ اول آن را تمام یا "
                        "لغو کن، بعد حساب حذف می‌شود.")
        email_hash = self._hash_signal(
            "email", canonical_email(cust["email"]))
        with self.store.lock, self.store.conn() as c:
            trial_used = c.execute(
                "SELECT COUNT(*) n FROM trial_ledger WHERE customer_id=?"
                " AND status IN ('active','pending_activation','ended',"
                "'converted','daily_capped')",
                (customer_id,)).fetchone()["n"]
            device_hashes = {r[0] for r in c.execute(
                "SELECT device_hash FROM trial_ledger"
                " WHERE customer_id=? AND device_hash IS NOT NULL",
                (customer_id,))}
            device_hashes |= {r[0] for r in c.execute(
                "SELECT device_hash FROM app_devices"
                " WHERE customer_id=?", (customer_id,))}
            # cut every live subscription on the main panel (outbox)
            subs = [dict(r) for r in c.execute(
                "SELECT * FROM subscriptions WHERE customer_id=?"
                " AND status IN ('active','pending_activation',"
                "'daily_capped')", (customer_id,))]
            for sub in subs:
                c.execute(
                    "UPDATE subscriptions SET status='expired',"
                    "expires_at=?,updated_at=? WHERE id=?",
                    (now, now, sub["id"]))
                self._enqueue_apply(
                    c, sub, data_limit=sub["volume_bytes"], expire=now,
                    status="disabled", kind="account_deleted")
            # revoke every session/token/device/link
            for q in ("DELETE FROM customer_sessions"
                      " WHERE customer_id=?",
                      "DELETE FROM telegram_links WHERE customer_id=?",
                      "DELETE FROM notices WHERE customer_id=?"):
                c.execute(q, (customer_id,))
            c.execute(
                "UPDATE app_sessions SET revoked_at=?,"
                "revoked_reason='account_deleted'"
                " WHERE customer_id=? AND revoked_at IS NULL",
                (now, customer_id))
            c.execute(
                "UPDATE app_devices SET revoked_at=?,"
                "revoked_reason='account_deleted'"
                " WHERE customer_id=? AND revoked_at IS NULL",
                (now, customer_id))
            c.execute(
                "UPDATE app_config_grants SET used_at=?"
                " WHERE customer_id=? AND used_at IS NULL",
                (now, customer_id))
            # reseller role + links end; their customers are NOT cut
            c.execute("DELETE FROM reseller_plans"
                      " WHERE reseller_customer_id=?", (customer_id,))
            c.execute("DELETE FROM resellers WHERE customer_id=?",
                      (customer_id,))
            c.execute(
                "UPDATE reseller_links SET status='unlinked',"
                "unlinked_at=?,unlinked_by='account_deleted'"
                " WHERE (reseller_customer_id=? OR customer_id=?)"
                " AND status IN ('active','pending')",
                (now, customer_id, customer_id))
            # wallet: only an operator force may zero a balance, and
            # always as a traceable ledger entry, never silently
            balance = int(cust["wallet_balance_toman"] or 0)
            if balance:
                self._ledger_post(
                    c, customer_id, -balance, "adjustment",
                    "حذف حساب توسط اپراتور؛ موجودی صفر شد: "
                    + (reason or "بدون دلیل"),
                    actor=actor or "customer", now=now)
            # receipts/tickets content per settings (hashes stay)
            receipt_files = []
            if s["account_deletion_delete_receipt_files"]:
                receipt_files = [r[0] for r in c.execute(
                    "SELECT path FROM order_receipts WHERE order_id IN"
                    " (SELECT id FROM orders WHERE customer_id=?)",
                    (customer_id,))]
                c.execute(
                    "UPDATE orders SET receipt_path=NULL"
                    " WHERE customer_id=?", (customer_id,))
            ticket_files = []
            if s["account_deletion_delete_ticket_content"]:
                ticket_files = [r[0] for r in c.execute(
                    "SELECT attachment_path FROM support_tickets"
                    " WHERE customer_id=?"
                    " AND attachment_path IS NOT NULL",
                    (customer_id,))]
                c.execute(
                    "UPDATE support_tickets SET message='[حذف‌شده]',"
                    "subject='',operator_reply='',"
                    "attachment_path=NULL WHERE customer_id=?",
                    (customer_id,))
            # anonymise the account row; finance rows keep amounts
            anon = f"deleted-{customer_id}"
            c.execute(
                "UPDATE customers SET email=?,email_canonical=?,"
                "username=?,password_hash=?,status='deleted',"
                "deleted_at=?,invite_code=NULL,app_password_hash=NULL,"
                "app_password_enc=NULL,verify_code_hash=NULL,"
                "reset_code_hash=NULL,reg_device_hash=NULL,"
                "reg_fingerprint_hash=NULL,reg_ip_hash=NULL"
                " WHERE id=?",
                (f"{anon}@deleted.invalid", f"{anon}@deleted.invalid",
                 anon, hash_password(secrets.token_urlsafe(24)), now,
                 customer_id))
            c.execute(
                "INSERT INTO deleted_identities(email_hash,"
                "username_hash,trial_used,device_hash_count,actor,"
                "reason,deleted_at) VALUES(?,?,?,?,?,?,?)",
                (email_hash,
                 self._hash_signal("username", cust["username"]),
                 1 if trial_used else 0, len(device_hashes),
                 actor or "customer", (reason or "")[:300], now))
        for rel in receipt_files + ticket_files:
            if rel:
                path = (self.store.data_dir / rel).resolve()
                if self.store.data_dir.resolve() in path.parents:
                    path.unlink(missing_ok=True)
        self.store.audit(actor or cust["username"],
                         "customer.account_deleted",
                         f"customer={customer_id} "
                         f"trial_used={bool(trial_used)} "
                         f"subs_cut={len(subs)}")
        return {"deleted": True, "customer_id": customer_id,
                "subscriptions_cut": len(subs),
                "trial_used": bool(trial_used),
                "message_fa": "حسابت حذف شد و اشتراکت قطع شد. رکوردهای "
                              "مالی به‌صورت ناشناس برای حسابداری "
                              "می‌مانند و هش جیمیل/دستگاه فقط برای "
                              "جلوگیری از تست رایگان دوباره نگه "
                              "داشته می‌شود."}

    def deleted_trial_block(self, customer: dict) -> bool:
        """Hashed trial defence after deletion (spec §3.11): a fresh
        account on the same Gmail cannot farm a second trial."""
        s = self.settings()
        scope = s["account_deletion_trial_block_scope"]
        if scope == "never":
            return False
        email_hash = self._hash_signal(
            "email", canonical_email(customer["email"]))
        with self.store.conn() as c:
            row = c.execute(
                "SELECT trial_used FROM deleted_identities"
                " WHERE email_hash=? ORDER BY id DESC LIMIT 1",
                (email_hash,)).fetchone()
        if not row:
            return False
        return scope == "always" or bool(row["trial_used"])


    def on_outbox_done(self, row, payload, result):
        meta = payload.get("_meta") or {}
        if row["kind"] != "apply_subscription" or not meta:
            return
        now = int(time.time())
        with self.store.lock, self.store.conn() as c:
            if meta.get("subscription_id"):
                c.execute(
                    "UPDATE subscriptions SET status='active',"
                    "used_bytes=?,main_status=?,main_expire=?,updated_at=?"
                    " WHERE id=?",
                    (result.get("used_traffic") or 0, result.get("status"),
                     result.get("expire"), now, meta["subscription_id"]))
            if meta.get("bulk_item_id"):
                c.execute(
                    "UPDATE reseller_order_items SET status='done',"
                    "updated_at=? WHERE id=?",
                    (now, meta["bulk_item_id"]))
                remaining = c.execute(
                    "SELECT COUNT(*) n FROM reseller_order_items"
                    " WHERE order_id=? AND status<>'done'",
                    (meta["order_id"],)).fetchone()["n"]
                if not remaining:
                    c.execute(
                        "UPDATE orders SET activation_state='done',"
                        "updated_at=? WHERE id=?", (now, meta["order_id"]))
            elif meta.get("order_id"):
                c.execute(
                    "UPDATE orders SET activation_state='done',updated_at=?"
                    " WHERE id=?", (now, meta["order_id"]))
            if meta.get("customer_id") and meta.get("order_id"):
                self.notice(c, meta["customer_id"], "activated",
                            "اشتراکت فعال شد ✓",
                            "حالا می‌توانی وصل شوی.",
                            dedupe_key=f"activated:{meta['order_id']}",
                            now=now)
            if meta.get("trial_ledger_id"):
                c.execute(
                    "UPDATE trial_ledger SET status='active',updated_at=?"
                    " WHERE id=? AND status IN"
                    " ('pending_activation','activation_failed')",
                    (now, meta["trial_ledger_id"]))
                if meta.get("customer_id"):
                    self.notice(
                        c, meta["customer_id"], "trial_activated",
                        "تست رایگانت فعال شد ✓",
                        "حالا می‌توانی وصل شوی؛ تست فقط یک‌بار برای هر "
                        "گوشی است.",
                        dedupe_key=f"trial-activated:"
                                   f"{meta['trial_ledger_id']}", now=now)

    def on_outbox_failed(self, row, payload, final, error):
        meta = payload.get("_meta") or {}
        if row["kind"] != "apply_subscription" or not meta or not final:
            return
        now = int(time.time())
        with self.store.lock, self.store.conn() as c:
            if meta.get("bulk_item_id"):
                c.execute(
                    "UPDATE reseller_order_items SET status='failed',"
                    "updated_at=? WHERE id=?",
                    (now, meta["bulk_item_id"]))
                c.execute(
                    "UPDATE orders SET activation_state='partial_failed',"
                    "updated_at=? WHERE id=?", (now, meta["order_id"]))
            elif meta.get("order_id"):
                c.execute(
                    "UPDATE orders SET activation_state='failed',updated_at=?"
                    " WHERE id=?", (now, meta["order_id"]))
            if meta.get("subscription_id"):
                c.execute(
                    "UPDATE subscriptions SET status='activation_failed',"
                    "updated_at=? WHERE id=? AND status='pending_activation'",
                    (now, meta["subscription_id"]))
            if meta.get("trial_ledger_id"):
                # no service was delivered, so this does NOT burn the
                # phone's one trial: activation_failed is not counted,
                # the customer may claim again (attempts are rate-capped)
                c.execute(
                    "UPDATE trial_ledger SET status='activation_failed',"
                    "updated_at=? WHERE id=? AND status="
                    "'pending_activation'",
                    (now, meta["trial_ledger_id"]))
        self.store.audit("system", "activation.failed",
                         f"outbox {row['id']}: {error[:200]}")

    # ------------------------------------------------------ maintenance
    def _enqueue_apply(self, conn, sub, *, data_limit, expire, status,
                       reset=False, kind="maintenance"):
        if status == "active" and kind != "reseller_reactivate":
            row = conn.execute(
                "SELECT reseller_cut FROM subscriptions WHERE id=?",
                (sub["id"],)).fetchone()
            if row and row["reseller_cut"]:
                status = "disabled"  # full-disable cut wins over
                # renewal/grace/daily-release until reactivation
        payload = {"username": sub["main_username"],
                   "service_id": sub["service_id"],
                   "data_limit": data_limit, "expire": expire,
                   "device_limit": sub["device_limit"], "status": status,
                   "reset_usage": reset,
                   "_meta": {"subscription_id": sub["id"],
                             "customer_id": sub["customer_id"],
                             "kind": kind,
                             "note": "sales-panel"}}
        return self.worker.enqueue("apply_subscription", payload, conn=conn)

    def _effective_grace(self, sub):
        s = self.settings()
        plan = self.plan(sub["plan_id"]) if sub.get("plan_id") else None
        if s["grace_per_plan_override"] and plan and (
                plan.get("grace_days") is not None
                or plan.get("grace_gb") is not None):
            return (float(plan.get("grace_days") or 0),
                    float(plan.get("grace_gb") or 0))
        if s["grace_enabled"]:
            return float(s["grace_days"]), float(s["grace_gb"])
        return 0.0, 0.0

    def maintenance(self, now=None) -> dict:
        """Order expiry, expiry/volume warnings, grace, daily cap and
        scheduled plan changes. Runs every minute from the worker and
        after sync; every main-panel change goes through the outbox."""
        now = now or int(time.time())
        s = self.settings()
        try:
            self.scheduled_backup_tick(now)
        except Exception:
            pass  # backup failure is recorded + alerted in the tick
        retention = int(s["audit_retention_days"])
        if retention:
            with self.store.lock, self.store.conn() as c:
                c.execute("DELETE FROM audit WHERE created_at<?",
                          (now - retention * 86400,))
        stats = {"orders_expired": self.expire_orders(now), "warnings": 0,
                 "grace": 0, "daily_capped": 0, "daily_released": 0,
                 "plan_changes": 0, "trial_ended": 0,
                 "invite_settled": self.settle_invite_commissions(
                     now=now)["settled_count"]}
        try:
            tz = ZoneInfo(s["timezone"])
        except Exception:
            tz = ZoneInfo("Asia/Tehran")
        import datetime as _dt

        today = _dt.datetime.fromtimestamp(now, tz).strftime("%Y-%m-%d")
        with self.store.conn() as c:
            subs = [dict(r) for r in c.execute(
                "SELECT * FROM subscriptions WHERE status IN"
                " ('active','pending_activation','activation_failed',"
                "'expired','limited')"
                " ORDER BY id")]
            # latest subscription per customer only
            latest = {}
            for sub in subs:
                latest[sub["customer_id"]] = sub
            subs = list(latest.values())
        for sub in subs:
            if sub["status"] != "active":
                continue
            state = self.subscription_state(sub, now)
            remaining = (sub["expires_at"] or now) - now
            is_trial = bool(sub.get("is_trial"))
            # trial ending warning (hours, not the paid day thresholds:
            # a 2-day trial must not warn the moment it starts)
            if is_trial and state in ("active", "daily_capped"):
                warn_hours = int(s["trial_warning_hours"])
                if warn_hours and 0 < remaining <= warn_hours * 3600:
                    with self.store.lock, self.store.conn() as c:
                        before = c.total_changes
                        self.notice(
                            c, sub["customer_id"], "trial_warning",
                            "تست رایگانت رو به پایان است",
                            f"{max(remaining // 3600, 0)} ساعت مانده؛ "
                            "برای قطع نشدن یک پلن بخر.",
                            dedupe_key=f"trial-warning:{sub['id']}:"
                                       f"{sub['expires_at']}", now=now)
                        if c.total_changes > before:
                            stats["warnings"] += 1
            # expiry warnings (configurable thresholds + channels)
            thresholds = [] if is_trial else sorted(
                {int(x) for x in s["expiry_warning_days"]}, reverse=True)
            for idx, days in enumerate(thresholds):
                lower = thresholds[idx + 1] if idx + 1 < len(thresholds) else -1
                if lower * 86400 < remaining <= days * 86400:
                    key = f"expiry:{sub['id']}:{days}:{sub['expires_at']}"
                    with self.store.lock, self.store.conn() as c:
                        before = c.total_changes
                        self.notice(
                            c, sub["customer_id"], "expiry_warning",
                            "اشتراکت رو به پایان است",
                            f"{max(remaining // 86400, 0)} روز و "
                            f"{(remaining % 86400) // 3600} ساعت مانده؛ "
                            "برای قطع نشدن تمدید کن.",
                            dedupe_key=key, now=now)
                        if c.total_changes > before:
                            stats["warnings"] += 1
                            if s["notify_via_email"]:
                                cust = self.customer(sub["customer_id"])
                                if cust:
                                    self.send_email(
                                        cust["email"], "هشدار انقضای اشتراک",
                                        "اشتراکت رو به پایان است؛ "
                                        "برای قطع نشدن تمدید کن.")
            # volume warning
            pct = int(s["volume_warning_percent"])
            if pct and sub["volume_bytes"] and sub["used_bytes"] >= \
                    sub["volume_bytes"] * pct / 100 \
                    and sub.get("volume_warned_for") != sub["volume_bytes"]:
                with self.store.lock, self.store.conn() as c:
                    self.notice(c, sub["customer_id"], "volume_warning",
                                "حجمت رو به اتمام است",
                                f"{pct}٪ حجم مصرف شده؛ افزودن حجم یا "
                                "تمدید کن.", dedupe_key=(
                                    f"volume:{sub['id']}:{sub['volume_bytes']}"),
                                now=now)
                    c.execute("UPDATE subscriptions SET volume_warned_for=?"
                              " WHERE id=?", (sub["volume_bytes"], sub["id"]))
                stats["warnings"] += 1
            # scheduled plan change at period end
            if sub.get("pending_plan_json") and sub["expires_at"] \
                    and now >= sub["expires_at"]:
                snap = json.loads(sub["pending_plan_json"])
                fake_order = {"kind": "plan_change", "renewal_mode": "add"}
                terms = self._activation_terms(fake_order, sub, snap,
                                               sub["expires_at"])
                with self.store.lock, self.store.conn() as c:
                    c.execute(
                        "UPDATE subscriptions SET plan_id=?,service_id=?,"
                        "volume_bytes=?,daily_cap_bytes=?,device_limit=?,"
                        "expires_at=?,status='pending_activation',"
                        "daily_suspended=0,grace_until=NULL,"
                        "pending_plan_json=NULL,is_trial=0,"
                        "trial_ledger_id=NULL,updated_at=? WHERE id=?",
                        (snap["plan_id"], snap["service_id"],
                         terms["volume_bytes"], snap["daily_cap_bytes"],
                         snap["device_limit"], terms["expires_at"], now,
                         sub["id"]))
                    payload = {"username": sub["main_username"],
                               "service_id": snap["service_id"],
                               "data_limit": terms["volume_bytes"],
                               "expire": terms["expires_at"],
                               "device_limit": snap["device_limit"],
                               "status": "active", "reset_usage": False,
                               "_meta": {"subscription_id": sub["id"],
                                         "customer_id": sub["customer_id"],
                                         "order_id": sub.get("pending_order_id"),
                                         "kind": "plan_change",
                                         "note": "sales-panel plan change"}}
                    self.worker.enqueue("apply_subscription", payload, conn=c)
                    if sub.get("pending_order_id"):
                        c.execute(
                            "UPDATE orders SET activation_state='queued',"
                            "updated_at=? WHERE id=?",
                            (now, sub["pending_order_id"]))
                    self.notice(c, sub["customer_id"], "plan_changed",
                                "پلن تازه‌ات شروع شد", snap["name"], now=now)
                stats["plan_changes"] += 1
                continue
            # grace after expiry / volume end (trials get none unless the
            # operator explicitly enabled trial grace)
            if state in ("expired", "limited"):
                grace_days, grace_gb = self._effective_grace(sub)
                if is_trial and not s["trial_grace_enabled"]:
                    grace_days, grace_gb = 0, 0
                if (grace_days > 0 or grace_gb > 0) and \
                        sub.get("grace_for_expires_at") != sub["expires_at"]:
                    grace_until = now + int(grace_days * 86400) \
                        if grace_days > 0 else sub["expires_at"]
                    new_limit = sub["volume_bytes"]
                    if grace_gb > 0 and new_limit is not None:
                        new_limit = new_limit + int(grace_gb * GIB)
                    with self.store.lock, self.store.conn() as c:
                        c.execute(
                            "UPDATE subscriptions SET grace_until=?,"
                            "grace_for_expires_at=?,updated_at=? WHERE id=?",
                            (grace_until, sub["expires_at"], now, sub["id"]))
                        self._enqueue_apply(
                            c, sub, data_limit=new_limit, expire=grace_until,
                            status="active", kind="grace")
                        self.notice(c, sub["customer_id"], "grace",
                                    "مهلت اضافه فعال شد",
                                    "اشتراکت تمام شده ولی مهلت کوچکی داری؛ "
                                    "زود تمدید کن.", now=now)
                    stats["grace"] += 1
                    continue
                with self.store.lock, self.store.conn() as c:
                    c.execute("UPDATE subscriptions SET status=?,updated_at=?"
                              " WHERE id=?", (state, now, sub["id"]))
                    if is_trial:
                        # trial end (spec §3.2.6): ledger closed, clear
                        # message + plan suggestion, conversion counted
                        # later if they buy
                        if sub.get("trial_ledger_id"):
                            c.execute(
                                "UPDATE trial_ledger SET status='ended',"
                                "ended_at=?,updated_at=? WHERE id=? AND"
                                " status IN ('pending_activation','active')",
                                (now, now, sub["trial_ledger_id"]))
                        self.notice(
                            c, sub["customer_id"], "trial_ended",
                            "تست رایگانت تمام شد",
                            "امیدواریم راضی بوده باشی؛ برای ادامه یک پلن "
                            "بخر، حسابت و یوزرنیمت سر جایش است.",
                            dedupe_key=f"trial-ended:{sub['id']}:"
                                       f"{sub['expires_at']}", now=now)
                        stats["trial_ended"] += 1
                    else:
                        self.notice(c, sub["customer_id"], state,
                                    "اشتراکت تمام شد",
                                    "برای ادامه تمدید کن؛ حسابت و سابقه‌ات "
                                    "سر جایش است.",
                                    dedupe_key=f"{state}:{sub['id']}:"
                                               f"{sub['expires_at']}",
                                    now=now)
                continue
            # daily cap (Tehran day by default, settings timezone)
            cap = int(sub["daily_cap_bytes"] or 0)
            if cap > 0 and state in ("active", "daily_capped"):
                if sub.get("daily_date") != today:
                    with self.store.lock, self.store.conn() as c:
                        c.execute(
                            "UPDATE subscriptions SET daily_date=?,"
                            "daily_baseline_used=?,updated_at=? WHERE id=?",
                            (today, sub["used_bytes"], now, sub["id"]))
                        if sub.get("daily_suspended"):
                            c.execute(
                                "UPDATE subscriptions SET daily_suspended=0"
                                " WHERE id=?", (sub["id"],))
                            self._enqueue_apply(
                                c, sub, data_limit=sub["volume_bytes"],
                                expire=sub["expires_at"], status="active",
                                kind="daily_release")
                            stats["daily_released"] += 1
                    continue
                baseline = sub["daily_baseline_used"] or 0
                if sub["used_bytes"] < baseline:  # usage was reset
                    baseline = sub["used_bytes"]
                    with self.store.lock, self.store.conn() as c:
                        c.execute(
                            "UPDATE subscriptions SET daily_baseline_used=?"
                            " WHERE id=?", (baseline, sub["id"]))
                if not sub.get("daily_suspended") and \
                        sub["used_bytes"] - baseline >= cap:
                    with self.store.lock, self.store.conn() as c:
                        c.execute(
                            "UPDATE subscriptions SET daily_suspended=1,"
                            "updated_at=? WHERE id=?", (now, sub["id"]))
                        self._enqueue_apply(
                            c, sub, data_limit=sub["volume_bytes"],
                            expire=sub["expires_at"], status="disabled",
                            kind="daily_cap")
                        self.notice(c, sub["customer_id"], "daily_cap",
                                    "سقف روزانه تمام شد",
                                    "فردا خودکار وصل می‌شوی؛ حجم کلی‌ات "
                                    "سر جایش است.",
                                    dedupe_key=f"daily:{sub['id']}:{today}",
                                    now=now)
                    stats["daily_capped"] += 1
        return stats


# ------------------------------------------------- section 7: telegram
# Spec §7/§5: the bot + mini-app are channels on the SAME customer /
# plan / order / trial records — no second sales brain. The bot token
# and the separate operator-alert token are encrypted at rest and never
# logged (the token rides in the Bot API URL path, so URLs are never
# printed either). Polling (getUpdates) keeps install one-click: no
# webhook/domain plumbing for the operator.
class TelegramError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def _scrub_token(text, token=""):
    text = str(text or "")
    if token:
        text = text.replace(token, "***")
    return re.sub(r"bot\d+:[A-Za-z0-9_-]+", "bot***", text)[:400]


class TelegramClient:
    """Minimal Bot API client (stdlib). Base URL is operator-configurable
    (official api.telegram.org by default; a local mock in tests)."""

    def __init__(self, base_url, token, timeout=15):
        self.base_url = (base_url or "https://api.telegram.org").rstrip("/")
        self.token = token or ""
        self.timeout = timeout

    def _check_base(self):
        parsed = urllib.parse.urlparse(self.base_url)
        if parsed.scheme == "https":
            return
        if parsed.scheme == "http" and parsed.hostname in (
                "127.0.0.1", "localhost", "::1"):
            return
        raise TelegramError(0, "آدرس API تلگرام باید HTTPS باشد.")

    def call(self, method, params=None, timeout=None):
        self._check_base()
        url = f"{self.base_url}/bot{self.token}/{method}"
        data = json.dumps(params or {}).encode()
        req = urllib.request.Request(url, data=data, method="POST",
                                     headers={
                                         "Content-Type": "application/json",
                                         "User-Agent": f"sales-panel/{VERSION}"})
        try:
            with urllib.request.urlopen(
                    req, timeout=timeout or self.timeout) as resp:
                payload = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            raw = e.read().decode(errors="replace")
            try:
                payload = json.loads(raw)
                desc = payload.get("description") or raw
            except Exception:
                desc = raw
            raise TelegramError(e.code, _scrub_token(desc, self.token))
        except Exception as e:
            raise TelegramError(0, _scrub_token(
                f"اتصال به تلگرام برقرار نشد: {e}", self.token))
        if not payload.get("ok"):
            raise TelegramError(int(payload.get("error_code") or 0),
                                _scrub_token(payload.get("description")
                                             or "خطای تلگرام", self.token))
        return payload.get("result")

    def download_file(self, file_path, max_bytes=25_000_000) -> bytes:
        self._check_base()
        url = (f"{self.base_url}/file/bot{self.token}/"
               + urllib.parse.quote(str(file_path).lstrip("/"), safe="/"))
        req = urllib.request.Request(url, headers={
            "User-Agent": f"sales-panel/{VERSION}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read(max_bytes + 1)
        except Exception as e:
            raise TelegramError(0, _scrub_token(
                f"دانلود فایل از تلگرام نشد: {e}", self.token))
        if len(data) > max_bytes:
            raise TelegramError(413, "فایل خیلی بزرگ است.")
        return data


def validate_telegram_init_data(init_data, bot_token, max_age_seconds=86400,
                                now=None) -> dict:
    """Telegram WebApp initData validation (official algorithm):
    secret = HMAC_SHA256(key='WebAppData', msg=bot_token); the hash is
    HMAC_SHA256(secret, sorted 'k=v' lines). Forged/stale data is
    refused in Persian; the bot token itself never leaves the server."""
    now = now or int(time.time())
    if not bot_token:
        raise ShopError("ربات هنوز نصب نشده؛ مینی‌اپ بعد از نصب ربات "
                        "از صفحه «ربات تلگرام» فعال می‌شود.", 503)
    pairs = dict(urllib.parse.parse_qsl(str(init_data or ""),
                                         keep_blank_values=True))
    given = pairs.pop("hash", "")
    if not given or "user" not in pairs:
        raise ShopError("امضای ورود مینی‌اپ کامل نیست؛ مینی‌اپ را از "
                        "داخل تلگرام باز کن.", 401)
    check = "\n".join(f"{k}={pairs[k]}" for k in sorted(pairs))
    secret = hmac.new(b"WebAppData", bot_token.encode(),
                      hashlib.sha256).digest()
    expect = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expect, given):
        raise ShopError("امضای ورود مینی‌اپ معتبر نیست.", 401)
    try:
        auth_date = int(pairs.get("auth_date") or 0)
    except ValueError:
        auth_date = 0
    if max_age_seconds and (not auth_date
                            or now - auth_date > int(max_age_seconds)
                            or auth_date - now > 300):
        raise ShopError("نشست مینی‌اپ منقضی شده؛ مینی‌اپ را ببند و "
                        "دوباره از تلگرام باز کن.", 401)
    try:
        user = json.loads(pairs["user"])
    except Exception:
        raise ShopError("اطلاعات کاربر مینی‌اپ خوانا نیست.", 401)
    if not user.get("id"):
        raise ShopError("شناسه کاربر تلگرام در مینی‌اپ نیست.", 401)
    return {"user": user, "auth_date": auth_date,
            "query_id": pairs.get("query_id", ""),
            "start_param": pairs.get("start_param", "")}


STATE_FA = {"none": "اشتراکی نداری", "active": "فعال ✅",
            "pending_activation": "در حال فعال‌سازی ⏳",
            "expired": "منقضی شده ❌", "limited": "حجم تمام شده ❌",
            "grace": "در مهلت اضافه ⚠️",
            "daily_capped": "سقف روزانه تمام شده (فردا وصل می‌شوی)"}


class BotEngine(threading.Thread):
    """Polling bot + operator alerts + scheduled deletes. One daemon
    thread; idle (cheap) until the operator installs a bot."""

    def __init__(self, store: Store, shop: Shop, worker: Worker):
        super().__init__(daemon=True, name="sales-bot")
        self.store, self.shop, self.worker = store, shop, worker
        self.stop_flag = threading.Event()
        self._rate: dict[int, list[float]] = {}
        shop.event_hook = self.on_shop_event

    # ---------------------------------------------------------- config
    def config(self) -> dict:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM bot_config WHERE id=1").fetchone()
        return dict(row) if row else {
            "token_enc": None, "admin_telegram_id": None,
            "alert_token_enc": None, "alert_chat_id": None, "bot_id": None,
            "bot_name": "", "bot_username": "", "desired_running": 0,
            "status": "not_installed", "last_error": "",
            "last_update_id": 0, "last_poll_at": None,
            "installed_at": None, "updated_at": None}

    def _save_config(self, **fields):
        fields["updated_at"] = int(time.time())
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT OR IGNORE INTO bot_config(id) VALUES(1)")
            sets = ",".join(f"{k}=?" for k in fields)
            c.execute(f"UPDATE bot_config SET {sets} WHERE id=1",
                      tuple(fields.values()))

    def token(self) -> str:
        cfg = self.config()
        if not cfg.get("token_enc"):
            return ""
        try:
            return decrypt_secret(self.store.key, cfg["token_enc"])
        except Exception:
            return ""

    def alert_token(self) -> str:
        cfg = self.config()
        if cfg.get("alert_token_enc"):
            try:
                return decrypt_secret(self.store.key, cfg["alert_token_enc"])
            except Exception:
                return ""
        return self.token()

    def client(self, token=None, timeout=15) -> TelegramClient:
        s = self.store.get_settings()
        return TelegramClient(s["bot_api_base_url"],
                              token if token is not None else self.token(),
                              timeout=timeout)

    def installed(self) -> bool:
        return bool(self.config().get("token_enc"))

    def _event(self, kind, telegram_user_id=None, customer_id=None,
               detail=""):
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT INTO bot_events(kind,telegram_user_id,"
                      "customer_id,detail,created_at) VALUES(?,?,?,?,?)",
                      (kind, telegram_user_id, customer_id,
                       str(detail)[:200], int(time.time())))

    # ---------------------------------------------------------- install
    def install(self, token, admin_telegram_id, operator="") -> dict:
        """One-click install: verify the token with getMe FIRST; an
        invalid token is refused in Persian and nothing is stored."""
        token = (token or "").strip()
        if not re.fullmatch(r"\d{5,}:[A-Za-z0-9_-]{20,}", token):
            raise ShopError("توکن ربات درست نیست؛ توکن را دقیقاً همان‌طور "
                            "که BotFather داده وارد کن (عدد، دونقطه، حروف).")
        try:
            admin_id = int(str(admin_telegram_id).strip())
        except (TypeError, ValueError):
            raise ShopError("آیدی عددی ادمین تلگرام را وارد کن "
                            "(از ربات‌هایی مثل @userinfobot بگیر).")
        if admin_id <= 0:
            raise ShopError("آیدی عددی ادمین تلگرام را وارد کن.")
        s = self.store.get_settings()
        try:
            me = self.client(token=token, timeout=12).call("getMe")
        except TelegramError as e:
            if e.status in (401, 404):
                raise ShopError("تلگرام این توکن را قبول نکرد؛ توکن را "
                                "از BotFather دوباره چک کن و دقیق وارد کن.")
            raise ShopError(f"بررسی توکن در تلگرام نشد: {e}")
        if not isinstance(me, dict) or not me.get("is_bot"):
            raise ShopError("این توکن مال یک ربات تلگرام نیست.")
        now = int(time.time())
        keep_offset = 0
        if str(me.get("id")) == self._state_get("last_bot_id"):
            try:
                keep_offset = int(
                    self._state_get("last_update_id") or 0)
            except ValueError:
                keep_offset = 0
        self._save_config(
            last_update_id=keep_offset,
            token_enc=encrypt_secret(self.store.key, token),
            admin_telegram_id=admin_id, bot_id=me.get("id"),
            bot_name=me.get("first_name") or "",
            bot_username=me.get("username") or "",
            desired_running=1 if s["bot_autostart"] else 0,
            status="running" if s["bot_autostart"] else "stopped",
            last_error="", installed_at=now)
        # polling mode: make sure no old webhook eats the updates
        try:
            self.client(token=token, timeout=10).call(
                "deleteWebhook", {"drop_pending_updates": False})
        except TelegramError:
            pass
        self.store.audit(operator or "operator", "bot.install",
                         f"@{me.get('username') or ''} admin={admin_id}")
        self._event("installed", detail=f"@{me.get('username') or ''}")
        self.queue_alert("bot_installed",
                         f"🤖 ربات فروش نصب شد: {me.get('first_name') or ''}"
                         f" (@{me.get('username') or ''})")
        return self.public_status()

    def set_running(self, running, operator="") -> dict:
        if not self.installed():
            raise ShopError("اول ربات را با توکن و آیدی ادمین نصب کن.", 409)
        if running:
            try:
                me = self.client(timeout=12).call("getMe")
                self._save_config(bot_id=me.get("id"),
                                  bot_name=me.get("first_name") or "",
                                  bot_username=me.get("username") or "")
            except TelegramError as e:
                self._save_config(desired_running=0, status="error",
                                  last_error=_scrub_token(str(e),
                                                          self.token()))
                raise ShopError(f"ربات روشن نشد: {e}")
        self._save_config(desired_running=1 if running else 0,
                          status="running" if running else "stopped",
                          last_error="")
        self.store.audit(operator or "operator",
                         "bot.start" if running else "bot.stop")
        return self.public_status()

    def restart(self, operator="") -> dict:
        self.set_running(False, operator)
        result = self.set_running(True, operator)
        self.store.audit(operator or "operator", "bot.restart")
        return result

    def delete(self, operator="", purge_links=False) -> dict:
        cfg = self.config()
        if cfg.get("bot_id"):
            self._state_set("last_bot_id", cfg["bot_id"])
            self._state_set("last_update_id",
                            int(cfg.get("last_update_id") or 0))
        self._save_config(token_enc=None, admin_telegram_id=None,
                          alert_token_enc=None, alert_chat_id=None,
                          bot_id=None, bot_name="", bot_username="",
                          desired_running=0, status="not_installed",
                          last_error="", last_update_id=0,
                          last_poll_at=None, installed_at=None)
        if purge_links:
            with self.store.lock, self.store.conn() as c:
                c.execute("DELETE FROM telegram_links")
                c.execute("DELETE FROM bot_sessions")
        self.store.audit(operator or "operator", "bot.delete",
                         f"@{cfg.get('bot_username') or ''} "
                         f"purge_links={bool(purge_links)}")
        return self.public_status()

    def set_alert_config(self, alert_token, alert_chat_id, operator=""):
        fields = {}
        if alert_token:
            alert_token = alert_token.strip()
            if not re.fullmatch(r"\d{5,}:[A-Za-z0-9_-]{20,}", alert_token):
                raise ShopError("توکن ربات هشدار درست نیست.")
            try:
                me = self.client(token=alert_token, timeout=12).call("getMe")
            except TelegramError as e:
                raise ShopError(f"توکن ربات هشدار در تلگرام قبول نشد: {e}")
            if not me.get("is_bot"):
                raise ShopError("توکن هشدار مال یک ربات نیست.")
            fields["alert_token_enc"] = encrypt_secret(self.store.key,
                                                       alert_token)
            fields["_alert_bot"] = me.get("username") or ""
        if alert_chat_id not in (None, ""):
            try:
                fields["alert_chat_id"] = int(str(alert_chat_id).strip())
            except ValueError:
                raise ShopError("آیدی چت هشدار باید عدد باشد.")
        alert_bot = fields.pop("_alert_bot", "")
        if fields:
            self._save_config(**fields)
        self.store.audit(operator or "operator", "bot.alert_config",
                         f"alert_bot=@{alert_bot}" if alert_bot else "")
        return self.public_status()

    def clear_alert_token(self, operator=""):
        self._save_config(alert_token_enc=None)
        self.store.audit(operator or "operator", "bot.alert_token_clear")
        return self.public_status()

    # --------------------------------------------------- backup/restore
    def export_config(self, passphrase="") -> dict:
        """Bot config backup. The token is included ONLY encrypted with
        an operator passphrase (scrypt-derived key); without one the
        backup carries config + settings and restore asks for the
        token again. Plaintext token never leaves the panel."""
        cfg = self.config()
        s = self.store.get_settings()
        data = {"kind": "sales-bot-backup", "version": 1,
                "exported_at": int(time.time()),
                "admin_telegram_id": cfg.get("admin_telegram_id"),
                "alert_chat_id": cfg.get("alert_chat_id"),
                "bot_id": cfg.get("bot_id"),
                "last_update_id": int(cfg.get("last_update_id") or 0),
                "bot_username": cfg.get("bot_username") or "",
                "bot_name": cfg.get("bot_name") or "",
                "settings": {k: s[k] for k in s
                             if k.startswith(("bot_", "miniapp_",
                                              "alert_"))
                             or k in ("forced_channel",
                                      "support_username",
                                      "operator_alert_telegram",
                                      "notify_via_bot",
                                      "trial_bot_enabled")},
                "token_encrypted": None, "alert_token_encrypted": None}
        if passphrase:
            key = hashlib.scrypt(passphrase.encode(),
                                 salt=b"sales-bot-backup-v1",
                                 n=16384, r=8, p=1, dklen=32)
            if self.token():
                data["token_encrypted"] = encrypt_secret(key, self.token())
            cfg_alert = cfg.get("alert_token_enc")
            if cfg_alert:
                data["alert_token_encrypted"] = encrypt_secret(
                    key, decrypt_secret(self.store.key, cfg_alert))
        return data

    def import_config(self, data, passphrase="", operator="") -> dict:
        if not isinstance(data, dict) \
                or data.get("kind") != "sales-bot-backup":
            raise ShopError("این فایل بکاپ ربات پنل فروش نیست.")
        settings = {k: v for k, v in (data.get("settings") or {}).items()
                    if k in SETTINGS_SCHEMA}
        if settings:
            self.store.set_settings(settings)
        if data.get("alert_chat_id"):
            self._save_config(alert_chat_id=int(data["alert_chat_id"]))
        token = ""
        if data.get("token_encrypted"):
            if not passphrase:
                raise ShopError("این بکاپ رمز دارد؛ رمز بکاپ را وارد کن "
                                "تا توکن ربات برگردد.")
            key = hashlib.scrypt(passphrase.encode(),
                                 salt=b"sales-bot-backup-v1",
                                 n=16384, r=8, p=1, dklen=32)
            try:
                token = decrypt_secret(key, data["token_encrypted"])
            except Exception:
                raise ShopError("رمز بکاپ درست نیست.")
        if token:
            if data.get("bot_id"):
                self._state_set("last_bot_id", data["bot_id"])
                self._state_set("last_update_id",
                                int(data.get("last_update_id") or 0))
            result = self.install(token, data.get("admin_telegram_id"),
                                  operator=operator)
            if data.get("alert_token_encrypted") and passphrase:
                key = hashlib.scrypt(passphrase.encode(),
                                     salt=b"sales-bot-backup-v1",
                                     n=16384, r=8, p=1, dklen=32)
                try:
                    alert_token = decrypt_secret(
                        key, data["alert_token_encrypted"])
                    self._save_config(alert_token_enc=encrypt_secret(
                        self.store.key, alert_token))
                except Exception:
                    pass
            self.store.audit(operator or "operator", "bot.restore",
                             "with token")
            return result
        self.store.audit(operator or "operator", "bot.restore",
                         "config only, token re-entry needed")
        return self.public_status()

    # ---------------------------------------------------------- status
    def public_status(self) -> dict:
        cfg = self.config()
        with self.store.conn() as c:
            def one(q, args=()):
                return c.execute(q, args).fetchone()["n"]
            counters = {
                "linked_customers": one(
                    "SELECT COUNT(*) n FROM telegram_links"),
                "bot_trials": one(
                    "SELECT COUNT(*) n FROM trial_ledger"
                    " WHERE channel='bot' AND status IN"
                    " ('pending_activation','active','ended','converted')"),
                "bot_trial_attempts": one(
                    "SELECT COUNT(*) n FROM trial_ledger"
                    " WHERE channel='bot'"),
                "bot_orders": one(
                    "SELECT COUNT(*) n FROM orders"
                    " WHERE source_channel='bot'"),
                "miniapp_orders": one(
                    "SELECT COUNT(*) n FROM orders"
                    " WHERE source_channel='miniapp'"),
                "bot_receipts": one(
                    "SELECT COUNT(*) n FROM bot_events"
                    " WHERE kind='receipt'"),
                "open_tickets": one(
                    "SELECT COUNT(*) n FROM support_tickets"
                    " WHERE status='open'"),
                "alerts_pending": one(
                    "SELECT COUNT(*) n FROM operator_alerts"
                    " WHERE status='pending'"),
                "alerts_failed": one(
                    "SELECT COUNT(*) n FROM operator_alerts"
                    " WHERE status='failed'"),
                "alerts_sent": one(
                    "SELECT COUNT(*) n FROM operator_alerts"
                    " WHERE status='sent'"),
            }
            alerts = [dict(r) for r in c.execute(
                "SELECT id,kind,text,status,attempts,last_error,"
                "created_at,sent_at FROM operator_alerts"
                " ORDER BY id DESC LIMIT 20")]
        username = cfg.get("bot_username") or ""
        return {"installed": bool(cfg.get("token_enc")),
                "running": bool(cfg.get("desired_running"))
                and cfg.get("status") == "running",
                "status": cfg.get("status") or "not_installed",
                "bot_id": cfg.get("bot_id"),
                "bot_name": cfg.get("bot_name") or "",
                "bot_username": username,
                "open_url": f"https://t.me/{username}" if username else "",
                "admin_telegram_id": cfg.get("admin_telegram_id"),
                "alert_chat_id": cfg.get("alert_chat_id")
                or cfg.get("admin_telegram_id"),
                "alert_bot_separate": bool(cfg.get("alert_token_enc")),
                "last_error": cfg.get("last_error") or "",
                "last_poll_at": cfg.get("last_poll_at"),
                "installed_at": cfg.get("installed_at"),
                "counters": counters, "recent_alerts": alerts}

    # ---------------------------------------------------------- alerts
    def queue_alert(self, kind, text, dedupe_key=None) -> int | None:
        s = self.store.get_settings()
        if not s["operator_alert_telegram"]:
            return None
        toggle = {"order_created": "alert_new_order",
                  "receipt_uploaded": "alert_new_receipt",
                  "main_disconnect": "alert_main_disconnect",
                  "main_reconnected": "alert_main_disconnect",
                  "outbox_error": "alert_outbox_error",
                  "daily_summary": "alert_daily_summary",
                  "trial_granted": "alert_trial_claimed",
                  "ticket_created": "alert_new_ticket",
                  "backup_failed": "alert_backup_failed",
                  "backup_done": "alert_backup_done"}.get(kind)
        if toggle and not s[toggle]:
            return None
        cfg = self.config()
        if not self.alert_token() or not (
                cfg.get("alert_chat_id") or cfg.get("admin_telegram_id")):
            return None  # no destination yet: never flood a later install
        with self.store.lock, self.store.conn() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO operator_alerts(kind,text,"
                "dedupe_key,created_at) VALUES(?,?,?,?)",
                (kind, str(text)[:3500], dedupe_key, int(time.time())))
            return int(cur.lastrowid) if cur.rowcount else None

    def send_pending_alerts(self, limit=20) -> dict:
        cfg = self.config()
        chat_id = cfg.get("alert_chat_id") or cfg.get("admin_telegram_id")
        token = self.alert_token()
        sent = failed = 0
        if not chat_id or not token:
            return {"sent": 0, "failed": 0, "waiting": True}
        s = self.store.get_settings()
        with self.store.conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM operator_alerts WHERE status='pending'"
                " ORDER BY id LIMIT ?", (limit,))]
        client = self.client(token=token, timeout=12)
        for row in rows:
            try:
                client.call("sendMessage", {"chat_id": chat_id,
                                            "text": row["text"]})
                with self.store.lock, self.store.conn() as c:
                    c.execute("UPDATE operator_alerts SET status='sent',"
                              "attempts=attempts+1,sent_at=?,last_error=''"
                              " WHERE id=?", (int(time.time()), row["id"]))
                sent += 1
            except TelegramError as e:
                attempts = row["attempts"] + 1
                status = "failed" if attempts >= int(
                    s["alert_retry_max"]) else "pending"
                with self.store.lock, self.store.conn() as c:
                    c.execute("UPDATE operator_alerts SET status=?,"
                              "attempts=?,last_error=? WHERE id=?",
                              (status, attempts,
                               _scrub_token(str(e), token), row["id"]))
                failed += 1
        return {"sent": sent, "failed": failed, "waiting": False}

    def test_alert(self, operator="") -> dict:
        alert_id = self.queue_alert(
            "test", "🔔 هشدار آزمایشی پنل فروش: اتصال هشدار اپراتور "
                    "درست کار می‌کند.")
        result = self.send_pending_alerts()
        self.store.audit(operator or "operator", "bot.alert_test",
                         f"sent={result['sent']} failed={result['failed']}")
        if result.get("waiting"):
            raise ShopError("برای هشدار اول ربات را نصب کن و آیدی ادمین "
                            "را وارد کن؛ هشدار در صف ماند.", 409)
        if result["failed"] and not result["sent"]:
            raise ShopError("ارسال هشدار آزمایشی نشد؛ آیدی چت و توکن "
                            "را چک کن (ادمین باید اول ربات را استارت "
                            "کرده باشد).")
        return {"ok": True, "alert_id": alert_id, **result}

    def on_shop_event(self, kind, payload):
        order = payload.get("order") or {}
        if kind == "order_created" and order:
            cust = self.shop.customer(order["customer_id"]) or {}
            snap = json.loads(order.get("plan_snapshot_json") or "{}")
            self.queue_alert(
                "order_created",
                f"🛒 سفارش تازه {order['code']} ({order['kind']})\n"
                f"مشتری: {cust.get('username') or order['customer_id']}\n"
                f"پلن: {snap.get('name') or '—'}\n"
                f"مبلغ کارت‌به‌کارت: {fmt_toman(order['amount_toman'])} تومان"
                f" — وضعیت: {order['status']}"
                f" — مسیر: {payload.get('source_channel') or 'web'}",
                dedupe_key=f"order-created:{order['id']}")
        elif kind == "receipt_uploaded" and order:
            cust = self.shop.customer(order["customer_id"]) or {}
            dup = payload.get("duplicate_of")
            self.queue_alert(
                "receipt_uploaded",
                f"🧾 رسید تازه برای سفارش {order['code']}\n"
                f"مشتری: {cust.get('username') or order['customer_id']}\n"
                f"مبلغ: {fmt_toman(order['amount_toman'])} تومان"
                + (f"\n⚠️ رسید تکراری سفارش #{dup}" if dup else "")
                + "\nدر صفحه سفارش‌ها تأیید/رد کن.",
                dedupe_key=f"receipt:{order['id']}:"
                           f"{order.get('receipt_uploaded_at')}")
        elif kind == "trial_granted":
            cust = self.shop.customer(payload.get("customer_id")) or {}
            self.queue_alert(
                "trial_granted",
                f"🎁 تست رایگان تازه: {cust.get('username') or ''}"
                f" (مسیر: {payload.get('channel') or ''})")
        elif kind == "ticket_created":
            ticket = payload.get("ticket") or {}
            self.queue_alert(
                "ticket_created",
                f"🆘 تیکت پشتیبانی #{ticket.get('id')} "
                f"({ticket.get('username') or 'مهمان'}، "
                f"{ticket.get('channel') or ''}):\n"
                f"{(ticket.get('message') or '')[:500]}",
                dedupe_key=f"ticket:{ticket.get('id')}")
        elif kind in ("order_approved", "order_rejected") and order:
            self.notify_customer(
                order["customer_id"],
                "✅ سفارشت تأیید شد و اشتراکت در حال فعال‌سازی است.\n"
                f"کد سفارش: {order['code']}" if kind == "order_approved"
                else "❌ رسید سفارشت تأیید نشد.\n"
                     f"کد سفارش: {order['code']}\n"
                     f"دلیل: {order.get('reject_reason') or '—'}\n"
                     "می‌توانی رسید تازه همین‌جا بفرستی.")
            if kind == "order_rejected":
                self._set_session_by_customer(
                    order["customer_id"], "awaiting_receipt",
                    {"order_id": order["id"]})
        elif kind == "ticket_replied":
            ticket = payload.get("ticket") or {}
            if ticket.get("customer_id") and ticket.get("operator_reply"):
                self.notify_customer(
                    ticket["customer_id"],
                    f"💬 پاسخ پشتیبانی (تیکت #{ticket['id']}):\n"
                    f"{ticket['operator_reply']}")

    def notify_customer(self, customer_id, text) -> bool:
        s = self.store.get_settings()
        if not s["notify_via_bot"] or not self.installed():
            return False
        link = self.link_for_customer(customer_id)
        if not link:
            return False
        try:
            self.client(timeout=12).call(
                "sendMessage", {"chat_id": link["chat_id"] or
                                link["telegram_user_id"], "text": text})
            return True
        except TelegramError:
            return False

    # ---------------------------------------------------------- links
    def link_for_telegram(self, telegram_user_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM telegram_links"
                            " WHERE telegram_user_id=?",
                            (telegram_user_id,)).fetchone()
        return dict(row) if row else None

    def link_for_customer(self, customer_id) -> dict | None:
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM telegram_links"
                            " WHERE customer_id=?",
                            (customer_id,)).fetchone()
        return dict(row) if row else None

    def link_customer(self, telegram_user, chat_id, customer_id,
                      miniapp_device=""):
        now = int(time.time())
        device_enc = encrypt_secret(self.store.key, miniapp_device) \
            if miniapp_device else None
        device_hash = self.shop._hash_signal("device", miniapp_device)
        with self.store.lock, self.store.conn() as c:
            c.execute(
                "INSERT INTO telegram_links(telegram_user_id,customer_id,"
                "chat_id,tg_username,first_name,miniapp_device_enc,"
                "miniapp_device_hash,linked_at,last_seen_at)"
                " VALUES(?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(telegram_user_id) DO UPDATE SET"
                " customer_id=excluded.customer_id,chat_id=excluded.chat_id,"
                " tg_username=excluded.tg_username,"
                " first_name=excluded.first_name,"
                " miniapp_device_enc=COALESCE(excluded.miniapp_device_enc,"
                " telegram_links.miniapp_device_enc),"
                " miniapp_device_hash=COALESCE(excluded.miniapp_device_hash,"
                " telegram_links.miniapp_device_hash),"
                " last_seen_at=excluded.last_seen_at",
                (telegram_user["id"], customer_id, chat_id,
                 telegram_user.get("username") or "",
                 telegram_user.get("first_name") or "",
                 device_enc, device_hash, now, now))
        self._event("linked", telegram_user["id"], customer_id)

    def unlink(self, telegram_user_id):
        with self.store.lock, self.store.conn() as c:
            c.execute("DELETE FROM telegram_links"
                      " WHERE telegram_user_id=?", (telegram_user_id,))
            c.execute("DELETE FROM bot_sessions"
                      " WHERE telegram_user_id=?", (telegram_user_id,))
        self._event("unlinked", telegram_user_id)

    def remember_miniapp_device(self, telegram_user, chat_id, device_id):
        if not device_id:
            return
        link = self.link_for_telegram(telegram_user["id"])
        if link:
            self.link_customer(telegram_user,
                               chat_id or link.get("chat_id"),
                               link["customer_id"],
                               miniapp_device=device_id)

    def _miniapp_device(self, link) -> str:
        if link and link.get("miniapp_device_enc"):
            try:
                return decrypt_secret(self.store.key,
                                      link["miniapp_device_enc"])
            except Exception:
                return ""
        return ""

    # ---------------------------------------------------------- session
    def _session(self, telegram_user_id) -> dict:
        s = self.store.get_settings()
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM bot_sessions"
                            " WHERE telegram_user_id=?",
                            (telegram_user_id,)).fetchone()
        if not row:
            return {"state": "", "data": {}}
        if int(time.time()) - row["updated_at"] > \
                int(s["bot_session_timeout_minutes"]) * 60:
            return {"state": "", "data": {}}
        try:
            data = json.loads(row["data_json"] or "{}")
        except Exception:
            data = {}
        return {"state": row["state"], "data": data}

    def _set_session(self, telegram_user_id, chat_id, state, data=None):
        with self.store.lock, self.store.conn() as c:
            c.execute(
                "INSERT INTO bot_sessions(telegram_user_id,chat_id,state,"
                "data_json,updated_at) VALUES(?,?,?,?,?)"
                " ON CONFLICT(telegram_user_id) DO UPDATE SET"
                " chat_id=excluded.chat_id,state=excluded.state,"
                " data_json=excluded.data_json,"
                " updated_at=excluded.updated_at",
                (telegram_user_id, chat_id, state,
                 json.dumps(data or {}, ensure_ascii=False),
                 int(time.time())))

    def _set_session_by_customer(self, customer_id, state, data=None):
        link = self.link_for_customer(customer_id)
        if link:
            self._set_session(link["telegram_user_id"],
                              link.get("chat_id"), state, data)

    def _clear_session(self, telegram_user_id, chat_id):
        self._set_session(telegram_user_id, chat_id, "", {})

    # ---------------------------------------------------------- sending
    def send(self, chat_id, text, keyboard=None):
        params = {"chat_id": chat_id, "text": str(text)[:4000]}
        if keyboard:
            params["reply_markup"] = {"inline_keyboard": keyboard}
        return self.client(timeout=15).call("sendMessage", params)

    def _miniapp_url(self, host=""):
        s = self.store.get_settings()
        if s["miniapp_public_url"]:
            return s["miniapp_public_url"].rstrip("/")
        if host:
            return f"https://{host}/miniapp"
        return ""

    def _menu_keyboard(self, linked, host=""):
        s = self.store.get_settings()
        rows = []
        if linked:
            rows.append([{"text": "📊 وضعیت اشتراک", "callback_data": "status"},
                         {"text": "🎁 تست رایگان", "callback_data": "trial"}])
            if s["bot_buy_enabled"]:
                rows.append([{"text": "🛒 خرید پلن", "callback_data": "buy"},
                             {"text": "🔄 تمدید", "callback_data": "renew"}])
            rows.append([{"text": "👛 کیف پول", "callback_data": "wallet"},
                         {"text": "🔑 رمز اپ", "callback_data": "apppw"}])
        else:
            if s["bot_allow_register"]:
                rows.append([{"text": "📝 ثبت‌نام با جیمیل",
                              "callback_data": "register"}])
            if s["bot_allow_login_link"]:
                rows.append([{"text": "🔐 ورود / وصل‌کردن حسابم",
                              "callback_data": "login"}])
            rows.append([{"text": "🛒 دیدن پلن‌ها", "callback_data": "plans"}])
        if s["miniapp_enabled"] and s["bot_miniapp_button_enabled"]:
            url = self._miniapp_url(host)
            if url.startswith("https://"):
                rows.append([{"text": "🌐 مینی‌اپ فروشگاه",
                              "web_app": {"url": url}}])
        support_row = []
        if s["bot_support_enabled"]:
            support_row.append({"text": "🆘 پشتیبانی",
                                "callback_data": "support"})
        support_row.append({"text": "❓ راهنما", "callback_data": "help"})
        rows.append(support_row)
        return rows

    def _send_menu(self, chat_id, telegram_user, host="", prefix=""):
        s = self.store.get_settings()
        link = self.link_for_telegram(telegram_user["id"])
        shop_name = s["shop_name"] or "فروشگاه"
        welcome = s["bot_welcome_text"] or (
            f"سلام 👋 به {shop_name} خوش آمدی.\n"
            + (f"حسابت وصل است؛ از منو انتخاب کن."
               if link else
               "با همان حساب فروشگاه وارد شو یا با جیمیل ثبت‌نام کن؛ "
               "تست رایگان و خرید همین‌جا انجام می‌شود."))
        self.send(chat_id, (prefix + "\n\n" if prefix else "") + welcome,
                  self._menu_keyboard(bool(link), host))

    def _channel_ok(self, telegram_user_id) -> bool:
        s = self.store.get_settings()
        channel = (s["forced_channel"] or "").strip()
        if not channel or not s["bot_require_channel_join"]:
            return True
        chat = channel if channel.startswith(("@", "-")) else "@" + channel
        try:
            member = self.client(timeout=10).call(
                "getChatMember", {"chat_id": chat,
                                  "user_id": telegram_user_id})
        except TelegramError:
            return bool(s["bot_channel_check_fail_open"])
        return (member or {}).get("status") not in ("left", "kicked", None)

    def _send_channel_gate(self, chat_id):
        s = self.store.get_settings()
        channel = (s["forced_channel"] or "").strip().lstrip("@")
        keyboard = [[{"text": "📢 عضویت در کانال",
                      "url": f"https://t.me/{channel}"}],
                    [{"text": "✅ عضو شدم، بررسی کن",
                      "callback_data": "check_channel"}]]
        self.send(chat_id,
                  "برای استفاده از ربات اول در کانال ما عضو شو، "
                  "بعد «عضو شدم» را بزن.", keyboard)

    # ---------------------------------------------------------- flows
    def _status_text(self, customer_id) -> str:
        cust = self.shop.customer(customer_id) or {}
        sub = self.shop.current_subscription(customer_id)
        wallet = self.shop.wallet_info(customer_id)
        lines = [f"👤 حساب: {cust.get('username') or '—'}",
                 f"👛 موجودی کیف پول: "
                 f"{fmt_toman(wallet['balance_toman'])} تومان"]
        if not sub:
            lines.append("📊 اشتراکی نداری؛ تست رایگان بگیر یا پلن بخر.")
            return "\n".join(lines)
        state = self.shop.subscription_state(sub)
        used = sub.get("used_bytes") or 0
        volume = sub.get("volume_bytes")
        lines.append(f"📊 وضعیت: {STATE_FA.get(state, state)}"
                     + (" (تست رایگان 🎁)" if sub.get("is_trial") else ""))
        if volume is None:
            lines.append(f"حجم: نامحدود — مصرف {used / GIB:.2f} گیگ")
        else:
            lines.append(
                f"حجم: {used / GIB:.2f} از {volume / GIB:.2f} گیگ مصرف شده"
                f" — باقی‌مانده {max(volume - used, 0) / GIB:.2f} گیگ")
        if sub.get("expires_at"):
            remaining = sub["expires_at"] - int(time.time())
            lines.append(
                f"⏳ انقضا: {jalali(sub['expires_at'])}"
                + (f" — {remaining // 86400} روز و "
                   f"{(remaining % 86400) // 3600} ساعت مانده"
                   if remaining > 0 else " — تمام شده"))
        if sub.get("daily_cap_bytes"):
            lines.append(f"سقف روزانه: "
                         f"{sub['daily_cap_bytes'] / GIB:g} گیگ")
        return "\n".join(lines)

    def _plans_keyboard(self, action):
        plans = [p for p in self.shop.plans(active_only=True)
                 if p["kind"] == "subscription"]
        rows = []
        for plan in plans[:30]:
            volume = (f"{plan['volume_gb']:g} گیگ"
                      if plan["volume_gb"] else "نامحدود")
            rows.append([{
                "text": f"{plan['name']} — {volume} / "
                        f"{plan['duration_days']} روز — "
                        f"{fmt_toman(plan['price_toman'])} تومان",
                "callback_data": f"{action}:{plan['id']}"}])
        rows.append([{"text": "↩️ منوی اصلی", "callback_data": "menu"}])
        return rows, plans

    def _order_text(self, order) -> str:
        snap = json.loads(order.get("plan_snapshot_json") or "{}")
        lines = [f"🧾 سفارش {order['code']} — {snap.get('name') or ''}",
                 f"قیمت پلن: {fmt_toman(order.get('list_amount_toman'))} تومان"]
        if order.get("loyalty_discount_toman"):
            lines.append(f"تخفیف وفاداری: "
                         f"−{fmt_toman(order['loyalty_discount_toman'])} تومان")
        if order.get("wallet_used_toman"):
            lines.append(f"از کیف پول: "
                         f"−{fmt_toman(order['wallet_used_toman'])} تومان")
        lines.append(f"💳 مبلغ کارت‌به‌کارت: "
                     f"{fmt_toman(order['amount_toman'])} تومان")
        if order.get("card_number"):
            lines.append(f"شماره کارت: {order['card_number']}")
            if order.get("card_holder"):
                lines.append(f"به نام: {order['card_holder']}")
        else:
            lines.append("⚠️ شماره کارت هنوز در تنظیمات فروشگاه وارد "
                         "نشده؛ با پشتیبانی تماس بگیر.")
        lines.append("بعد از واریز، عکس رسید را همین‌جا در ربات بفرست 📸")
        return "\n".join(lines)

    def _create_bot_order(self, chat_id, telegram_user, customer_id,
                          plan_id, kind):
        order = self.shop.create_order(customer_id, plan_id, kind=kind,
                                       source_channel="bot")
        self._event("order", telegram_user["id"], customer_id,
                    order["code"])
        if order["status"] == "approved":
            self.worker.drain_once()
            self._clear_session(telegram_user["id"], chat_id)
            self.send(chat_id,
                      f"✅ سفارش {order['code']} از موجودی کیف پول "
                      "پرداخت و فعال شد.\n" + self._status_text(customer_id),
                      self._menu_keyboard(True))
            return
        self._set_session(telegram_user["id"], chat_id,
                          "awaiting_receipt", {"order_id": order["id"]})
        self.send(chat_id, self._order_text(order))

    def _claim_bot_trial(self, chat_id, telegram_user, customer_id):
        link = self.link_for_telegram(telegram_user["id"])
        miniapp_device = self._miniapp_device(link)
        # bind BOTH identities: device = mini-app phone id when known
        # (else the Telegram account), fingerprint = Telegram account.
        # The mini-app claims with the same assignment, so a second
        # Gmail on the same phone/account is refused either way.
        result = self.shop.claim_trial(customer_id, {
            "channel": "bot",
            "device_id": miniapp_device or f"tg:{telegram_user['id']}",
            "device_id_kind": "miniapp_device" if miniapp_device
            else "telegram_account",
            "fingerprint": f"tg:{telegram_user['id']}",
            "platform": "telegram",
            "model": telegram_user.get("first_name") or "",
        })
        self._event("trial", telegram_user["id"], customer_id,
                    result.get("reason") or "")
        if result["granted"]:
            self.worker.drain_once()
            self.send(chat_id,
                      "🎁 " + result["message"] + "\n"
                      + self._status_text(customer_id),
                      self._menu_keyboard(True))
        else:
            self.send(chat_id, result["message"],
                      self._menu_keyboard(True))

    def _app_password_flow(self, chat_id, telegram_user, customer_id,
                           rotate=False):
        s = self.store.get_settings()
        if not s["bot_app_password_enabled"]:
            self.send(chat_id, "نمایش رمز اپ در ربات خاموش است.",
                      self._menu_keyboard(True))
            return
        result = self.shop.app_password(customer_id, rotate=rotate)
        if rotate:
            self.worker.drain_once()
        delete_after = int(s["bot_app_password_delete_seconds"])
        message = self.send(
            chat_id,
            "🔑 رمز اپ تو (جدا از رمز حسابت):\n"
            f"یوزرنیم: {result['username']}\n"
            f"رمز اپ: {result['password']}\n"
            f"⏱ این پیام {delete_after} ثانیه دیگر خودکار حذف می‌شود؛ "
            "به کسی نده.",
            [[{"text": "🔄 ساخت رمز اپ تازه (قبلی باطل می‌شود)",
               "callback_data": "apppw_rotate"}],
             [{"text": "↩️ منوی اصلی", "callback_data": "menu"}]])
        message_id = (message or {}).get("message_id")
        if message_id:
            with self.store.lock, self.store.conn() as c:
                c.execute("INSERT INTO bot_scheduled_deletes(chat_id,"
                          "message_id,delete_at,created_at)"
                          " VALUES(?,?,?,?)",
                          (chat_id, message_id,
                           int(time.time()) + delete_after,
                           int(time.time())))
        self._event("app_password", telegram_user["id"], customer_id,
                    "rotate" if rotate else "show")

    def handle_update(self, update, host=""):
        s = self.store.get_settings()
        if not s["bot_enabled"]:
            return
        callback = update.get("callback_query") or {}
        message = update.get("message") or callback.get("message") or {}
        telegram_user = (callback.get("from") or message.get("from")
                         or {})
        chat_id = (message.get("chat") or {}).get("id") \
            or telegram_user.get("id")
        if not telegram_user.get("id") or not chat_id:
            return
        # per-user rate limit (configurable)
        limit = int(s["bot_rate_limit_per_minute"])
        if limit:
            now = time.time()
            hits = [t for t in self._rate.get(telegram_user["id"], [])
                    if now - t < 60]
            if len(hits) >= limit:
                return
            hits.append(now)
            self._rate[telegram_user["id"]] = hits
        link = self.link_for_telegram(telegram_user["id"])
        if link:
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE telegram_links SET last_seen_at=?,"
                          "chat_id=? WHERE telegram_user_id=?",
                          (int(time.time()), chat_id, telegram_user["id"]))
        if callback:
            try:
                self.client(timeout=10).call(
                    "answerCallbackQuery",
                    {"callback_query_id": callback.get("id")})
            except TelegramError:
                pass
            data = str(callback.get("data") or "")
            self._handle_action(chat_id, telegram_user, data, host)
            return
        text = str(message.get("text") or "").strip()
        session = self._session(telegram_user["id"])
        # receipt photo/document while an order waits for it
        photo = message.get("photo") or []
        document = message.get("document") or {}
        if photo or document:
            self._handle_receipt(chat_id, telegram_user, message, session)
            return
        if text.startswith("/"):
            command = text.split()[0].split("@")[0].lower()
            arg = text[len(text.split()[0]):].strip()
            if command in ("/start", "/menu"):
                self._clear_session(telegram_user["id"], chat_id)
                if not self._channel_ok(telegram_user["id"]):
                    return self._send_channel_gate(chat_id)
                return self._send_menu(chat_id, telegram_user, host)
            if command == "/cancel":
                self._clear_session(telegram_user["id"], chat_id)
                return self._send_menu(chat_id, telegram_user, host,
                                       "لغو شد.")
            if command == "/help":
                return self._handle_action(chat_id, telegram_user, "help",
                                           host)
            if command == "/unlink":
                return self._handle_action(chat_id, telegram_user, "unlink",
                                           host)
            action = {"/status": "status", "/trial": "trial",
                      "/buy": "buy", "/renew": "renew",
                      "/wallet": "wallet", "/support": "support",
                      "/apppassword": "apppw"}.get(command)
            if action:
                return self._handle_action(chat_id, telegram_user, action,
                                           host)
            return self._send_menu(chat_id, telegram_user, host,
                                   "این دستور را نمی‌شناسم؛ از منو انتخاب کن.")
        if not text:
            return
        self._handle_text(chat_id, telegram_user, text, session, message,
                          host)

    def _handle_action(self, chat_id, telegram_user, data, host=""):
        s = self.store.get_settings()
        if data != "check_channel" \
                and not self._channel_ok(telegram_user["id"]):
            return self._send_channel_gate(chat_id)
        link = self.link_for_telegram(telegram_user["id"])
        customer_id = link["customer_id"] if link else None
        if data in ("menu", "check_channel"):
            self._clear_session(telegram_user["id"], chat_id)
            return self._send_menu(chat_id, telegram_user, host)
        if data == "help":
            support = s["support_username"] or "—"
            text = s["bot_help_text"] or (
                "❓ راهنما\n/start شروع و منو\n/status وضعیت اشتراک\n"
                "/trial تست رایگان (یک‌بار برای هر گوشی)\n"
                "/buy خرید پلن — /renew تمدید\n"
                "/apppassword رمز اپ (خودحذف‌شونده)\n"
                "/support پشتیبانی — /cancel لغو\n"
                f"پشتیبانی: {support}")
            return self.send(chat_id, text,
                             self._menu_keyboard(bool(link), host))
        if data == "plans":
            keyboard, plans = self._plans_keyboard("buy")
            if not plans:
                return self.send(chat_id, "هنوز پلنی برای فروش گذاشته "
                                          "نشده است.",
                                 self._menu_keyboard(bool(link), host))
            return self.send(chat_id, "پلن‌ها:", keyboard)
        if data == "register":
            if not s["bot_allow_register"]:
                return self.send(chat_id, "ثبت‌نام در ربات خاموش است.")
            self._set_session(telegram_user["id"], chat_id,
                              "register_email", {})
            return self.send(chat_id, "جیمیلت را بفرست 📧\n"
                                      "(حساب با همان جیمیل ساخته می‌شود؛ "
                                      "یوزرنیم را سیستم می‌سازد.)")
        if data == "login":
            if not s["bot_allow_login_link"]:
                return self.send(chat_id, "ورود در ربات خاموش است.")
            self._set_session(telegram_user["id"], chat_id,
                              "login_identifier", {})
            return self.send(chat_id, "جیمیل یا یوزرنیم حسابت را بفرست:")
        if data == "unlink":
            if not link:
                return self.send(chat_id, "حسابی به این تلگرام وصل نیست.")
            if not s["bot_allow_unlink"]:
                return self.send(chat_id, "جدا کردن حساب از ربات خاموش "
                                          "است؛ با پشتیبانی تماس بگیر.")
            self.unlink(telegram_user["id"])
            return self._send_menu(chat_id, telegram_user, host,
                                   "حسابت از ربات جدا شد؛ اشتراکت سر "
                                   "جایش است.")
        if not customer_id:
            return self._send_menu(
                chat_id, telegram_user, host,
                "اول ثبت‌نام کن یا حسابت را وصل کن تا ادامه دهیم.")
        try:
            if data == "status":
                return self.send(chat_id, self._status_text(customer_id),
                                 self._menu_keyboard(True, host))
            if data == "wallet":
                wallet = self.shop.wallet_info(customer_id)
                tier = wallet.get("loyalty") or {}
                return self.send(
                    chat_id,
                    f"👛 موجودی: {fmt_toman(wallet['balance_toman'])} تومان\n"
                    f"مجموع خرید: {fmt_toman(wallet['lifetime_spent_toman'])}"
                    f" تومان — تخفیف وفاداری فعلی: "
                    f"{tier.get('percent', 0):g}٪",
                    self._menu_keyboard(True, host))
            if data == "trial":
                return self._claim_bot_trial(chat_id, telegram_user,
                                             customer_id)
            if data in ("buy", "renew"):
                if data == "buy" and not s["bot_buy_enabled"]:
                    return self.send(chat_id, "خرید در ربات خاموش است.")
                if data == "renew" and not s["bot_renew_enabled"]:
                    return self.send(chat_id, "تمدید در ربات خاموش است.")
                keyboard, plans = self._plans_keyboard(data)
                if not plans:
                    return self.send(chat_id, "هنوز پلنی برای فروش "
                                              "گذاشته نشده است.",
                                     self._menu_keyboard(True, host))
                return self.send(
                    chat_id,
                    "پلن را انتخاب کن:" if data == "buy"
                    else "برای تمدید پلن را انتخاب کن (روزها از انقضای "
                         "فعلی جلو می‌رود):", keyboard)
            if data.startswith(("buy:", "renew:")):
                action, plan_id = data.split(":", 1)
                sub = self.shop.current_subscription(customer_id)
                kind = "purchase"
                if action == "renew" or (
                        sub and self.shop.subscription_state(sub) in
                        ("active", "grace", "daily_capped",
                         "pending_activation", "expired", "limited")):
                    kind = "renewal" if sub else "purchase"
                return self._create_bot_order(
                    chat_id, telegram_user, customer_id, int(plan_id), kind)
            if data == "apppw":
                return self._app_password_flow(chat_id, telegram_user,
                                               customer_id)
            if data == "apppw_rotate":
                return self._app_password_flow(chat_id, telegram_user,
                                               customer_id, rotate=True)
            if data == "support":
                if not s["bot_support_enabled"]:
                    return self.send(chat_id, "پشتیبانی در ربات خاموش است.")
                self._set_session(telegram_user["id"], chat_id,
                                  "support_message", {})
                support = s["support_username"]
                extra = (f"\nپشتیبانی مستقیم: {support}"
                         if support else "")
                return self.send(chat_id,
                                 "پیامت را برای پشتیبانی بنویس و بفرست "
                                 f"🆘{extra}")
        except ShopError as e:
            return self.send(chat_id, str(e),
                             self._menu_keyboard(True, host))
        return self._send_menu(chat_id, telegram_user, host)

    def _delete_message_quiet(self, chat_id, message_id):
        try:
            self.client(timeout=10).call(
                "deleteMessage", {"chat_id": chat_id,
                                  "message_id": message_id})
        except TelegramError:
            pass

    def _handle_text(self, chat_id, telegram_user, text, session, message,
                     host=""):
        s = self.store.get_settings()
        state, data = session["state"], session["data"]
        link = self.link_for_telegram(telegram_user["id"])
        try:
            if state == "register_email":
                self._set_session(telegram_user["id"], chat_id,
                                  "register_password", {"email": text})
                return self.send(
                    chat_id,
                    f"یک رمز برای حسابت انتخاب کن (حداقل "
                    f"{s['password_min_length']} حرف) و بفرست 🔐\n"
                    "پیام رمزت بلافاصله حذف می‌شود.")
            if state == "register_password":
                if s["bot_delete_password_messages"] \
                        and message.get("message_id"):
                    self._delete_message_quiet(chat_id,
                                               message["message_id"])
                cust = self.shop.register(
                    data.get("email"), text,
                    device_id=f"tg:{telegram_user['id']}",
                    fingerprint=f"tg:{telegram_user['id']}")
                self.link_customer(telegram_user, chat_id, cust["id"])
                self._clear_session(telegram_user["id"], chat_id)
                self._event("register", telegram_user["id"], cust["id"])
                return self._send_menu(
                    chat_id, telegram_user, host,
                    f"✅ حسابت ساخته شد.\nیوزرنیم تو: {cust['username']}\n"
                    "حالا تست رایگان بگیر یا پلن بخر.")
            if state == "login_identifier":
                self._set_session(telegram_user["id"], chat_id,
                                  "login_password", {"identifier": text})
                return self.send(chat_id, "رمز حسابت را بفرست 🔐\n"
                                          "پیام رمزت بلافاصله حذف می‌شود.")
            if state == "login_password":
                if s["bot_delete_password_messages"] \
                        and message.get("message_id"):
                    self._delete_message_quiet(chat_id,
                                               message["message_id"])
                cust = self.shop.login_customer(data.get("identifier"), text)
                existing = self.link_for_customer(cust["id"])
                if existing and existing["telegram_user_id"] != \
                        telegram_user["id"]:
                    raise ShopError("این حساب به یک تلگرام دیگر وصل است؛ "
                                    "اول از آن‌جا جدا کن یا با پشتیبانی "
                                    "تماس بگیر.", 409)
                self.link_customer(telegram_user, chat_id, cust["id"])
                self._clear_session(telegram_user["id"], chat_id)
                self._event("login_link", telegram_user["id"], cust["id"])
                return self._send_menu(
                    chat_id, telegram_user, host,
                    f"✅ خوش برگشتی {cust['username']}؛ حسابت وصل شد.\n"
                    + self._status_text(cust["id"]))
            if state == "support_message":
                ticket = self.shop.create_ticket(
                    link["customer_id"] if link else None, text,
                    channel="bot",
                    telegram_user_id=telegram_user["id"])
                self._clear_session(telegram_user["id"], chat_id)
                self._event("ticket", telegram_user["id"],
                            link["customer_id"] if link else None,
                            str(ticket["id"]))
                return self.send(
                    chat_id,
                    f"✅ تیکت #{ticket['id']} ثبت شد؛ پاسخ پشتیبانی "
                    "همین‌جا در ربات می‌آید.",
                    self._menu_keyboard(bool(link), host))
            if state == "awaiting_receipt":
                return self.send(chat_id, "عکس رسید را بفرست 📸 "
                                          "(متن قبول نیست؛ /cancel لغو).")
        except ShopError as e:
            # keep the flow open for a corrected try where it makes sense
            if state in ("register_password", "login_password"):
                self._set_session(
                    telegram_user["id"], chat_id,
                    "register_email" if state == "register_password"
                    else "login_identifier", {})
            return self.send(chat_id, str(e),
                             self._menu_keyboard(bool(link), host))
        return self._send_menu(chat_id, telegram_user, host)

    def _handle_receipt(self, chat_id, telegram_user, message, session):
        s = self.store.get_settings()
        link = self.link_for_telegram(telegram_user["id"])
        if not link:
            return self._send_menu(chat_id, telegram_user, "",
                                   "اول حسابت را وصل کن.")
        if not s["bot_receipt_upload_enabled"]:
            return self.send(chat_id, "ارسال رسید در ربات خاموش است.")
        order_id = (session["data"] or {}).get("order_id")
        if session["state"] != "awaiting_receipt" or not order_id:
            # fall back to the customer's open order, if any
            with self.store.conn() as c:
                row = c.execute(
                    "SELECT id FROM orders WHERE customer_id=? AND status"
                    " IN ('awaiting_receipt','rejected')"
                    " ORDER BY id DESC LIMIT 1",
                    (link["customer_id"],)).fetchone()
            order_id = row["id"] if row else None
        if not order_id:
            return self.send(chat_id, "سفارش بازی برای رسید نداری؛ اول "
                                      "یک پلن انتخاب کن.",
                             self._menu_keyboard(True))
        photo = message.get("photo") or []
        document = message.get("document") or {}
        file_id = (photo[-1].get("file_id") if photo
                   else document.get("file_id"))
        if not file_id:
            return self.send(chat_id, "عکس رسید را بفرست 📸")
        try:
            info = self.client(timeout=15).call(
                "getFile", {"file_id": file_id})
            data = self.client(timeout=30).download_file(
                info.get("file_path"),
                max_bytes=int(s["receipt_max_mb"]) * 1024 * 1024)
            order = self.shop.attach_receipt(int(order_id),
                                             link["customer_id"], data)
        except (TelegramError, ShopError) as e:
            return self.send(chat_id, f"رسید ثبت نشد: {e}")
        self._clear_session(telegram_user["id"], chat_id)
        self._event("receipt", telegram_user["id"], link["customer_id"],
                    order["code"])
        dup = " ⚠️ این رسید قبلاً روی سفارش دیگری هم بوده و فروشگاه "
        self.send(chat_id,
                  f"✅ رسید سفارش {order['code']} رسید و در انتظار "
                  "تأیید فروشگاه است."
                  + (dup + "آن را بررسی می‌کند."
                     if order.get("duplicate_of_order_id") else "")
                  + "\nنتیجه همین‌جا در ربات خبر داده می‌شود.",
                  self._menu_keyboard(True))

    # ---------------------------------------------------------- ticking
    def _state_get(self, key):
        with self.store.conn() as c:
            row = c.execute("SELECT value FROM bot_state WHERE key=?",
                            (key,)).fetchone()
        return row["value"] if row else ""

    def _state_set(self, key, value):
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT INTO bot_state VALUES(?,?)"
                      " ON CONFLICT(key) DO UPDATE SET"
                      " value=excluded.value", (key, str(value)))

    def tick(self, now=None):
        """Alerts queue, scheduled deletes, disconnect/outbox watch and
        the daily summary. Cheap; called by the bot thread and tests."""
        now = now or int(time.time())
        # scheduled self-deletes (app password messages)
        with self.store.conn() as c:
            due = [dict(r) for r in c.execute(
                "SELECT * FROM bot_scheduled_deletes WHERE done=0"
                " AND delete_at<=? LIMIT 50", (now,))]
        for row in due:
            self._delete_message_quiet(row["chat_id"], row["message_id"])
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE bot_scheduled_deletes SET done=1"
                          " WHERE id=?", (row["id"],))
        # main-panel disconnect / reconnect (transition only)
        conn = self.store.connection() or {}
        if conn.get("main_panel_url") and conn.get("last_sync_at"):
            current = "ok" if conn.get("last_sync_ok") else "down"
            previous = self._state_get("main_sync_state")
            if previous and previous != current:
                if current == "down":
                    self.queue_alert(
                        "main_disconnect",
                        "🔴 اتصال پنل فروش به پنل اصلی قطع شد.\n"
                        f"خطا: {(conn.get('last_error') or '')[:300]}\n"
                        "سفارش‌ها در صف می‌مانند و با برگشت پنل اصلی "
                        "خودکار فعال می‌شوند.",
                        dedupe_key=f"main-down:{conn.get('last_sync_at')}")
                else:
                    self.queue_alert(
                        "main_reconnected",
                        "🟢 اتصال به پنل اصلی برگشت و همگام‌سازی موفق شد.",
                        dedupe_key=f"main-up:{conn.get('last_sync_at')}")
            if previous != current:
                self._state_set("main_sync_state", current)
        # final outbox failures
        with self.store.conn() as c:
            failed = [dict(r) for r in c.execute(
                "SELECT * FROM outbox WHERE status='failed'"
                " ORDER BY id DESC LIMIT 20")]
        for row in failed:
            self.queue_alert(
                "outbox_error",
                f"⚠️ فرمان صف #{row['id']} ({row['kind']}) نهایی ناموفق "
                f"شد.\nخطا: {(row.get('last_error') or '')[:300]}\n"
                "در صفحه اتصال پنل فروش تلاش دوباره بزن.",
                dedupe_key=f"outbox-failed:{row['id']}")
        # daily summary at the configured local time, once per day
        s = self.store.get_settings()
        if s["alert_daily_summary"] and s["operator_alert_telegram"]:
            try:
                tz = ZoneInfo(s["timezone"])
            except Exception:
                tz = ZoneInfo("Asia/Tehran")
            import datetime as _dt
            local = _dt.datetime.fromtimestamp(now, tz)
            hh, mm = (s["alert_daily_summary_time"] or "09:00").split(":")
            if (local.hour, local.minute) >= (int(hh), int(mm)):
                day = local.strftime("%Y-%m-%d")
                # The alert row's dedupe key is the real once-per-day
                # guard; bot_state is only a cheap skip. Checking the
                # row itself self-heals a state mark left by a tick
                # that ran before the bot was installed.
                with self.store.conn() as c:
                    exists = c.execute(
                        "SELECT 1 FROM operator_alerts"
                        " WHERE dedupe_key=?",
                        (f"daily:{day}",)).fetchone()
                if not exists and self.queue_alert(
                        "daily_summary", self.daily_summary_text(now),
                        dedupe_key=f"daily:{day}"):
                    self._state_set("daily_summary_day", day)
        return self.send_pending_alerts()

    def daily_summary_text(self, now=None) -> str:
        now = now or int(time.time())
        day_start = now - 86400
        with self.store.conn() as c:
            def one(q, args=()):
                return c.execute(q, args).fetchone()["n"]
            orders = one("SELECT COUNT(*) n FROM orders"
                         " WHERE created_at>=?", (day_start,))
            revenue = one(
                "SELECT COALESCE(SUM(amount_toman+wallet_used_toman),0) n"
                " FROM orders WHERE status='approved'"
                " AND kind<>'wallet_charge' AND reviewed_at>=?",
                (day_start,))
            awaiting = one("SELECT COUNT(*) n FROM orders"
                           " WHERE status='awaiting_review'")
            trials = one("SELECT COUNT(*) n FROM trial_ledger"
                         " WHERE created_at>=? AND status IN"
                         " ('pending_activation','active','ended',"
                         "'converted')", (day_start,))
            expiring = one("SELECT COUNT(*) n FROM subscriptions"
                           " WHERE status='active' AND expires_at"
                           " BETWEEN ? AND ?", (now, now + 3 * 86400))
            customers = one("SELECT COUNT(*) n FROM customers")
            failed = one("SELECT COUNT(*) n FROM outbox"
                         " WHERE status='failed'")
            tickets = one("SELECT COUNT(*) n FROM support_tickets"
                          " WHERE status='open'")
        conn = self.store.connection() or {}
        return (f"📊 خلاصه روزانه فروشگاه ({jalali(now)})\n"
                f"سفارش ۲۴ ساعت اخیر: {orders} — فروش تأییدشده: "
                f"{fmt_toman(revenue)} تومان\n"
                f"در انتظار بررسی رسید: {awaiting} — تست تازه: {trials}\n"
                f"مشتری‌ها: {customers} — انقضا در ۳ روز: {expiring}\n"
                f"تیکت باز: {tickets} — فرمان ناموفق صف: {failed}\n"
                f"پنل اصلی: {'متصل ✅' if conn.get('last_sync_ok') else 'قطع/نامشخص ⚠️'}")

    # ---------------------------------------------------------- polling
    def poll_once(self, host="") -> int:
        cfg = self.config()
        if not cfg.get("token_enc") or not cfg.get("desired_running"):
            return 0
        s = self.store.get_settings()
        timeout = int(s["bot_poll_timeout_seconds"])
        try:
            updates = self.client(timeout=timeout + 10).call(
                "getUpdates",
                {"offset": int(cfg.get("last_update_id") or 0) + 1,
                 "timeout": timeout,
                 "allowed_updates": ["message", "callback_query"]},
                timeout=timeout + 10)
        except TelegramError as e:
            self._save_config(status="error",
                              last_error=_scrub_token(str(e), self.token()),
                              last_poll_at=int(time.time()))
            return 0
        self._save_config(status="running", last_error="",
                          last_poll_at=int(time.time()))
        count = 0
        for update in updates or []:
            update_id = int(update.get("update_id") or 0)
            try:
                self.handle_update(update, host=host)
            except Exception as e:  # one bad update must not kill the bot
                self._save_config(
                    last_error=_scrub_token(f"update {update_id}: {e}",
                                            self.token()))
            if update_id > int(cfg.get("last_update_id") or 0):
                cfg["last_update_id"] = update_id
                self._save_config(last_update_id=update_id)
            count += 1
        return count

    def run(self):
        while not self.stop_flag.wait(1):
            try:
                cfg = self.config()
                if cfg.get("token_enc") and cfg.get("desired_running") \
                        and self.store.get_settings()["bot_enabled"]:
                    self.poll_once()
                else:
                    self.stop_flag.wait(2)
                self.tick()
            except Exception:
                self.stop_flag.wait(3)  # bot thread must never die

    def stop(self):
        self.stop_flag.set()



# ---------------------------------------------------------------------- UI
CSS = """
*{box-sizing:border-box}body{margin:0;font-family:Tahoma,system-ui,sans-serif;
background:#081228;color:#e8eefc;direction:rtl}
a{color:#7db4ff;text-decoration:none}.wrap{display:flex;min-height:100vh}
.side{width:230px;background:#0b1836;border-left:1px solid #1c2f5e;padding:18px 14px;
display:flex;flex-direction:column;gap:6px}
.side h1{font-size:19px;margin:2px 4px 14px}.side a{padding:9px 11px;border-radius:9px;
color:#c9d8f5;font-size:14px}.side a.on,.side a:hover{background:#14265a;color:#fff}
.conn{margin-top:auto;font-size:12px;color:#9db4dd;background:#0e1e45;
border:1px solid #1c2f5e;border-radius:10px;padding:10px;line-height:1.9}
main{flex:1;padding:22px;max-width:1050px;margin:0 auto;width:100%}
.card{background:#0d1c42;border:1px solid #1c2f5e;border-radius:14px;
padding:18px;margin-bottom:16px}
h2{margin:0 0 14px;font-size:19px}h3{margin:0 0 10px;font-size:15px;color:#b9cdf3}
label{display:block;font-size:13px;color:#b9cdf3;margin:10px 0 4px}
input,select,textarea{width:100%;padding:10px;border-radius:9px;border:1px solid #2a4484;
background:#081228;color:#fff;font-family:inherit;font-size:14px}
input[type=checkbox]{width:auto;transform:scale(1.25);margin-left:8px}
button,.btn{display:inline-block;background:linear-gradient(135deg,#2563eb,#0e7490);
color:#fff;border:0;border-radius:10px;padding:10px 20px;font-size:14px;cursor:pointer;
font-family:inherit;margin-top:14px}
button.ghost,.btn.ghost{background:#14265a}
table{width:100%;border-collapse:collapse;font-size:13px}
td,th{padding:8px 6px;border-bottom:1px solid #1c2f5e;text-align:right}
.ok{color:#4ade80}.bad{color:#f87171}.warn{color:#fbbf24}.muted{color:#8ea6cf;font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:14px}
.big{font-size:26px;font-weight:bold}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12px;
background:#14265a;border:1px solid #2a4484}
.badge.ok{color:#4ade80}.badge.bad{color:#f87171}.badge.warn{color:#fbbf24}
.price{font-size:22px;font-weight:bold;color:#7db4ff}
img.receipt{max-width:100%;border-radius:12px;border:1px solid #2a4484}
.rowbtns{display:flex;gap:10px;flex-wrap:wrap;align-items:end}
.rowbtns form{margin:0}.scroll{overflow-x:auto}
input[type=file]{padding:8px}
.navbox summary{display:none;cursor:pointer;padding:10px 12px;border-radius:9px;
background:#14265a;color:#fff;font-size:14px;list-style:none}
.navbox summary::-webkit-details-marker{display:none}
.navlinks{display:flex;flex-direction:column;gap:6px}
.stickysave{position:sticky;bottom:0;background:#0b1836;border:1px solid #2a4484;
border-radius:12px;padding:10px 14px;display:flex;gap:10px;align-items:center;
flex-wrap:wrap;z-index:5}
.stickysave button{margin-top:0}
.tabsbar{display:flex;gap:6px;overflow-x:auto;padding:8px 2px;margin:0 0 12px;
position:sticky;top:0;background:#081228;z-index:6;scrollbar-width:thin}
.tabbtn{background:#0e1e42;border:1px solid #2a4484;border-radius:8px;
padding:8px 14px;font-size:13px;color:#c9d8f5;white-space:nowrap;cursor:pointer;
margin-top:0;font-family:inherit}
.tabbtn.on{background:#2563eb;border-color:#2563eb;color:#fff;font-weight:700}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.chips a{background:#14265a;border:1px solid #2a4484;border-radius:99px;
padding:6px 12px;font-size:12px;color:#c9d8f5}
.bars{display:flex;gap:8px;align-items:flex-end;height:110px;margin-top:10px}
.bar{flex:1;display:flex;flex-direction:column;align-items:center;gap:4px;
font-size:11px;color:#9db4dd}
.bar i{display:block;width:100%;max-width:44px;background:linear-gradient(180deg,#38bdf8,#2563eb);
border-radius:6px 6px 0 0;min-height:3px}
.check{list-style:none;padding:0;margin:8px 0}
.check li{padding:7px 0;border-bottom:1px solid #1c2f5e;font-size:14px}
.copybtn{background:#14265a;padding:5px 12px;font-size:12px;margin-top:0}
@media(max-width:760px){.wrap{flex-direction:column}.side{width:100%}
.side h1{width:100%;margin-bottom:4px}.conn{width:100%}main{padding:14px}
.navbox summary{display:block}.navlinks{flex-direction:row;flex-wrap:wrap;margin-top:8px}
.navlinks a{padding:8px 10px}}
"""


def esc(v) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def fmt_bytes(n) -> str:
    if n is None:
        return "نامحدود"
    n = float(n)
    for unit in ("بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"):
        if n < 1024 or unit == "ترابایت":
            return f"{n:.2f} {unit}".replace(".00 ", " ")
        n /= 1024
    return str(n)


def fmt_ts(ts) -> str:
    if not ts:
        return "—"
    return (time.strftime("%Y-%m-%d %H:%M", time.localtime(int(ts)))
            + f" ({jalali(ts)})")


ORDER_STATUS_FA = {
    "awaiting_receipt": "در انتظار رسید", "awaiting_review": "در انتظار تأیید",
    "approved": "تأییدشده", "rejected": "ردشده", "expired": "منقضی",
    "cancelled": "لغوشده"}
ORDER_KIND_FA = {"purchase": "خرید", "renewal": "تمدید", "topup": "افزودن حجم",
                 "plan_change": "تغییر پلن", "wallet_charge": "شارژ کیف پول",
                 "reseller_bulk": "خرید گروهی نماینده"}
RESELLER_STATUS_FA = {"active": "نماینده فعال", "restricted": "محدود",
                      "disabled": "غیرفعال",
                      "disabled_full": "غیرفعال کامل"}
LEDGER_KIND_FA = {"charge": "شارژ کیف پول", "charge_bonus": "پاداش شارژ",
                  "purchase": "پرداخت سفارش", "wallet_release": "برگشت سهم کیف پول",
                  "refund": "بازپرداخت", "operator_adjustment": "اصلاح اپراتور",
                  "reversal": "برگشت تراکنش", "commission": "کمیسیون دعوت",
                  "loyalty": "وفاداری"}
ACTIVATION_FA = {"none": "—", "queued": "در صف فعال‌سازی",
                 "done": "فعال شد", "failed": "فعال‌سازی ناموفق",
                 "scheduled": "زمان‌بندی‌شده برای پایان دوره",
                 "partial_failed": "بخشی از حساب‌ها فعال نشد"}
SUB_STATE_FA = {"none": "بدون اشتراک", "active": "فعال",
                "pending_activation": "در حال فعال‌سازی", "expired": "منقضی شده",
                "limited": "حجم تمام شده", "grace": "در مهلت اضافه",
                "daily_capped": "سقف روزانه تمام شده",
                "reseller_cut": "قطع‌شده (نماینده غیرفعال کامل)",
                "activation_failed": "خطای فعال‌سازی"}
TRIAL_STATUS_FA = {"pending_activation": "در حال فعال‌سازی",
                   "active": "تست فعال", "ended": "تست تمام‌شده",
                   "converted": "خرید کرد ✓", "rejected": "ردشده",
                   "activation_failed": "فعال‌سازی ناموفق"}
INVITE_KIND_FA = {"first_purchase": "خرید اول", "renewal": "تمدید",
                  "topup": "افزودن حجم", "plan_change": "تغییر پلن",
                  "reseller_bulk": "خرید گروهی نماینده"}
INVITE_STATUS_FA = {"pending": "در انتظار تسویه", "settled": "تسویه‌شده ✓",
                    "cancelled": "لغوشده", "reversed": "برگشت‌خورده",
                    "partially_reversed": "بخشی برگشت‌خورده"}
INVITE_REASON_FA = {"invalid_code": "کد نامعتبر",
                    "invite_disabled": "دعوت خاموش است",
                    "inviter_disabled": "کد دعوت‌کننده غیرفعال",
                    "self_gmail": "دعوت از خود (همان جیمیل)",
                    "self_device": "دعوت از خود (همان گوشی)",
                    "self_fingerprint": "دعوت از خود (همان اثر انگشت)",
                    "self_ip": "دعوت از خود (همان آی‌پی)",
                    "invite_loop": "حلقه دعوت",
                    "inviter_cap": "سقف دعوت دعوت‌کننده"}
TRIAL_FLAG_FA = {"device_reused": "گوشی تکراری",
                 "fingerprint_reused": "اثر انگشت تکراری",
                 "customer_reused": "حساب تکراری",
                 "multiple_accounts_device": "چند حساب روی یک گوشی",
                 "multiple_devices_customer": "چند گوشی برای یک حساب",
                 "fingerprint_device_mismatch": "اثر انگشت با آیدی تازه",
                 "device_fingerprint_changed": "اثر انگشت عوض‌شده",
                 "attestation_fail": "گواهی دستگاه رد",
                 "emulator": "شبیه‌ساز", "rooted": "روت‌شده",
                 "device_blocked": "گوشی مسدود",
                 "rapid_attempts": "تلاش‌های پی‌درپی",
                 "ip_many_accounts": "حساب‌های زیاد از یک آی‌پی",
                 "operator_exception": "استثنای اپراتور"}



TABIFY_PATHS = {"/settings", "/bot", "/trials", "/invites", "/app",
                "/wallet", "/reports", "/resellers", "/backup",
                "/operators", "/customers", "/orders"}
TABIFY_JS = r"""<script>(function(){
var main=document.querySelector('main');if(!main)return;
var cards=Array.prototype.slice.call(main.querySelectorAll(
 ':scope > .card, :scope > form > .card'));
if(cards.length<3)return;
var keepFirst=!!document.getElementById('settings-search');
var panes=keepFirst?cards.slice(1):cards;
if(panes.length<2)return;
var bar=document.createElement('div');bar.className='tabsbar';
bar.setAttribute('role','tablist');
var btns=[];
function show(i){
 panes.forEach(function(c,j){c.style.display=(j===i)?'':'none'});
 btns.forEach(function(b,j){b.className='tabbtn'+(j===i?' on':'')});
 try{history.replaceState(null,'','#tab-'+i)}catch(e){}
}
panes.forEach(function(c,i){
 var h=c.querySelector('h2,h3');
 var t=h?h.textContent.trim():'بخش '+(i+1);
 if(t.length>42)t=t.slice(0,42)+'…';
 var b=document.createElement('button');b.type='button';
 b.className='tabbtn';b.textContent=t;b.setAttribute('role','tab');
 b.addEventListener('click',function(){show(i);
  bar.scrollIntoView({block:'nearest'})});
 bar.appendChild(b);btns.push(b);
});
var anchor=keepFirst?cards[1]:cards[0];
anchor.parentNode.insertBefore(bar,anchor);
var chips=document.querySelector('.chips');
if(chips)chips.style.display='none';
var start=0;
var m=location.hash.match(/tab-(\d+)/);
if(m&&+m[1]<panes.length)start=+m[1];
show(start);
var q=document.getElementById('settings-search');
if(q){q.addEventListener('input',function(){
 if(q.value.trim()){panes.forEach(function(c){
   if(c.querySelector('.field:not([style*="none"])')||true)
     c.style.display='';});}
 else{var cur=btns.findIndex(function(b){
   return b.className.indexOf(' on')>=0});show(cur<0?0:cur);}
});}
})();</script>"""

def status_badge(status, labels) -> str:
    cls = {"approved": "ok", "active": "ok", "converted": "ok",
           "restricted": "warn", "disabled": "bad",
           "disabled_full": "bad", "reseller_cut": "bad",
           "rejected": "bad",
           "expired": "bad", "limited": "bad", "activation_failed": "bad",
           "awaiting_review": "warn", "awaiting_receipt": "warn",
           "settled": "ok", "pending": "warn", "cancelled": "bad",
           "reversed": "bad", "partially_reversed": "warn",
           "pending_activation": "warn", "grace": "warn", "ended": "warn",
           "daily_capped": "warn"}.get(status, "")
    return f'<span class="badge {cls}">{esc(labels.get(status, status))}</span>'


class App:
    def __init__(self, config: dict):
        self.config = config
        self.store = Store(Path(config["data_dir"]))
        self.worker = Worker(self.store)
        self.shop = Shop(self.store, self.worker)
        self.bot = BotEngine(self.store, self.shop, self.worker)
        self.bot.start()
        self.login_attempts: dict[str, list[float]] = {}
        self.customer_login_attempts: dict[str, list[float]] = {}
        self._rate_buckets: dict[tuple, list[float]] = {}
        self._rate_lock = threading.Lock()
        # key rotation drop-file (same-server rotate from the main tab)
        repair = Path(config["data_dir"]) / "re-pair.json"
        if repair.exists():
            try:
                data = json.loads(repair.read_text())
                self.store.set_connection(data["main_panel_url"],
                                          data["api_key"],
                                          data.get("fingerprint", ""))
                self.store.audit("system", "pairing.rotated")
            finally:
                repair.unlink(missing_ok=True)
        # pairing via config file (written by the installer / main panel)
        if config.get("main_panel_url") and config.get("api_key"):
            cur = self.store.connection()
            if not cur or not cur.get("api_key_enc"):
                self.store.set_connection(config["main_panel_url"],
                                          config["api_key"],
                                          config.get("fingerprint", ""))

    # ---- auth helpers
    def operator_count(self) -> int:
        with self.store.conn() as c:
            return c.execute("SELECT COUNT(*) n FROM operators").fetchone()["n"]

    def session_operator(self, handler) -> dict | None:
        jar = cookies.SimpleCookie(handler.headers.get("Cookie", ""))
        morsel = jar.get("sales_session")
        if not morsel:
            return None
        token_hash = hashlib.sha256(morsel.value.encode()).hexdigest()
        now = int(time.time())
        with self.store.conn() as c:
            row = c.execute(
                "SELECT s.csrf, s.last_seen_at AS session_last_seen,"
                " s.created_at AS session_created_at, o.*"
                " FROM sessions s JOIN operators o"
                " ON o.id=s.operator_id WHERE s.token_hash=?"
                " AND s.expires_at>?",
                (token_hash, now)).fetchone()
        if not row or row["disabled"]:
            return None
        idle = int(self.store.get_settings()
                   ["operator_session_idle_minutes"])
        last_seen = row["session_last_seen"] or row["session_created_at"]
        if idle and now - int(last_seen or now) > idle * 60:
            with self.store.lock, self.store.conn() as c:
                c.execute("DELETE FROM sessions WHERE token_hash=?",
                          (token_hash,))
            return None
        if now - int(last_seen or 0) > 60:  # throttled touch
            with self.store.lock, self.store.conn() as c:
                c.execute("UPDATE sessions SET last_seen_at=?"
                          " WHERE token_hash=?", (now, token_hash))
        result = dict(row)
        result["_token_hash"] = token_hash
        return result

    def create_session(self, operator_id: int,
                       ip: str = "") -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = int(time.time())
        s = self.store.get_settings()
        days = int(s["operator_session_days"])
        ip_hash = (hmac.new(self.store.key, ("session-ip:" + ip).encode(),
                            hashlib.sha256).hexdigest()[:32] if ip else "")
        with self.store.lock, self.store.conn() as c:
            if s["operator_revoke_others_on_login"]:
                c.execute("DELETE FROM sessions WHERE operator_id=?",
                          (operator_id,))
            c.execute(
                "INSERT INTO sessions(token_hash,operator_id,csrf,"
                "expires_at,created_at,last_seen_at,ip_hash)"
                " VALUES(?,?,?,?,?,?,?)",
                (hashlib.sha256(token.encode()).hexdigest(),
                 operator_id, csrf, now + days * 86400, now, now,
                 ip_hash))
            c.execute("UPDATE operators SET last_login_at=? WHERE id=?",
                      (now, operator_id))
        return token, csrf

    # ---- section 9: operator roles + session hygiene (spec §5)
    OPERATOR_ROLES = ("owner", "support", "accountant")
    ROLE_FA = {"owner": "مالک", "support": "پشتیبانی (بدون پول)",
               "accountant": "حسابدار (فقط خواندن مالی)"}

    def role_requires_2fa(self, role: str) -> bool:
        s = self.store.get_settings()
        if role == "owner":
            return True  # spec §5: mandatory for the owner, no knob
        if role == "accountant":
            return bool(s["operator_accountant_require_2fa"])
        return bool(s["operator_support_require_2fa"])

    def list_operators(self) -> list:
        with self.store.conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT id,username,role,totp_enabled,disabled,"
                "created_at,last_login_at,created_by FROM operators"
                " ORDER BY id")]
            for row in rows:
                row["sessions"] = c.execute(
                    "SELECT COUNT(*) n FROM sessions"
                    " WHERE operator_id=? AND expires_at>?",
                    (row["id"], int(time.time()))).fetchone()["n"]
                row["role_fa"] = self.ROLE_FA.get(row["role"],
                                                  row["role"])
        return rows

    def create_operator(self, username, password, role, actor) -> dict:
        s = self.store.get_settings()
        username = (username or "").strip()
        role = (role or "support").strip()
        if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
            raise ShopError("نام کاربری اپراتور باید ۳ تا ۳۲ حرف "
                            "انگلیسی/عدد باشد.")
        if role not in self.OPERATOR_ROLES:
            raise ShopError("نقش اپراتور معتبر نیست.")
        if len(password or "") < int(s["operator_password_min_length"]):
            raise ShopError(
                f"رمز اپراتور حداقل "
                f"{s['operator_password_min_length']} حرف باشد.")
        secret = totp_secret() if self.role_requires_2fa(role) else ""
        with self.store.lock, self.store.conn() as c:
            if c.execute("SELECT 1 FROM operators WHERE username=?",
                         (username,)).fetchone():
                raise ShopError("این نام کاربری اپراتور هست.", 409)
            cur = c.execute(
                "INSERT INTO operators(username,password_hash,role,"
                "totp_secret_enc,totp_enabled,created_at,created_by)"
                " VALUES(?,?,?,?,?,?,?)",
                (username, hash_password(password), role,
                 encrypt_secret(self.store.key, secret) if secret
                 else None, 1 if secret else 0, int(time.time()), actor))
            operator_id = int(cur.lastrowid)
        self.store.audit(actor, "operator.create",
                         f"{username} role={role}")
        result = {"id": operator_id, "username": username, "role": role,
                  "role_fa": self.ROLE_FA[role],
                  "totp_enabled": bool(secret)}
        if secret:
            # shown ONCE to the owner to hand to the person; never
            # stored in plaintext, never in the audit log
            result["totp_secret_once"] = secret
            result["totp_otpauth"] = (
                f"otpauth://totp/SalesPanel:{username}"
                f"?secret={secret}&issuer=SalesPanel")
        return result

    def _operator_row(self, operator_id):
        with self.store.conn() as c:
            row = c.execute("SELECT * FROM operators WHERE id=?",
                            (operator_id,)).fetchone()
        return dict(row) if row else None

    def _guard_last_owner(self, target, new_role=None, disabling=False,
                          deleting=False):
        if target["role"] != "owner":
            return
        if not (disabling or deleting
                or (new_role and new_role != "owner")):
            return
        with self.store.conn() as c:
            owners = c.execute(
                "SELECT COUNT(*) n FROM operators WHERE role='owner'"
                " AND disabled=0").fetchone()["n"]
        if owners <= 1:
            raise ShopError("آخرین مالک فعال را نمی‌شود حذف/غیرفعال/"
                            "تنزل کرد؛ اول یک مالک دیگر بساز.", 409)

    def update_operator(self, operator_id, actor, role=None,
                        disabled=None, password=None,
                        reset_totp=False) -> dict:
        s = self.store.get_settings()
        target = self._operator_row(operator_id)
        if not target:
            raise ShopError("اپراتور پیدا نشد.", 404)
        if role is not None and role not in self.OPERATOR_ROLES:
            raise ShopError("نقش اپراتور معتبر نیست.")
        self._guard_last_owner(
            target, new_role=role,
            disabling=bool(disabled) and not target["disabled"])
        if password and len(password) < int(
                s["operator_password_min_length"]):
            raise ShopError("رمز اپراتور کوتاه است.")
        secret = ""
        effective_role = role or target["role"]
        if reset_totp or (self.role_requires_2fa(effective_role)
                          and not target["totp_enabled"]):
            secret = totp_secret()
        with self.store.lock, self.store.conn() as c:
            if role is not None:
                c.execute("UPDATE operators SET role=? WHERE id=?",
                          (role, operator_id))
            if disabled is not None:
                c.execute("UPDATE operators SET disabled=? WHERE id=?",
                          (1 if disabled else 0, operator_id))
                if disabled:
                    c.execute("DELETE FROM sessions"
                              " WHERE operator_id=?", (operator_id,))
            if password:
                c.execute("UPDATE operators SET password_hash=?"
                          " WHERE id=?",
                          (hash_password(password), operator_id))
                c.execute("DELETE FROM sessions WHERE operator_id=?",
                          (operator_id,))
            if secret:
                c.execute(
                    "UPDATE operators SET totp_secret_enc=?,"
                    "totp_enabled=1 WHERE id=?",
                    (encrypt_secret(self.store.key, secret),
                     operator_id))
                c.execute("DELETE FROM sessions WHERE operator_id=?",
                          (operator_id,))
        self.store.audit(actor, "operator.update",
                         f"{target['username']} role={effective_role} "
                         f"disabled={disabled} "
                         f"password_reset={bool(password)} "
                         f"totp_reset={bool(secret)}")
        result = {"id": operator_id, "username": target["username"],
                  "role": effective_role}
        if secret:
            result["totp_secret_once"] = secret
            result["totp_otpauth"] = (
                f"otpauth://totp/SalesPanel:{target['username']}"
                f"?secret={secret}&issuer=SalesPanel")
        return result

    def delete_operator(self, operator_id, actor,
                        actor_id=None) -> dict:
        target = self._operator_row(operator_id)
        if not target:
            raise ShopError("اپراتور پیدا نشد.", 404)
        if actor_id is not None and int(actor_id) == int(operator_id):
            raise ShopError("خودت را نمی‌توانی حذف کنی.", 409)
        self._guard_last_owner(target, deleting=True)
        with self.store.lock, self.store.conn() as c:
            c.execute("DELETE FROM sessions WHERE operator_id=?",
                      (operator_id,))
            c.execute("DELETE FROM operators WHERE id=?",
                      (operator_id,))
        self.store.audit(actor, "operator.delete", target["username"])
        return {"deleted": operator_id, "username": target["username"]}

    def revoke_operator_sessions(self, operator_id, actor,
                                 keep_token_hash="") -> dict:
        with self.store.lock, self.store.conn() as c:
            if keep_token_hash:
                cur = c.execute(
                    "DELETE FROM sessions WHERE operator_id=?"
                    " AND token_hash<>?",
                    (operator_id, keep_token_hash))
            else:
                cur = c.execute("DELETE FROM sessions"
                                " WHERE operator_id=?", (operator_id,))
            removed = cur.rowcount
        self.store.audit(actor, "operator.sessions_revoked",
                         f"operator={operator_id} removed={removed}")
        return {"revoked": removed}

    # ---- section 9: rate limiting (spec §5, all public routes)
    def rate_check(self, category: str, ip: str) -> tuple[bool, int]:
        """Fixed-window limiter. Returns (allowed, retry_after_s).
        Limits/window are operator settings; 0 = unlimited."""
        s = self.store.get_settings()
        if not s["rate_limit_enabled"]:
            return True, 0
        limit = int(s.get(f"rate_{category}_per_window", 0) or 0)
        if limit <= 0:
            return True, 0
        window = int(s["rate_limit_window_seconds"])
        now = time.time()
        key = (category, ip or "?")
        with self._rate_lock:
            hits = [t for t in self._rate_buckets.get(key, [])
                    if now - t < window]
            if len(hits) >= limit:
                self._rate_buckets[key] = hits
                retry = max(1, int(window - (now - hits[0])) + 1) \
                    if hits else window
                return False, retry
            hits.append(now)
            self._rate_buckets[key] = hits
            if len(self._rate_buckets) > 10000:  # bound memory
                self._rate_buckets = {
                    k: v for k, v in self._rate_buckets.items()
                    if v and now - v[-1] < window}
        return True, 0


    # ---- customer auth (section 2; separate cookie/session table)
    def session_customer(self, handler) -> dict | None:
        token = ""
        auth = handler.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            token = auth[7:].strip()
        if not token:
            jar = cookies.SimpleCookie(handler.headers.get("Cookie", ""))
            morsel = jar.get("sales_customer")
            token = morsel.value if morsel else ""
        if not token:
            return None
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.store.conn() as c:
            row = c.execute(
                "SELECT s.csrf, cu.* FROM customer_sessions s"
                " JOIN customers cu ON cu.id=s.customer_id"
                " WHERE s.token_hash=? AND s.expires_at>?",
                (token_hash, int(time.time()))).fetchone()
        if not row or row["status"] != "active":
            return None
        result = dict(row)
        result["_via_bearer"] = bool(auth.startswith("Bearer "))
        return result

    def create_customer_session(self, customer_id: int) -> tuple[str, str]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        now = int(time.time())
        days = int(self.store.get_settings()["customer_session_days"])
        with self.store.lock, self.store.conn() as c:
            c.execute("INSERT INTO customer_sessions VALUES(?,?,?,?,?)",
                      (hashlib.sha256(token.encode()).hexdigest(),
                       customer_id, csrf, now + days * 86400, now))
        return token, csrf


class SalesHTTPServer(ThreadingHTTPServer):
    """TLS handshake per connection thread (never in the accept loop):
    wrapping the listening socket made handshakes serial and external
    clients intermittently got connection resets in live proof."""
    daemon_threads = True
    request_queue_size = 64
    ssl_context = None

    def get_request(self):
        sock, addr = super().get_request()
        try:
            import socket as _socket

            sock.setsockopt(_socket.IPPROTO_TCP, _socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if self.ssl_context is not None:
            sock = self.ssl_context.wrap_socket(
                sock, server_side=True, do_handshake_on_connect=False)
        return sock, addr

    def handle_error(self, request, client_address):
        import traceback

        traceback.print_exc()


# Mini-app page (spec §7): served by the sales panel on its own domain,
# same customer account. Telegram injects initData; the server validates
# its HMAC before any session exists. Device id (localStorage) binds the
# free trial to this phone together with the Telegram account.
MINIAPP_HTML = r"""<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>__SHOP_NAME__</title>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>
*{box-sizing:border-box}body{margin:0;font-family:Tahoma,system-ui,sans-serif;
background:#081228;color:#e8eefc;padding:16px}
.card{background:#0d1c42;border:1px solid #1c2f5e;border-radius:14px;
padding:16px;margin-bottom:14px}h1{font-size:20px}h2{font-size:16px;margin:0 0 10px}
label{display:block;font-size:13px;color:#b9cdf3;margin:10px 0 4px}
input{width:100%;padding:11px;border-radius:9px;border:1px solid #2a4484;
background:#081228;color:#fff;font-family:inherit}
button{display:block;width:100%;background:linear-gradient(135deg,#2563eb,#0e7490);
color:#fff;border:0;border-radius:10px;padding:12px;font-size:15px;
font-family:inherit;margin-top:12px;cursor:pointer}
button.ghost{background:#14265a}.muted{color:#8ea6cf;font-size:12px}
.ok{color:#4ade80}.bad{color:#f87171}.big{font-size:22px;font-weight:bold}
.plan{border:1px solid #2a4484;border-radius:12px;padding:12px;margin:10px 0}
</style></head><body>
<h1>🛒 __SHOP_NAME__</h1>
<div id=msg class=muted>در حال ورود با تلگرام…</div>
<div id=auth class=card style="display:none">
<h2>ورود / ثبت‌نام</h2>
<p class=muted>همان حساب فروشگاه؛ اگر حساب داری وارد شو تا به تلگرامت وصل شود.</p>
<label>جیمیل</label><input id=email dir=ltr autocomplete=email>
<label>رمز</label><input id=password type=password autocomplete=current-password>
<button onclick="doAuth('/api/miniapp/login')">ورود و وصل‌کردن حساب</button>
<button class=ghost onclick="doAuth('/api/miniapp/register')">ثبت‌نام با جیمیل</button>
</div>
<div id=main style="display:none">
<div class=card><h2>📊 وضعیت اشتراک</h2><div id=status>…</div>
<button class=ghost onclick="loadStatus()">تازه‌سازی وضعیت</button></div>
<div class=card><h2>🎁 تست رایگان</h2><div id=trial class=muted>
تست فقط یک‌بار برای هر گوشی است.</div>
<button onclick="claimTrial()">گرفتن تست رایگان</button></div>
<div class=card><h2>🛒 خرید / تمدید پلن</h2><div id=plans>…</div>
<div id=order></div></div>
<div class=card><h2>🔑 رمز اپ</h2><div id=apppw class=muted>
رمز اپ جدا از رمز حسابت است و نمایشش خودحذف‌شونده است.</div>
<button onclick="showAppPw(false)">نمایش رمز اپ</button>
<button class=ghost onclick="showAppPw(true)">ساخت رمز تازه (قبلی باطل می‌شود)</button></div>
<div class=card><h2>🆘 پشتیبانی</h2>
<label>پیام</label><input id=ticket>
<button onclick="sendTicket()">ارسال تیکت</button></div>
</div>
<script>
const tg = window.Telegram && window.Telegram.WebApp;
if (tg) { tg.ready(); tg.expand(); }
let token = "";
let deviceId = localStorage.getItem("sales_device_id");
if (!deviceId) {
  deviceId = "miniapp-" + Math.random().toString(36).slice(2) +
             Date.now().toString(36);
  localStorage.setItem("sales_device_id", deviceId);
}
const initData = tg ? tg.initData : "";
function show(text, cls) {
  const el = document.getElementById("msg");
  el.textContent = text; el.className = cls || "muted";
}
async function api(path, body, isForm) {
  const headers = {"X-Sales-Channel": "miniapp"};
  if (token) headers["Authorization"] = "Bearer " + token;
  let payload = body;
  if (body && !isForm) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const resp = await fetch(path, {method: body ? "POST" : "GET",
                                  headers, body: payload});
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || "خطا رخ داد.");
  return data;
}
async function boot() {
  if (!initData) {
    show("مینی‌اپ را از داخل تلگرام باز کن تا ورودت بررسی شود.", "bad");
    return;
  }
  try {
    const data = await api("/api/miniapp/auth",
                           {init_data: initData, device_id: deviceId});
    if (data.linked) { enter(data); }
    else {
      show("سلام " + (data.telegram_user.first_name || "") +
           " 👋 وارد شو یا ثبت‌نام کن.");
      document.getElementById("auth").style.display = "block";
    }
  } catch (e) { show(e.message, "bad"); }
}
async function doAuth(path) {
  try {
    const data = await api(path, {
      init_data: initData, device_id: deviceId,
      email: document.getElementById("email").value,
      identifier: document.getElementById("email").value,
      password: document.getElementById("password").value});
    enter(data);
  } catch (e) { show(e.message, "bad"); }
}
function enter(data) {
  token = data.token;
  document.getElementById("auth").style.display = "none";
  document.getElementById("main").style.display = "block";
  show("خوش آمدی " + data.customer.username + " ✅", "ok");
  loadStatus(); loadPlans();
}
function fmtBytes(n) {
  if (n === null || n === undefined) return "نامحدود";
  return (n / 1073741824).toFixed(2) + " گیگ";
}
async function loadStatus() {
  try {
    const data = await api("/api/customer/status");
    const sub = data.subscription;
    let html = "👤 " + data.customer.username +
      "<br>👛 موجودی: " + data.wallet.balance_toman.toLocaleString("fa-IR") +
      " تومان";
    if (!sub) html += "<br>اشتراکی نداری؛ تست بگیر یا پلن بخر.";
    else {
      html += "<br>وضعیت: <b>" + sub.state + "</b>" +
        (sub.is_trial ? " (تست 🎁)" : "") +
        "<br>حجم باقی‌مانده: " + fmtBytes(sub.remaining_bytes) +
        " از " + fmtBytes(sub.volume_bytes) +
        "<br>مانده تا انقضا: " + (sub.remaining_days ?? "—") + " روز و " +
        (sub.remaining_hours ?? "—") + " ساعت";
    }
    document.getElementById("status").innerHTML = html;
    const offer = data.trial && data.trial.offer;
    if (offer) document.getElementById("trial").textContent =
      offer.volume_gb + " گیگ برای " + offer.duration_days +
      " روز — فقط یک‌بار برای هر گوشی.";
  } catch (e) { show(e.message, "bad"); }
}
async function loadPlans() {
  try {
    const data = await api("/api/customer/plans");
    const box = document.getElementById("plans");
    if (!data.plans.length) { box.textContent = "هنوز پلنی نیست."; return; }
    box.innerHTML = "";
    data.plans.filter(p => p.kind === "subscription").forEach(p => {
      const div = document.createElement("div");
      div.className = "plan";
      div.innerHTML = "<b>" + p.name + "</b><br>" +
        (p.volume_gb ? p.volume_gb + " گیگ" : "نامحدود") + " / " +
        p.duration_days + " روز<br><span class=big>" +
        p.price_toman.toLocaleString("fa-IR") + " تومان</span>";
      const btn = document.createElement("button");
      btn.textContent = "خرید / تمدید این پلن";
      btn.onclick = () => buy(p.id);
      div.appendChild(btn); box.appendChild(div);
    });
  } catch (e) { show(e.message, "bad"); }
}
async function buy(planId) {
  try {
    let data;
    try {
      data = await api("/api/customer/orders",
                       {plan_id: planId, kind: "purchase"});
    } catch (e) {
      data = await api("/api/customer/orders",
                       {plan_id: planId, kind: "renewal"});
    }
    const o = data.order;
    const box = document.getElementById("order");
    if (o.status === "approved") {
      box.innerHTML = "<p class=ok>✅ سفارش " + o.code +
        " پرداخت و فعال شد.</p>"; loadStatus(); return;
    }
    box.innerHTML = "<p>🧾 سفارش " + o.code + "<br>مبلغ کارت‌به‌کارت: <b>" +
      o.amount_toman.toLocaleString("fa-IR") + " تومان</b><br>شماره کارت: " +
      (o.card_number || "—") + "<br>به نام: " + (o.card_holder || "—") +
      "</p><label>عکس رسید</label>" +
      "<input type=file id=receipt accept='image/*'>";
    const btn = document.createElement("button");
    btn.textContent = "ارسال رسید";
    btn.onclick = () => uploadReceipt(o.id);
    box.appendChild(btn);
  } catch (e) { show(e.message, "bad"); }
}
async function uploadReceipt(orderId) {
  const input = document.getElementById("receipt");
  if (!input.files.length) { show("عکس رسید را انتخاب کن.", "bad"); return; }
  const form = new FormData();
  form.append("receipt", input.files[0]);
  try {
    await api("/api/customer/orders/" + orderId + "/receipt", form, true);
    document.getElementById("order").innerHTML =
      "<p class=ok>✅ رسید رسید و در انتظار تأیید فروشگاه است؛ " +
      "نتیجه در ربات خبر داده می‌شود.</p>";
  } catch (e) { show(e.message, "bad"); }
}
async function claimTrial() {
  try {
    const data = await api("/api/miniapp/trial", {device_id: deviceId});
    show(data.message || "تست فعال شد 🎁", "ok"); loadStatus();
  } catch (e) { show(e.message, "bad"); }
}
async function showAppPw(rotate) {
  try {
    const data = await api("/api/miniapp/app-password", {rotate: !!rotate});
    const box = document.getElementById("apppw");
    box.innerHTML = "یوزرنیم: " + data.username + "<br>رمز اپ: <b dir=ltr>" +
      data.password + "</b><br><span class=muted>" +
      data.reveal_seconds + " ثانیه دیگر پنهان می‌شود.</span>";
    setTimeout(() => { box.textContent =
      "رمز اپ پنهان شد؛ برای دیدن دوباره دکمه را بزن."; },
      data.reveal_seconds * 1000);
  } catch (e) { show(e.message, "bad"); }
}
async function sendTicket() {
  try {
    const data = await api("/api/miniapp/ticket",
      {message: document.getElementById("ticket").value});
    show("✅ تیکت #" + data.ticket.id + " ثبت شد.", "ok");
    document.getElementById("ticket").value = "";
  } catch (e) { show(e.message, "bad"); }
}
boot();
</script></body></html>
"""


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = f"SalesPanel/{VERSION}"
        # HTTP/1.1 keep-alive: HTTP/1.0 close truncated larger TLS
        # responses in live proof (IncompleteRead on the settings page).
        protocol_version = "HTTP/1.1"
        timeout = 30

        def setup(self):
            if isinstance(self.request, ssl.SSLSocket):
                self.request.settimeout(30)
                self.request.do_handshake()
                self.request.settimeout(60)
            super().setup()

        def log_message(self, fmt, *args):  # never log query strings/secrets
            pass

        # ---- plumbing
        def send_body(self, code, body: bytes, ctype="text/html; charset=utf-8",
                      extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            headers = {"X-Content-Type-Options": "nosniff",
                       "X-Frame-Options": "DENY",
                       "Referrer-Policy": "no-referrer"}
            try:
                cfg = app.store.get_settings()
            except Exception:
                cfg = {}
            if cfg.get("security_headers_enabled", True):
                path_now = urllib.parse.urlparse(self.path).path
                miniapp = path_now in ("/miniapp", "/mini-app")
                headers["Content-Security-Policy"] = (
                    "default-src 'self'; script-src 'self' "
                    "'unsafe-inline' https://telegram.org; "
                    "style-src 'self' 'unsafe-inline'; "
                    "img-src 'self' data: blob:; connect-src 'self'; "
                    "font-src 'self' data:; object-src 'none'; "
                    "base-uri 'self'; form-action 'self'; "
                    + ("frame-ancestors https://web.telegram.org "
                       "https://*.telegram.org"
                       if miniapp else "frame-ancestors 'none'"))
                if miniapp:
                    headers["X-Frame-Options"] = "SAMEORIGIN"
                headers["Permissions-Policy"] = (
                    "camera=(), microphone=(), geolocation=(), "
                    "payment=()")
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                headers["Cross-Origin-Resource-Policy"] = "same-origin"
                if cfg.get("security_hsts_enabled", True) \
                        and self.is_https():
                    headers["Strict-Transport-Security"] = (
                        f"max-age={int(cfg.get('security_hsts_max_age_seconds', 31536000))}"
                        "; includeSubDomains")
            if ctype.startswith("application/json") or \
                    urllib.parse.urlparse(self.path).path not in (
                        "/shop", "/healthz"):
                headers.setdefault("Cache-Control", "no-store")
            headers.update(extra or {})
            for k, v in headers.items():
                if v:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def send_json(self, code, obj, extra=None):
            self.send_body(code, json.dumps(obj, ensure_ascii=False).encode(),
                           "application/json; charset=utf-8", extra)

        def redirect(self, to, extra=None):
            self.send_body(303, b"", extra={"Location": to, **(extra or {})})

        # ---- section 9: ip / https / cookies / rate limit / roles
        def client_ip(self) -> str:
            s_cfg = app.store.get_settings()
            if s_cfg["security_trust_proxy_headers"]:
                fwd = self.headers.get("X-Forwarded-For", "")
                if fwd:
                    return fwd.split(",")[0].strip()
            return self.client_address[0]

        def is_https(self) -> bool:
            if isinstance(self.request, ssl.SSLSocket):
                return True
            if app.config.get("tls_cert"):
                return True
            s_cfg = app.store.get_settings()
            return bool(s_cfg["security_trust_proxy_headers"]
                        and self.headers.get("X-Forwarded-Proto", "")
                        .split(",")[0].strip().lower() == "https")

        def cookie_header(self, name, value, max_age=None) -> str:
            mode = app.store.get_settings()[
                "security_cookie_secure_mode"]
            secure = mode == "always" or (mode == "auto"
                                          and self.is_https())
            parts = [f"{name}={value}", "Path=/", "HttpOnly",
                     "SameSite=Lax"]
            if secure:
                parts.append("Secure")
            if max_age is not None:
                parts.append(f"Max-Age={int(max_age)}")
            return "; ".join(parts)

        def rate_category(self, path: str) -> str:
            if path in ("/login", "/setup", "/pair", "/register",
                        "/customer/login", "/customer/forgot",
                        "/customer/reset", "/api/customer/register",
                        "/api/customer/login",
                        "/api/app/v1/auth/register",
                        "/api/app/v1/auth/login",
                        "/api/app/v1/auth/refresh",
                        "/api/miniapp/auth", "/api/miniapp/register",
                        "/api/miniapp/login"):
                return "auth"
            if path.startswith("/api/app/v1/"):
                return "app_api"
            if path.startswith("/api/miniapp/") or path in (
                    "/miniapp", "/mini-app"):
                return "miniapp"
            if "receipt" in path or "attachment" in path or \
                    path.endswith("/tickets") or \
                    "/backup/restore" in path:
                return "upload"
            if path.startswith("/customer/") or \
                    path.startswith("/api/customer/") or path in (
                        "/shop", "/register"):
                return "customer_api"
            return "public"

        def rate_gate(self, path: str) -> bool:
            """True = allowed. Every public route is limited (spec
            §5); authenticated operator traffic has its own generous
            bucket so the owner cannot lock themselves out of money
            pages by browsing, but is still bounded."""
            s_cfg = app.store.get_settings()
            if path == "/healthz" and s_cfg["rate_healthz_exempt"]:
                return True
            operator = app.session_operator(self)
            category = "operator" if operator else \
                self.rate_category(path)
            allowed, retry = app.rate_check(category, self.client_ip())
            if allowed:
                return True
            message = ("درخواست‌ها زیاد شد؛ کمی صبر کن و دوباره "
                       "امتحان کن.")
            if path.startswith("/api/"):
                self.send_json(429, {"error": message,
                                     "retry_after_seconds": retry},
                               {"Retry-After": str(retry)})
            else:
                self.send_body(
                    429,
                    f"<!doctype html><html lang=fa dir=rtl><meta "
                    f"charset=utf-8><title>محدودیت نرخ</title>"
                    f"<p>{esc(message)} ({retry} ثانیه)</p>".encode(),
                    extra={"Retry-After": str(retry)})
            return False

        def operator_role(self, operator) -> str:
            return (operator or {}).get("role") or "owner"

        def money(self, operator, value) -> str:
            """Support role never sees money (spec §5)."""
            if self.operator_role(operator) == "support":
                return "•••"
            return fmt_toman(value)

        def forbid_role(self, operator, path) -> bool:
            """Central role gate for operator routes. Returns True if
            the request was refused (403 already sent). Fail-closed:
            an unclassified operator route is owner-only."""
            role = self.operator_role(operator)
            if role == "owner":
                return False
            method = self.command
            # read-only finance for accountant; support reads ops
            finance_get = (
                path in ("/reports", "/api/reports", "/wallet",
                         "/api/wallet", "/discount-codes",
                         "/api/discount-codes", "/invites",
                         "/api/invites", "/audit", "/api/audit")
                or path.startswith(("/reports/", "/api/reports/",
                                    "/api/invites/"))
                or re.fullmatch(r"/customers/\d+/export", path)
                or re.fullmatch(r"/orders/\d+/receipt", path))
            shared_get = (
                path in ("/", "/orders", "/api/orders", "/plans",
                         "/api/plans", "/customers", "/api/customers",
                         "/trials", "/api/trials", "/resellers",
                         "/api/resellers", "/app", "/api/app-admin",
                         "/bot", "/api/bot", "/connection",
                         "/api/status", "/api/connection", "/api/outbox",
                         "/operators", "/tickets", "/api/tickets")
                or re.fullmatch(r"/orders/\d+", path)
                or re.fullmatch(r"/customers/\d+", path)
                or re.fullmatch(r"/resellers/\d+", path)
                or re.fullmatch(r"/api/resellers/\d+", path)
                or re.fullmatch(r"/tickets/\d+/attachment", path))
            accountant_get = (
                finance_get
                or path in ("/", "/orders", "/api/orders", "/plans",
                            "/api/plans", "/customers", "/api/customers",
                            "/operators")
                or re.fullmatch(r"/orders/\d+", path)
                or re.fullmatch(r"/customers/\d+", path))
            if method == "GET":
                if role == "accountant" and accountant_get:
                    return False
                if role == "support" and shared_get:
                    return False
            else:  # POST: accountant is read-only, full stop
                support_post = (
                    path in ("/bot/ticket-reply", "/api/bot/ticket-reply",
                             "/tickets/reply", "/api/tickets/reply",
                             "/connection/sync", "/api/sync",
                             "/connection/retry",
                             "/app/device-remove",
                             "/api/app-admin/device-remove",
                             "/operators/self/password",
                             "/operators/self/revoke-others")
                    or re.fullmatch(r"/customers/\d+/status", path))
                if role == "support" and support_post:
                    return False
                if role == "accountant" and path in (
                        "/operators/self/password",
                        "/operators/self/revoke-others"):
                    return False
            message = ("این بخش برای نقش تو بسته است: پشتیبانی به پول "
                       "دسترسی ندارد و حسابدار فقط خواندن مالی است."
                       if role == "support" else
                       "حسابدار فقط خواندن مالی است و نمی‌تواند "
                       "تغییری بدهد.")
            if path.startswith("/api/"):
                self.send_json(403, {"error": message, "role": role})
            else:
                self.send_body(
                    403,
                    ("<!doctype html><html lang=fa dir=rtl>"
                     "<meta charset=utf-8><title>دسترسی بسته است"
                     f"</title><h2>دسترسی بسته است</h2><p>{esc(message)}"
                     "</p>").encode())
            return True

        def read_form(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            ctype = self.headers.get("Content-Type") or ""
            # receipts/backups may be a few MB; everything else small
            # (both limits are operator settings, section 9)
            cfg = app.store.get_settings()
            if "multipart/form-data" in ctype:
                limit = max(int(cfg["security_max_upload_mb"]),
                            int(cfg["backup_restore_max_mb"])) \
                    * 1024 * 1024
            else:
                limit = int(cfg["security_max_body_mb"]) * 1024 * 1024
            if length > limit:
                raise ValueError(
                    "حجم درخواست از سقف تنظیمات بیشتر است.")
            raw = self.rfile.read(min(length, limit))
            if "application/json" in ctype:
                return json.loads(raw.decode() or "{}")
            if "multipart/form-data" in ctype:
                return self._parse_multipart(raw, ctype)
            parsed = urllib.parse.parse_qs(raw.decode())
            return {k: v[0] for k, v in parsed.items()}

        def _parse_multipart(self, raw: bytes, ctype: str) -> dict:
            match = re.search(r"boundary=([^;]+)", ctype)
            if not match:
                raise ValueError("multipart boundary missing")
            boundary = match.group(1).strip().strip('"').encode()
            form: dict = {}
            for part in raw.split(b"--" + boundary):
                if b"\r\n\r\n" not in part:
                    continue
                head, data = part.split(b"\r\n\r\n", 1)
                if data.endswith(b"\r\n"):
                    data = data[:-2]
                name_m = re.search(rb'name="([^"]+)"', head)
                if not name_m:
                    continue
                name = name_m.group(1).decode()
                if b"filename=" in head:
                    form[name] = data  # bytes; sniffed later, never trusted
                else:
                    form[name] = data.decode(errors="replace")
            return form

        def page(self, title, body, operator=None, active=""):
            conn = app.store.connection() or {}
            if operator and conn.get("main_panel_url"):
                state = ('<span class="ok">● متصل</span>' if conn.get("last_sync_ok")
                         else '<span class="warn">● جفت‌شده، همگام‌سازی ناموفق</span>')
                conn_html = (f"پنل اصلی: {state}<br>{esc(conn['main_panel_url'])}<br>"
                             f"آخرین همگام‌سازی: {fmt_ts(conn.get('last_sync_at'))}")
            elif operator:
                conn_html = '<span class="bad">● به پنل اصلی وصل نیست</span>'
            else:
                # signed-out pages (setup/login) never reveal the main
                # panel address or sync state (section-10 review)
                conn_html = "" 
            nav = ""
            if operator:
                role = operator.get("role") or "owner"
                items = [("/", "داشبورد"), ("/orders", "سفارش‌ها"),
                         ("/plans", "پلن‌ها"), ("/customers", "مشتری‌ها"),
                         ("/wallet", "کیف پول و وفاداری"),
                         ("/discount-codes", "کدهای تخفیف"),
                         ("/trials", "تست رایگان و سوءاستفاده"),
                         ("/resellers", "نماینده‌ها"),
                         ("/invites", "دعوت و درآمد"),
                         ("/bot", "ربات تلگرام و مینی‌اپ"),
                         ("/tickets", "تیکت‌های پشتیبانی"),
                         ("/app", "اپ موبایل و کانفیگ"),
                         ("/reports", "گزارش مالی"),
                         ("/backup", "بکاپ و بازیابی"),
                         ("/operators", "اپراتورها و نقش‌ها"),
                         ("/audit", "لاگ ممیزی"),
                         ("/connection", "اتصال به پنل اصلی"),
                         ("/test-user", "کاربر آزمایشی"),
                         ("/settings", "تنظیمات فروش"), ("/shop", "فروشگاه مشتری"),
                         ("/logout", "خروج")]
                if role == "support":  # no money (spec §5)
                    hidden = {"/wallet", "/discount-codes", "/invites",
                              "/reports", "/backup", "/audit",
                              "/settings", "/test-user"}
                    items = [i for i in items if i[0] not in hidden]
                elif role == "accountant":  # read-only finance
                    hidden = {"/backup", "/settings", "/test-user", "/tickets",
                              "/trials", "/resellers", "/bot", "/app",
                              "/connection"}
                    items = [i for i in items if i[0] not in hidden]
                nav = "".join(
                    f'<a href="{href}" class="{"on" if href == active else ""}">'
                    f"{label}</a>" for href, label in items)
            nav_html = (f"<details class=navbox open><summary>☰ منو</summary>"
                        f"<div class=navlinks>{nav}</div></details>"
                        if nav else "")
            conn_box = (f"<div class=conn>{conn_html}</div>"
                        if conn_html else "")
            doc = (f"<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>"
                   f"<meta name=viewport content='width=device-width,initial-scale=1'>"
                   f"<title>{esc(title)} — پنل فروش</title><style>{CSS}</style></head>"
                   f"<body><div class=wrap><aside class=side><h1>🛒 پنل فروش</h1>"
                   f"{nav_html}{conn_box}</aside>"
                   f"<main>{body}</main>"
                   "<script>if(window.innerWidth<=760){document.querySelectorAll("
                   "'details.navbox').forEach(function(d){d.removeAttribute('open')})}"
                   "</script>"
                   + (TABIFY_JS if active in TABIFY_PATHS else "")
                   + "</div></body></html>")
            self.send_body(200, doc.encode())

        def customer_page(self, title, body, customer=None):
            s = app.store.get_settings()
            shop_name = s["shop_name"] or "فروشگاه"
            if customer:
                reseller_nav = ('<a href="/customer/reseller">بخش نماینده</a>'
                                if app.shop.reseller_for(customer["id"])
                                else "")
                nav = (f'<a href="/shop">پلن‌ها</a>'
                       f'<a href="/customer/trial">تست رایگان 🎁</a>'
                       f'{reseller_nav}'
                       f'<a href="/customer/account">حساب من '
                       f'(<span dir=ltr>{esc(customer["username"])}</span>)</a>'
                       f'<a href="/customer/wallet">کیف پول</a>'
                       f'<a href="/customer/invite">دعوت و درآمد 🎁</a>'
                       f'<a href="/customer/privacy">حریم خصوصی</a>'
                       f'<a href="/customer/logout">خروج</a>')
            else:
                nav = ('<a href="/shop">پلن‌ها</a>'
                       '<a href="/customer/login">ورود</a>'
                       '<a href="/register">ثبت‌نام با جیمیل</a>')
            support = ""
            if s["support_username"]:
                support = (f'<div class=conn>پشتیبانی: '
                           f'<span dir=ltr>{esc(s["support_username"])}</span></div>')
            doc = (f"<!doctype html><html lang=fa dir=rtl><head><meta charset=utf-8>"
                   f"<meta name=viewport content='width=device-width,initial-scale=1'>"
                   f"<title>{esc(title)} — {esc(shop_name)}</title>"
                   f"<style>{CSS}</style></head>"
                   f"<body><div class=wrap><aside class=side>"
                   f"<h1>🛒 {esc(shop_name)}</h1>"
                   f"<details class=navbox open><summary>☰ منو</summary>"
                   f"<div class=navlinks>{nav}</div></details>{support}</aside>"
                   f"<main>{body}</main>"
                   "<script>if(window.innerWidth<=760){document.querySelectorAll("
                   "'details.navbox').forEach(function(d){d.removeAttribute('open')})}"
                   "document.querySelectorAll('[data-copy]').forEach("
                   "function(b){b.addEventListener('click',function(){"
                   "var t=b.getAttribute('data-copy');"
                   "function done(){b.textContent='کپی شد ✓'}"
                   "if(navigator.clipboard&&navigator.clipboard.writeText){"
                   "navigator.clipboard.writeText(t).then(done).catch(done)}"
                   "else{var i=document.createElement('input');i.value=t;"
                   "document.body.appendChild(i);i.select();"
                   "try{document.execCommand('copy')}catch(e){}"
                   "i.remove();done()}})})"
                   "</script></div></body></html>")
            self.send_body(200, doc.encode())

        def require_operator(self):
            operator = app.session_operator(self)
            if operator is None:
                if self.path.startswith("/api/"):
                    self.send_json(401, {"error": "login required"})
                elif app.operator_count() == 0:
                    self.redirect("/setup")
                else:
                    self.redirect("/login")
                return None
            return operator

        def check_csrf(self, operator, form) -> bool:
            token = form.get("_csrf") or self.headers.get("X-CSRF-Token", "")
            if hmac.compare_digest(str(token), operator["csrf"]):
                return True
            self.send_json(403, {"error": "csrf check failed"})
            return False

        def require_customer(self, api=False):
            customer = app.session_customer(self)
            if customer is None:
                if api or self.path.startswith("/api/"):
                    self.send_json(401, {"error": "customer login required"})
                else:
                    self.redirect("/customer/login")
                return None
            return customer

        def check_customer_csrf(self, customer, form) -> bool:
            if customer.get("_via_bearer"):
                return True  # token auth is not cookie-ambient
            token = form.get("_csrf") or self.headers.get("X-CSRF-Token", "")
            if hmac.compare_digest(str(token), customer["csrf"]):
                return True
            self.send_json(403, {"error": "csrf check failed"})
            return False

        # ---- routes
        def do_HEAD(self):
            path = urllib.parse.urlparse(self.path).path
            if path == "/api/app/v1/update/apk":
                try:
                    return self._serve_update_apk(head=True)
                except ShopError as e:
                    return self.send_json(e.status, {"error": str(e)})
            self.send_response(501)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            try:
                if not self.rate_gate(path):
                    return
                if path == "/healthz":
                    return self.send_json(200, {"ok": True, "version": VERSION,
                                                "paired": bool(app.store.connection())})
                if path == "/setup":
                    return self.setup_page()
                if path == "/login":
                    return self.login_page()
                if path == "/logout":
                    return self.logout()
                # customer-facing (section 2)
                if path in ("/shop", "/register", "/customer/login",
                            "/customer/logout", "/customer/account",
                            "/customer/wallet", "/customer/trial",
                            "/customer/reseller", "/customer/invite",
                            "/customer/forgot", "/customer/privacy",
                            "/customer/export") or \
                        re.fullmatch(r"/customer/order/\d+", path):
                    return self.customer_get(path)
                if path in ("/miniapp", "/mini-app"):
                    return self.miniapp_page()
                if path == "/api/customer/plans":
                    return self.send_json(200, {"plans": [
                        self.public_plan(p)
                        for p in app.shop.plans(active_only=True)]})
                if path.startswith("/api/app/v1/"):
                    return self.app_api_get(path)
                if path in ("/api/customer/me", "/api/customer/status",
                            "/api/customer/orders", "/api/customer/wallet",
                            "/api/customer/trial",
                            "/api/customer/reseller",
                            "/api/customer/invite"):
                    customer = self.require_customer(api=True)
                    if customer is None:
                        return
                    return self.customer_api_get(path, customer)
                operator = self.require_operator()
                if operator is None:
                    return
                if self.forbid_role(operator, path):
                    return
                if path == "/":
                    return self.dashboard(operator)
                if path == "/reports":
                    return self.reports_page(operator)
                if path in ("/api/reports", "/reports/export.csv",
                            "/reports/export.xlsx",
                            "/api/reports/export.csv",
                            "/api/reports/export.xlsx"):
                    return self.reports_api(operator, path)
                if path == "/backup":
                    return self.backup_page(operator)
                if path == "/api/backup":
                    return self.backup_api_list(operator)
                if re.fullmatch(r"/api/backup/\d+/download", path):
                    return self.backup_download(
                        operator, int(path.split("/")[3]))
                if path == "/operators":
                    return self.operators_page(operator)
                if path == "/api/operators":
                    return self.send_json(200, {
                        "operators": app.list_operators(),
                        "me": {"id": operator["id"],
                               "username": operator["username"],
                               "role": operator.get("role") or "owner"}})
                if path == "/audit":
                    return self.audit_page(operator)
                if path in ("/api/audit", "/audit/export.csv"):
                    return self.audit_api(operator, path)
                if re.fullmatch(r"/customers/\d+/export", path):
                    return self.customer_export_download(
                        operator, int(path.split("/")[2]))
                if path == "/orders":
                    return self.orders_page(operator)
                if re.fullmatch(r"/orders/\d+", path):
                    return self.order_detail_page(
                        operator, int(path.rsplit("/", 1)[1]))
                if re.fullmatch(r"/orders/\d+/receipt", path):
                    return self.order_receipt_file(
                        int(path.split("/")[2]))
                if path == "/plans":
                    return self.plans_page(operator)
                if path == "/customers":
                    return self.customers_page(operator)
                if re.fullmatch(r"/customers/\d+", path):
                    return self.customer_detail_page(
                        operator, int(path.rsplit("/", 1)[1]))
                if path == "/api/orders":
                    return self.api_orders(operator)
                if path == "/api/plans":
                    return self.send_json(200, {"plans": app.shop.plans()})
                if path == "/api/customers":
                    return self.api_customers(operator)
                if path == "/tickets":
                    return self.tickets_page(operator)
                if path == "/api/tickets":
                    status = urllib.parse.parse_qs(
                        urllib.parse.urlparse(self.path).query
                    ).get("status", [""])[0]
                    return self.send_json(200, {
                        "tickets": app.shop.tickets(limit=100,
                                                     status=status)})
                if path == "/wallet":
                    return self.wallet_page(operator)
                if path == "/discount-codes":
                    return self.discount_codes_page(operator)
                if path == "/api/wallet":
                    return self.api_wallet()
                if path == "/api/discount-codes":
                    return self.send_json(200, {
                        "discount_codes": app.shop.discount_codes()})
                if path == "/trials":
                    return self.trials_page(operator)
                if path == "/api/trials":
                    return self.api_trials()
                if path == "/resellers":
                    return self.resellers_page(operator)
                if re.fullmatch(r"/resellers/\d+", path):
                    return self.reseller_detail_page(
                        operator, int(path.rsplit("/", 1)[1]))
                if path == "/api/resellers":
                    return self.send_json(200, {
                        "stats": app.shop.reseller_stats(),
                        "resellers": [self.public_reseller(i)
                                      for i in app.shop.resellers_list()]})
                if re.fullmatch(r"/api/resellers/\d+", path):
                    info = app.shop.reseller_info(
                        int(path.rsplit("/", 1)[1]), operator=True)
                    if not info:
                        return self.send_json(
                            404, {"error": "reseller not found"})
                    return self.send_json(
                        200, {"reseller": self.public_reseller(info)})
                if path == "/app":
                    return self.app_page(operator)
                if path == "/api/app-admin":
                    return self.send_json(200, app.shop.app_admin_stats())
                if re.fullmatch(r"/tickets/\d+/attachment", path):
                    ticket = app.shop.ticket(int(path.split("/")[2]))
                    if not ticket or not ticket.get("attachment_path"):
                        return self.send_json(404, {"error": "not found"})
                    data = (app.store.data_dir
                            / ticket["attachment_path"]).read_bytes()
                    return self.send_body(
                        200, data,
                        ticket.get("attachment_mime")
                        or "application/octet-stream")
                if path == "/bot":
                    return self.bot_page(operator)
                if path == "/api/bot":
                    return self.send_json(200, {
                        "bot": app.bot.public_status(),
                        "tickets": app.shop.tickets(limit=30)})
                if path == "/invites":
                    return self.invites_page(operator)
                if path == "/api/invites":
                    return self.send_json(200, {
                        "stats": app.shop.invite_stats()})
                if re.fullmatch(r"/api/invites/\d+", path):
                    return self.send_json(200, {"invite": app.shop.invite_info(
                        int(path.rsplit("/", 1)[1]), operator=True)})
                if path == "/connection":
                    return self.connection_page(operator)
                if path == "/settings":
                    return self.settings_page(operator)
                if path == "/test-user":
                    return self.test_user_page(operator)
                if path == "/api/status":
                    return self.api_status()
                if path == "/api/settings":
                    return self.send_json(200, app.store.get_settings())
                if path == "/api/connection":
                    return self.api_connection()
                if path == "/api/outbox":
                    with app.store.conn() as c:
                        rows = [dict(r) for r in c.execute(
                            "SELECT * FROM outbox ORDER BY id DESC LIMIT 100")]
                    return self.send_json(200, {"outbox": rows})
                if path == "/api/test-users":
                    with app.store.conn() as c:
                        rows = [dict(r) for r in c.execute(
                            "SELECT * FROM tracked_users ORDER BY created_at DESC")]
                    return self.send_json(200, {"users": rows})
                self.send_json(404, {"error": "not found"})
            except ShopError as e:
                self.send_json(e.status, {"error": str(e)})
            except Exception as e:  # honest 500, no stack leak
                self.send_json(500, {"error": str(e)[:300]})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            try:
                if not self.rate_gate(path):
                    return
                form = self.read_form()
                if path == "/setup":
                    return self.setup_submit(form)
                if path == "/login":
                    return self.login_submit(form)
                if path == "/pair":
                    return self.pair(form)
                if path.startswith("/api/app/v1/"):
                    return self.app_api_post(path, form)
                if path in ("/api/miniapp/auth", "/api/miniapp/register",
                            "/api/miniapp/login"):
                    return self.miniapp_auth(path, form)
                # customer-facing posts (section 2)
                if path in ("/register", "/customer/login",
                            "/customer/forgot", "/customer/reset",
                            "/api/customer/register",
                            "/api/customer/login"):
                    return self.customer_auth_post(path, form)
                if path.startswith("/customer/") or \
                        path.startswith("/api/customer/") or \
                        path.startswith("/api/miniapp/"):
                    customer = self.require_customer(
                        api=path.startswith("/api/"))
                    if customer is None:
                        return
                    if not self.check_customer_csrf(customer, form):
                        return
                    return self.customer_post(path, form, customer)
                operator = self.require_operator()
                if operator is None:
                    return
                if not self.check_csrf(operator, form):
                    return
                if self.forbid_role(operator, path):
                    return
                if path in ("/backup/create", "/api/backup/create",
                            "/backup/schedule-passphrase",
                            "/api/backup/schedule-passphrase",
                            "/backup/restore", "/api/backup/restore",
                            "/backup/run-scheduled",
                            "/api/backup/run-scheduled") or \
                        re.fullmatch(
                            r"/(api/)?backup/\d+/delete", path):
                    return self.backup_submit(operator, form, path)
                if path in ("/operators", "/api/operators",
                            "/operators/self/password",
                            "/operators/self/revoke-others") or \
                        re.fullmatch(
                            r"/(api/)?operators/\d+/(update|delete|"
                            r"revoke-sessions)", path):
                    return self.operators_submit(operator, form, path)
                if re.fullmatch(r"/(api/)?customers/\d+/delete-account",
                                path):
                    return self.customer_delete_submit(
                        operator, form, path)
                if path in ("/app/device-remove",
                            "/api/app-admin/device-remove"):
                    result = app.shop.app_remove_device(
                        int(form.get("customer_id") or 0),
                        int(form.get("device_id") or 0),
                        operator=operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.app_page(operator, "دستگاه حذف و نشست‌هایش باطل شد.")
                if path in ("/tickets/reply", "/api/tickets/reply"):
                    ticket = app.shop.reply_ticket(
                        int(form.get("ticket_id") or 0),
                        operator["username"], form.get("reply", ""),
                        close=form.get("close") in ("1", "true", True))
                    if path.startswith("/api/"):
                        return self.send_json(
                            200, {"ok": True, "ticket": ticket})
                    return self.tickets_page(
                        operator,
                        message=f"پاسخ تیکت #{ticket['id']} ارسال شد ✓")
                if re.fullmatch(r"/(api/)?bot/(install|start|stop|restart|"
                                r"delete|channel|alerts|alert-token-clear|"
                                r"test-alert|backup|restore|ticket-reply)",
                                path):
                    return self.bot_submit(operator, form, path)
                if path == "/settings":
                    return self.settings_submit(operator, form)
                if path == "/api/settings":
                    smtp_pw = form.pop("smtp_password", None)
                    cleaned = app.store.set_settings(
                        {k: v for k, v in form.items()
                         if not k.startswith("_")})
                    if smtp_pw:
                        app.store.set_secret("smtp_password", str(smtp_pw))
                    app.store.audit(operator["username"], "settings.update",
                                    ",".join(sorted(cleaned)))
                    return self.send_json(200, {"ok": True, "updated": cleaned})
                if path in ("/plans", "/api/plans"):
                    return self.plan_submit(operator, form, path)
                if re.fullmatch(r"/plans/\d+/delete", path) or \
                        re.fullmatch(r"/api/plans/\d+/delete", path):
                    result = app.shop.delete_plan(int(path.split("/")[-2]))
                    app.store.audit(operator["username"], "plan.delete",
                                    f"{path} {result}")
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True,
                                                    "result": result})
                    return self.redirect("/plans")
                if re.fullmatch(r"/(api/)?orders/\d+/(approve|reject)", path):
                    return self.order_review_submit(operator, form, path)
                if re.fullmatch(r"/customers/\d+/status", path):
                    return self.customer_status_submit(operator, form, path)
                if path in ("/discount-codes", "/api/discount-codes"):
                    return self.discount_code_submit(operator, form, path)
                if re.fullmatch(r"/(api/)?discount-codes/\d+/delete", path):
                    result = app.shop.delete_discount_code(
                        int(path.split("/")[-2]))
                    app.store.audit(operator["username"], "discount.delete",
                                    f"{path} {result}")
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True,
                                                    "result": result})
                    return self.redirect("/discount-codes")
                if re.fullmatch(r"/(api/)?orders/\d+/refund", path):
                    return self.order_refund_submit(operator, form, path)
                if re.fullmatch(r"/(api/)?customers/\d+/wallet-adjust", path):
                    return self.wallet_adjust_submit(operator, form, path)
                if re.fullmatch(r"/(api/)?wallet/ledger/\d+/reverse", path):
                    result = app.shop.reverse_ledger(
                        int(path.split("/")[-2]), operator["username"],
                        form.get("reason", ""))
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.wallet_page(operator, "تراکنش برگشت خورد ✓")
                if path in ("/resellers", "/api/resellers"):
                    return self.reseller_submit(operator, form, path)
                if re.fullmatch(r"/(api/)?resellers/\d+/status", path):
                    result = app.shop.set_reseller_status(
                        int(path.split("/")[-2]), form.get("status"),
                        operator=operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {
                            "ok": True,
                            "reseller": self.public_reseller(result)})
                    return self.reseller_detail_page(
                        operator, result["customer_id"],
                        "وضعیت نماینده عوض شد." if
                        form.get("status") == "disabled_full" else
                        "وضعیت نماینده عوض شد؛ مشتری‌های موجودش قطع نشدند.")
                if re.fullmatch(r"/(api/)?resellers/\d+/link", path):
                    result = app.shop.link_customer_to_reseller(
                        int(path.split("/")[-2]),
                        form.get("customer") or form.get("customer_id"),
                        actor=operator["username"], operator=True)
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.reseller_detail_page(
                        operator, int(path.split("/")[-2]),
                        "مشتری لینک شد ✓")
                if re.fullmatch(r"/(api/)?resellers/\d+/unlink", path):
                    result = app.shop.unlink_customer_from_reseller(
                        int(form.get("customer_id") or 0),
                        actor=operator["username"], operator=True)
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.reseller_detail_page(
                        operator, int(path.split("/")[-2]),
                        "لینک قطع شد؛ اشتراک مشتری دست نخورده ماند.")
                if path in ("/invites/settle", "/api/invites/settle"):
                    force = [form["commission_id"]] \
                        if form.get("commission_id") else None
                    result = app.shop.settle_invite_commissions(
                        force_ids=force, operator=operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.invites_page(
                        operator,
                        f"{result['settled_count']} کمیسیون تسویه شد ✓")
                if re.fullmatch(r"/(api/)?invites/commission/\d+/cancel",
                                path):
                    result = app.shop.cancel_invite_commission(
                        int(path.split("/")[-2]), operator["username"],
                        form.get("reason", ""))
                    if path.startswith("/api/"):
                        return self.send_json(200, result)
                    return self.invites_page(operator,
                                             "کمیسیون لغو/برگشت خورد.")
                if re.fullmatch(r"/(api/)?customers/\d+/invite", path):
                    result = app.shop.assign_inviter(
                        int(path.split("/")[-2]), form.get("inviter_id"),
                        operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.customer_detail_page(
                        operator, int(path.split("/")[-2]),
                        "دعوت‌کننده ثبت شد ✓")
                if re.fullmatch(r"/(api/)?customers/\d+/invite-disable",
                                path):
                    result = app.shop.set_invite_disabled(
                        int(path.split("/")[-2]),
                        form.get("disabled") in ("1", "true", True),
                        operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.customer_detail_page(
                        operator, int(path.split("/")[-2]),
                        "وضعیت کد دعوت عوض شد.")
                if re.fullmatch(r"/(api/)?customers/\d+/invite-regenerate",
                                path):
                    result = app.shop.regenerate_invite_code(
                        int(path.split("/")[-2]),
                        operator=operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.customer_detail_page(
                        operator, int(path.split("/")[-2]),
                        "کد دعوت تازه ساخته شد؛ کد قبلی باطل است.")
                if path in ("/trials/exception", "/api/trials/exception"):
                    return self.trial_exception_submit(operator, form, path)
                if re.fullmatch(r"/(api/)?trials/exception/\d+/revoke",
                                path):
                    result = app.shop.revoke_trial_exception(
                        int(path.split("/")[-2]), operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.trials_page(operator, "استثنا لغو شد.")
                if path in ("/trials/block", "/api/trials/block"):
                    result = app.shop.block_trial_device(
                        operator["username"], form.get("reason", ""),
                        form.get("ledger_id"))
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.trials_page(
                        operator, "گوشی برای تست رایگان مسدود شد.")
                if re.fullmatch(r"/(api/)?trials/block/\d+/unblock", path):
                    result = app.shop.unblock_trial_device(
                        int(path.split("/")[-2]), operator["username"])
                    if path.startswith("/api/"):
                        return self.send_json(200, {"ok": True, **result})
                    return self.trials_page(operator, "مسدودی برداشته شد.")
                if path == "/connection/sync" or path == "/api/sync":
                    result = app.worker.sync_once()
                    app.worker.drain_once()
                    result["maintenance"] = app.shop.maintenance()
                    app.worker.drain_once()
                    if path.startswith("/api/"):
                        return self.send_json(200, result)
                    return self.redirect("/connection")
                if path == "/connection/retry":
                    with app.store.lock, app.store.conn() as c:
                        c.execute("UPDATE outbox SET status='pending',attempts=0,"
                                  "next_retry_at=0 WHERE id=? AND status='failed'",
                                  (int(form.get("id") or 0),))
                        c.execute("UPDATE orders SET activation_state='queued'"
                                  " WHERE outbox_id=? AND"
                                  " activation_state='failed'",
                                  (int(form.get("id") or 0),))
                        ob = c.execute("SELECT payload_json FROM outbox"
                                       " WHERE id=?",
                                       (int(form.get("id") or 0),)
                                       ).fetchone()
                        meta = (json.loads(ob["payload_json"])
                                .get("_meta") or {}) if ob else {}
                        if meta.get("bulk_item_id"):
                            c.execute(
                                "UPDATE reseller_order_items"
                                " SET status='queued' WHERE id=?",
                                (meta["bulk_item_id"],))
                            c.execute(
                                "UPDATE orders SET"
                                " activation_state='queued' WHERE id=?",
                                (meta.get("order_id"),))
                        if meta.get("trial_ledger_id"):
                            c.execute(
                                "UPDATE trial_ledger SET"
                                " status='pending_activation' WHERE id=?"
                                " AND status='activation_failed'",
                                (meta["trial_ledger_id"],))
                            c.execute(
                                "UPDATE subscriptions SET"
                                " status='pending_activation' WHERE id=?"
                                " AND status='activation_failed'",
                                (meta.get("subscription_id"),))
                    app.worker.drain_once()
                    return self.redirect("/connection")
                if path == "/test-user" or path == "/api/test-users":
                    return self.test_user_submit(operator, form, path)
                self.send_json(404, {"error": "not found"})
            except ShopError as e:
                self.send_json(e.status, {"error": str(e)})
            except ValueError as e:
                self.send_json(422, {"error": str(e)})
            except Exception as e:
                self.send_json(500, {"error": str(e)[:300]})

        # --------------------------------- section 8: app API (v1)
        # Versioned contract: every response carries api_version +
        # server_time; errors are {ok:false,error:{code,message_fa}}
        # so an old app shows a clear Persian message, never a crash.
        def app_json(self, code, obj):
            self.send_json(code, {"ok": code < 400,
                                  "api_version": APP_API_VERSION,
                                  "server_time": int(time.time()),
                                  **obj},
                           {"Cache-Control": "no-store"})

        def app_error(self, exc):
            code = getattr(exc, "status", 400)
            body = {"error": {"code": code, "message_fa": str(exc)}}
            if getattr(exc, "entitlement", None):
                body["entitlement"] = exc.entitlement
            if getattr(exc, "devices", None) is not None:
                body["devices"] = exc.devices
                body["device_cap"] = getattr(exc, "device_cap", None)
            self.app_json(code, body)

        def _app_settings_gate(self, key=None):
            s = app.store.get_settings()
            if not s.get("app_api_enabled", True):
                raise ShopError("API اپ در حال حاضر خاموش است.", 403)
            if key and not s.get(key, True):
                raise ShopError("این بخش در اپ خاموش است.", 403)
            return s

        def require_app(self):
            auth = self.headers.get("Authorization", "")
            token = auth[7:].strip() if auth.startswith("Bearer ") else ""
            return app.shop.app_authenticate(token)

        def _app_customer_payload(self, cust):
            return {"id": cust["id"], "email": cust["email"],
                    "username": cust["username"],
                    "email_verified": bool(cust["email_verified"])}

        def _app_auth_result(self, cust, device, tokens):
            profile = app.shop.app_profile(cust["id"], live_sync=False)
            return {"customer": self._app_customer_payload(cust),
                    "device": app.shop.app_device_public(device,
                                                         device["id"]),
                    "tokens": tokens,
                    "entitlement": profile["entitlement"],
                    "subscription": profile["subscription"]}

        _apk_meta_cache = {}

        def _apk_meta(self, apk):
            st = apk.stat()
            key = (str(apk), st.st_size, st.st_mtime_ns)
            hit = self._apk_meta_cache.get(key)
            if hit:
                return hit
            h = hashlib.sha256()
            with open(apk, "rb") as fh:
                for chunk in iter(lambda: fh.read(262144), b""):
                    h.update(chunk)
            meta = {"size": st.st_size, "sha256": h.hexdigest(),
                    "etag": f'"{st.st_size:x}-{st.st_mtime_ns:x}"'}
            self._apk_meta_cache.clear()
            self._apk_meta_cache[key] = meta
            return meta

        def _serve_update_apk(self, head=False, apk=None,
                              ctype="application/vnd.android.package-archive",
                              fname="zagros-update.apk"):
            if apk is None:
                apk = app.store.data_dir / "app-update.apk"
            if not apk.exists():
                raise ShopError("فایل به‌روزرسانی روی سرور نیست.", 404)
            meta = self._apk_meta(apk)
            size, etag = meta["size"], meta["etag"]
            start, end, partial = 0, size - 1, False
            range_hdr = (self.headers.get("Range") or "").strip()
            if_range = (self.headers.get("If-Range") or "").strip()
            if range_hdr and (not if_range or if_range == etag):
                m = re.fullmatch(r"bytes=(\d*)-(\d*)", range_hdr)
                if m and (m.group(1) or m.group(2)):
                    if m.group(1):
                        start = int(m.group(1))
                        end = int(m.group(2)) if m.group(2) else size - 1
                    else:  # suffix range: last N bytes
                        start = max(0, size - int(m.group(2)))
                    if start >= size or end < start:
                        # FR-020: a stale/oversized partial on an old
                        # client must recover, not stick forever on
                        # 416 + "size mismatch": ignore the bogus
                        # Range and serve the full file (200), which
                        # legacy clients write from scratch.
                        start, end, partial = 0, size - 1, False
                    else:
                        end = min(end, size - 1)
                        partial = True
            length = end - start + 1
            # Slow lines: a 46MB APK from Iran can take minutes; the
            # default 60s socket timeout cut downloads mid-stream
            # ("unexpected end of stream" at 37%).
            try:
                self.request.settimeout(600)
            except Exception:
                pass
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("ETag", etag)
            if partial:
                self.send_header("Content-Range",
                                 f"bytes {start}-{end}/{size}")
            self.send_header("Content-Disposition",
                             f'attachment; filename="{fname}"')
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if head:
                return
            remaining = length
            try:
                with open(apk, "rb") as fh:
                    fh.seek(start)
                    while remaining > 0:
                        chunk = fh.read(min(65536, remaining))
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                        self.wfile.flush()
                        remaining -= len(chunk)
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                pass  # client resumes with Range; not a server error
            # FR-020: one log line per update download so a stuck
            # client (range start, bytes actually sent) is diagnosable.
            try:
                print(f"update-apk file={fname} range={range_hdr or '-'} "
                      f"if_range={'y' if if_range else 'n'} "
                      f"status={206 if partial else 200} "
                      f"sent={length - remaining}/{length} size={size}",
                      flush=True)
            except Exception:
                pass

        def app_api_get(self, path):
            try:
                s = self._app_settings_gate()
                route = path[len("/api/app/v1"):]
                if route == "/update/patch":
                    # FR-019 delta patch for one exact from->latest pair
                    q = urllib.parse.parse_qs(
                        urllib.parse.urlparse(self.path).query)
                    try:
                        frm = int((q.get("from_code") or ["0"])[0])
                    except ValueError:
                        frm = 0
                    latest = int(s.get("app_latest_code") or 0)
                    patch = (app.store.data_dir / "app-update-patches"
                             / f"app-update-{frm}-{latest}.zdlt")
                    return self._serve_update_apk(
                        apk=patch, ctype="application/octet-stream",
                        fname="zagros-update.zdlt")
                if route == "/update":
                    # public: old apps must learn about updates pre-login
                    apk = app.store.data_dir / "app-update.apk"
                    url = (s.get("app_update_url") or "").strip()
                    if not url and apk.exists():
                        host = self.headers.get("Host", "")
                        scheme = "https" if isinstance(
                            self.request, ssl.SSLSocket) else "http"
                        url = f"{scheme}://{host}/api/app/v1/update/apk"
                    meta = self._apk_meta(apk) if apk.exists() else {}
                    # FR-019: offer a delta patch when one exists for
                    # this exact installed version; client falls back
                    # to the full APK on any delta failure.
                    delta = None
                    q = urllib.parse.parse_qs(
                        urllib.parse.urlparse(self.path).query)
                    try:
                        frm = int((q.get("from_code") or ["0"])[0])
                    except ValueError:
                        frm = 0
                    latest = int(s.get("app_latest_code") or 0)
                    if frm and latest > frm and apk.exists():
                        patch = (app.store.data_dir
                                 / "app-update-patches"
                                 / f"app-update-{frm}-{latest}.zdlt")
                        if patch.exists():
                            pm = self._apk_meta(patch)
                            host = self.headers.get("Host", "")
                            scheme = "https" if isinstance(
                                self.request, ssl.SSLSocket) else "http"
                            delta = {
                                "from_code": frm, "to_code": latest,
                                "url": (f"{scheme}://{host}"
                                        "/api/app/v1/update/patch"
                                        f"?from_code={frm}"),
                                "size": pm.get("size"),
                                "sha256": pm.get("sha256"),
                                "etag": pm.get("etag")}
                    return self.app_json(200, {"update": {
                        "latest_version": s.get("app_latest_version"),
                        "latest_code": int(s.get("app_latest_code") or 0),
                        "min_version": s["app_min_client_version"],
                        "download_url": url,
                        "apk_size": meta.get("size"),
                        "apk_sha256": meta.get("sha256"),
                        "apk_etag": meta.get("etag"),
                        "changelog_fa":
                            s.get("app_update_changelog_fa") or "",
                        "delta": delta,
                        "forced": bool(s.get("app_update_forced"))}})
                if route == "/update/apk":
                    return self._serve_update_apk()
                if route == "/meta":
                    return self.app_json(200, {
                        "shop_name": s["shop_name"] or "فروشگاه",
                        "support_username": s["support_username"],
                        "min_client_version":
                            s["app_min_client_version"],
                        "features": {
                            "register": s["app_register_enabled"],
                            "trial": s["app_trial_enabled"],
                            "buy": s["app_buy_enabled"],
                            "wallet": s["app_wallet_enabled"],
                            "invite": s["app_invite_enabled"],
                            "ticket": s["app_ticket_enabled"],
                            "app_password": s["app_app_password_enabled"],
                            "mtproto": s["app_mtproto_enabled"],
                            "telegram_webproxy": s["app_webproxy_enabled"],
                            "learning_auto":
                                s["app_learning_auto_enabled"],
                            "connection_code":
                                s["app_connection_code_enabled"],
                            "data_export": s["data_export_enabled"],
                            "account_deletion":
                                s["account_deletion_enabled"]},
                        "limits": {
                            "access_token_minutes":
                                s["app_access_token_minutes"],
                            "refresh_token_days":
                                s["app_refresh_token_days"],
                            "config_grant_seconds":
                                s["app_config_grant_seconds"],
                            "config_cache_seconds":
                                s["app_config_cache_seconds"],
                            "config_poll_seconds":
                                s["app_config_poll_seconds"],
                            "app_password_reveal_seconds":
                                s["app_password_reveal_seconds"],
                            "ticket_attachment_max_mb":
                                s["app_ticket_attachment_max_mb"]},
                        "trial_offer": app.shop.trial_offer(s),
                        "protocols": self._app_protocols()})
                if route == "/protocols":
                    return self.app_json(
                        200, {"protocols": self._app_protocols()})
                if route == "/plans":
                    # compare view; pricing preview when logged in
                    cust = None
                    try:
                        cust = self.require_app()["customer"]
                    except ShopError:
                        cust = None
                    return self.app_json(200, {
                        "plans": [self._app_plan(p, cust)
                                  for p in app.shop.plans(
                                      active_only=True)]})
                ctx = self.require_app()
                cust, device_pk = ctx["customer"], ctx["device_id"]
                if route in ("/profile", "/usage", "/me"):
                    return self.app_json(
                        200, app.shop.app_profile(cust["id"]))
                if route == "/wallet":
                    self._app_settings_gate("app_wallet_enabled")
                    return self.app_json(200, {
                        "wallet": app.shop.wallet_info(cust["id"]),
                        "ledger": app.shop.ledger_entries(cust["id"],
                                                          limit=100),
                        "verify": app.shop.verify_wallet(cust["id"])})
                if route == "/invite":
                    self._app_settings_gate("app_invite_enabled")
                    host = self.headers.get("Host", "")
                    scheme = "https" if isinstance(
                        self.request, ssl.SSLSocket) else "http"
                    info = app.shop.invite_info(cust["id"])
                    if host:
                        info["invite_link"] = (
                            f"{scheme}://{host}{info['invite_link_path']}")
                    return self.app_json(200, {"invite": info})
                if route == "/trial":
                    return self.app_json(200, {
                        "trial": app.shop.trial_status(cust["id"]),
                        "entitlement": {k: app.shop.app_entitlement(
                            cust["id"])[k] for k in
                            ("state", "can_connect", "message_fa",
                             "is_trial")}})
                if route == "/orders":
                    app.shop.expire_orders()
                    with app.store.conn() as c:
                        rows = [dict(r) for r in c.execute(
                            "SELECT * FROM orders WHERE customer_id=?"
                            " OR payer_customer_id=? ORDER BY id DESC"
                            " LIMIT 100", (cust["id"], cust["id"]))]
                    return self.app_json(200, {
                        "orders": [self.public_order(r) for r in rows]})
                match = re.fullmatch(r"/orders/(\d+)", route)
                if match:
                    order = app.shop.order(int(match.group(1)))
                    if not order or cust["id"] not in (
                            order["customer_id"],
                            order.get("payer_customer_id")):
                        raise ShopError("سفارش پیدا نشد.", 404)
                    return self.app_json(
                        200, {"order": self.public_order(order)})
                if route == "/servers":
                    return self.app_json(
                        200, app.shop.app_servers(cust["id"], device_pk))
                if route == "/configs/revision":
                    ent = app.shop.app_entitlement(cust["id"])
                    revision = None
                    if ent["can_connect"]:
                        revision = app.shop.app_fetch_configs(
                            cust["id"])["revision"]
                    return self.app_json(200, {
                        "revision": revision,
                        "entitlement": {k: ent[k] for k in
                                        ("state", "can_connect",
                                         "message_fa")},
                        "poll_seconds": s["app_config_poll_seconds"]})
                if route == "/devices":
                    return self.app_json(200, {
                        "devices": app.shop.app_devices(
                            cust["id"], device_pk),
                        "device_cap": app.shop._app_device_cap(
                            cust["id"], s),
                        "current_device_id": device_pk})
                if route == "/app-password":
                    self._app_settings_gate("app_app_password_enabled")
                    result = app.shop.app_password(cust["id"])
                    return self.app_json(200, {
                        **result,
                        "reveal_seconds":
                            int(s["app_password_reveal_seconds"])})
                if route == "/account/export":
                    return self.app_json(200, {
                        "export": app.shop.customer_data_export(
                            cust["id"])})
                if route == "/tickets":
                    self._app_settings_gate("app_ticket_enabled")
                    with app.store.conn() as c:
                        rows = [dict(r) for r in c.execute(
                            "SELECT * FROM support_tickets"
                            " WHERE customer_id=? ORDER BY id DESC"
                            " LIMIT 50", (cust["id"],))]
                    return self.app_json(200, {
                        "tickets": [self._app_ticket(r) for r in rows]})
                match = re.fullmatch(r"/tickets/(\d+)", route)
                if match:
                    ticket = app.shop.ticket(int(match.group(1)))
                    if not ticket or ticket["customer_id"] != cust["id"]:
                        raise ShopError("تیکت پیدا نشد.", 404)
                    return self.app_json(
                        200, {"ticket": self._app_ticket(ticket)})
                raise ShopError("مسیر API اپ پیدا نشد.", 404)
            except ShopError as e:
                return self.app_error(e)
            except Exception as e:
                return self.app_error(ShopError(str(e)[:300], 500))

        def _app_protocols(self):
            seen, out = set(), []
            for info in APP_PROTOCOLS.values():
                if info["protocol"] in seen:
                    continue
                seen.add(info["protocol"])
                out.append(dict(info))
            out.append({
                "protocol": "telegram_webproxy",
                "label": "وب‌پروکسی تلگرام", "engine": "telegram",
                "mobile_feasible": True, "windows_only": False,
                "platforms": ["android", "ios", "windows"],
                "reason_fa": "این VPN نیست؛ مستقیم به خود تلگرام تحویل داده می‌شود."})
            return out

        def _app_plan(self, plan, cust=None):
            result = self.public_plan(plan)
            result["compare"] = {
                "price_per_gb_toman": round(
                    plan["price_toman"] / plan["volume_gb"])
                if plan["volume_gb"] else None,
                "price_per_day_toman": round(
                    plan["price_toman"] / plan["duration_days"])
                if plan["duration_days"] else None}
            if cust:
                loyalty = app.shop.loyalty_tier(
                    cust.get("lifetime_spent_toman") or 0)
                discount = app.shop._pct_of(plan["price_toman"],
                                            loyalty["percent"])
                wallet = app.shop.wallet_info(cust["id"])
                payable_after_loyalty = plan["price_toman"] - discount
                wallet_applicable = min(
                    wallet["balance_toman"], payable_after_loyalty)
                result["pricing"] = {
                    "list_toman": plan["price_toman"],
                    "loyalty_percent": loyalty["percent"],
                    "loyalty_discount_toman": discount,
                    "wallet_balance_toman": wallet["balance_toman"],
                    "wallet_applicable_toman": wallet_applicable,
                    "payable_toman": payable_after_loyalty
                    - wallet_applicable}
            return result

        def _app_ticket(self, ticket):
            return {"id": ticket["id"], "subject": ticket.get("subject"),
                    "message": ticket["message"],
                    "status": ticket["status"],
                    "operator_reply": ticket.get("operator_reply") or "",
                    "connection_code":
                        ticket.get("connection_code") or "",
                    "attachment": None if not ticket.get(
                        "attachment_path") else {
                        "mime": ticket.get("attachment_mime"),
                        "size": ticket.get("attachment_size"),
                        "hash": ticket.get("attachment_hash")},
                    "created_at": ticket["created_at"],
                    "updated_at": ticket["updated_at"]}

        def app_api_post(self, path, form):
            try:
                s = self._app_settings_gate()
                route = path[len("/api/app/v1"):]
                ip = self.client_address[0]
                device_in = form.get("device") if isinstance(
                    form.get("device"), dict) else {
                    k: form.get(k) for k in
                    ("device_id", "public_key", "platform", "model",
                     "app_version", "fingerprint")}
                if route == "/auth/register":
                    self._app_settings_gate("app_register_enabled")
                    cust = app.shop.register(
                        form.get("email"), form.get("password"),
                        form.get("password2"),
                        invite_code=form.get("invite_code") or "",
                        device_id=device_in.get("device_id") or "",
                        fingerprint=device_in.get("fingerprint") or "",
                        ip=ip)
                    device = app.shop._app_enroll_device(
                        cust["id"], device_in,
                        replace_device_id=form.get("replace_device_id"))
                    tokens = app.shop.app_issue_tokens(cust["id"],
                                                       device["id"])
                    return self.app_json(
                        201, self._app_auth_result(cust, device, tokens))
                if route == "/auth/login":
                    now = time.time()
                    limit = int(s["customer_login_max_attempts"])
                    attempts = [t for t in
                                app.customer_login_attempts.get(ip, [])
                                if now - t < 600]
                    if len(attempts) >= limit:
                        raise ShopError("تلاش زیاد شد؛ چند دقیقه صبر کن.",
                                        429)
                    try:
                        cust = app.shop.login_customer(
                            form.get("identifier") or form.get("email")
                            or form.get("username"),
                            form.get("password"))
                    except ShopError:
                        attempts.append(now)
                        app.customer_login_attempts[ip] = attempts
                        raise
                    app.customer_login_attempts.pop(ip, None)
                    # expired/limited: NOT locked out (spec §1.3)
                    if not s.get("app_expired_can_login", True):
                        ent = app.shop.app_entitlement(cust["id"])
                        if ent["state"] in ("expired", "limited"):
                            raise ShopError(ent["message_fa"], 403)
                    device = app.shop._app_enroll_device(
                        cust["id"], device_in,
                        replace_device_id=form.get("replace_device_id"))
                    tokens = app.shop.app_issue_tokens(cust["id"],
                                                       device["id"])
                    return self.app_json(
                        200, self._app_auth_result(cust, device, tokens))
                if route == "/auth/refresh":
                    tokens = app.shop.app_refresh(
                        form.get("refresh_token"),
                        device_id=device_in.get("device_id") or "")
                    cust = app.shop.customer(
                        app.shop.app_authenticate(
                            tokens["access_token"])["customer"]["id"])
                    return self.app_json(200, {
                        "customer": self._app_customer_payload(cust),
                        "tokens": tokens})
                ctx = self.require_app()
                cust, device_pk = ctx["customer"], ctx["device_id"]
                session_id = ctx["session"]["id"]
                if route == "/auth/logout":
                    return self.app_json(200, app.shop.app_logout(
                        session_id))
                if route in ("/auth/logout-all", "/devices/logout-all"):
                    return self.app_json(200, app.shop.app_logout(
                        session_id, all_devices=True,
                        customer_id=cust["id"]))
                match = re.fullmatch(r"/devices/(\d+)/remove", route)
                if match:
                    return self.app_json(200, app.shop.app_remove_device(
                        cust["id"], int(match.group(1))))
                if route == "/trial":
                    self._app_settings_gate("app_trial_enabled")
                    payload = dict(form)
                    payload["channel"] = "app"
                    if not isinstance(payload.get("device"), dict):
                        payload["device"] = device_in
                    result = app.shop.claim_trial(cust["id"], payload,
                                                  ip=ip)
                    app.worker.drain_once()
                    app.worker.sync_once()
                    return self.app_json(200, {
                        "trial": result,
                        "profile": app.shop.app_profile(
                            cust["id"], live_sync=False)})
                if route == "/orders":
                    self._app_settings_gate("app_buy_enabled")
                    order = app.shop.create_order(
                        cust["id"], int(form.get("plan_id") or 0),
                        form.get("kind") or "purchase",
                        form.get("renewal_mode"),
                        discount_code=form.get("discount_code", ""),
                        wallet_use_toman=form.get("wallet_use_toman"),
                        source_channel="app")
                    if order["status"] == "approved":
                        app.worker.drain_once()
                        app.worker.sync_once()
                        order = app.shop.order(order["id"])
                    return self.app_json(201, {
                        "order": self.public_order(order),
                        "wallet": app.shop.wallet_info(cust["id"])})
                match = re.fullmatch(r"/orders/(\d+)/(receipt|cancel)",
                                     route)
                if match:
                    self._app_settings_gate("app_buy_enabled")
                    order_id, action = int(match.group(1)), match.group(2)
                    order = app.shop.order(order_id)
                    if not order or cust["id"] not in (
                            order["customer_id"],
                            order.get("payer_customer_id")):
                        raise ShopError("سفارش پیدا نشد.", 404)
                    if action == "cancel":
                        app.shop.cancel_order(order_id,
                                              order["customer_id"])
                        return self.app_json(200, {"ok": True})
                    data = form.get("receipt")
                    if isinstance(data, str):
                        data = base64.b64decode(data)
                    order = app.shop.attach_receipt(
                        order_id, order["customer_id"], data or b"")
                    return self.app_json(
                        200, {"order": self.public_order(order)})
                if route == "/wallet/charge":
                    self._app_settings_gate("app_wallet_enabled")
                    order = app.shop.create_wallet_charge(
                        cust["id"],
                        form.get("amount_toman")
                        or form.get("amount_custom"),
                        source_channel="app")
                    return self.app_json(
                        201, {"order": self.public_order(order)})
                if route == "/invite/regenerate":
                    self._app_settings_gate("app_invite_enabled")
                    return self.app_json(200, {
                        "invite": app.shop.regenerate_invite_code(
                            cust["id"])})
                if route == "/configs/grant":
                    return self.app_json(200, app.shop.app_config_grant(
                        cust["id"], device_pk, session_id))
                if route == "/configs":
                    return self.app_json(200, app.shop.app_config_delivery(
                        cust["id"], device_pk, form.get("grant")))
                if route == "/connect/report":
                    return self.app_json(200, app.shop.app_report_route(
                        cust["id"], device_pk,
                        str(form.get("config_id") or ""),
                        bool(form.get("success")),
                        latency_ms=form.get("latency_ms"),
                        network=form.get("network") or ""))
                if route == "/connect/code":
                    return self.app_json(
                        200, app.shop.app_resolve_connection_code(
                            cust["id"], form.get("code")))
                if route == "/app-password/rotate":
                    self._app_settings_gate("app_app_password_enabled")
                    app.shop._app_keep_session_id = session_id
                    try:
                        result = app.shop.app_password(cust["id"],
                                                       rotate=True)
                    finally:
                        app.shop._app_keep_session_id = None
                    app.worker.drain_once()
                    return self.app_json(200, {
                        **result,
                        "reveal_seconds":
                            int(s["app_password_reveal_seconds"]),
                        "tokens_revoked": bool(s.get(
                            "app_password_rotate_revokes_tokens", True)),
                        "message_fa": "رمز اپ تازه ساخته شد؛ توکن‌ها و"
                        " لینک اشتراک و سکرت پروکسی‌های قبلی باطل شدند."})
                if route == "/account/delete":
                    if form.get("confirm") not in ("1", "true", True):
                        raise ShopError("تأیید حذف حساب لازم است.")
                    result = app.shop.delete_customer_account(
                        cust["id"],
                        password=form.get("password") or "")
                    app.worker.drain_once()
                    return self.app_json(200, result)
                if route == "/tickets":
                    self._app_settings_gate("app_ticket_enabled")
                    attachment = form.get("attachment")
                    if isinstance(attachment, str) and attachment:
                        attachment = base64.b64decode(attachment)
                    code = str(form.get("connection_code") or "")
                    if not code and s.get(
                            "app_connection_code_enabled", True):
                        devices = app.shop.app_devices(cust["id"],
                                                       device_pk)
                        current = next(
                            (d for d in devices if d["is_current"]), None)
                        if current:
                            code = current["connection_code"]
                            route_info = current.get(
                                "last_successful_route") or {}
                            if route_info.get("config_id"):
                                code += f" route={route_info['config_id']}"
                    ticket = app.shop.create_ticket(
                        cust["id"], form.get("message"), channel="app",
                        subject=form.get("subject") or "",
                        connection_code=code, app_device_id=device_pk,
                        attachment=attachment or None)
                    return self.app_json(
                        201, {"ticket": self._app_ticket(ticket)})
                raise ShopError("مسیر API اپ پیدا نشد.", 404)
            except ShopError as e:
                return self.app_error(e)
            except Exception as e:
                return self.app_error(ShopError(str(e)[:300], 500))

        # ---- operator app page (section 8)
        def app_page(self, operator, message=""):
            stats = app.shop.app_admin_stats()
            s = app.store.get_settings()
            csrf = operator["csrf"]
            counts = stats["counts"]
            rows = "".join(
                f"<tr><td dir=ltr>{esc(d['username'])}</td>"
                f"<td>{esc(d['platform'] or '—')} {esc(d['model'] or '')}"
                f"<br><span class=muted dir=ltr>{esc(d['app_version'] or '')}</span></td>"
                f"<td dir=ltr>{esc(d['connection_code'] or '—')}</td>"
                f"<td>{fmt_ts(d['last_seen_at'])}</td>"
                f"<td dir=ltr>{esc((d.get('last_successful_route') or {}).get('config_id') or '—')}</td>"
                f"<td><form method=post action=/app/device-remove>"
                f"<input type=hidden name=_csrf value={csrf}>"
                f"<input type=hidden name=customer_id value={d['customer_id']}>"
                f"<input type=hidden name=device_id value={d['id']}>"
                f"<button class=ghost>حذف دستگاه</button></form></td></tr>"
                for d in stats["devices"])

            api_rows = "".join(
                f"<tr><td dir=ltr>{esc(m)}</td>"
                f"<td dir=ltr>/api/app/v1{esc(r)}</td>"
                f"<td>{esc(d)}</td></tr>"
                for m, r, d in (
                    ("GET", "/meta", "نام فروشگاه، قابلیت‌ها، سقف‌ها و پیشنهاد تست (بدون ورود)"),
                    ("GET", "/protocols", "رجیستری پروتکل‌ها: موبایل‌پذیر یا فقط ویندوز"),
                    ("POST", "/auth/register", "ثبت‌نام با جیمیل؛ یوزرنیم سیستمی ثابت + رمز مشتری"),
                    ("POST", "/auth/login", "ورود با یوزرنیم/جیمیل و رمز + شناسه دستگاه؛ توکن دسترسی و تمدید چرخشی"),
                    ("POST", "/auth/refresh", "تمدید توکن (چرخشی؛ استفاده دوباره از توکن قبلی همه نشست‌ها را باطل می‌کند)"),
                    ("POST", "/auth/logout", "خروج همین دستگاه"),
                    ("POST", "/auth/logout-all", "خروج از همه دستگاه‌ها"),
                    ("GET", "/profile", "پروفایل، مصرف و انقضا (کاربر منقضی هم می‌گیرد؛ قفل نمی‌شود)"),
                    ("GET", "/plans", "پلن‌ها با قیمت شفاف: لیست − وفاداری − کیف پول = قابل پرداخت"),
                    ("POST", "/orders", "خرید/تمدید/افزودن حجم/تغییر پلن؛ موجودی کافی = فعال‌سازی فوری"),
                    ("GET", "/orders", "سفارش‌های مشتری"),
                    ("GET", "/orders/{id}", "وضعیت یک سفارش"),
                    ("POST", "/orders/{id}/receipt", "ارسال عکس رسید کارت‌به‌کارت"),
                    ("POST", "/orders/{id}/cancel", "لغو سفارش پرداخت‌نشده"),
                    ("GET", "/wallet", "موجودی، پله وفاداری و دفتر تراکنش‌ها"),
                    ("POST", "/wallet/charge", "سفارش شارژ کیف پول"),
                    ("GET", "/invite", "لینک دعوت، پله کمیسیون و درآمد"),
                    ("POST", "/invite/regenerate", "عوض‌کردن کد دعوت"),
                    ("GET", "/trial", "وضعیت و پیشنهاد تست رایگان"),
                    ("POST", "/trial", "گرفتن تست با شناسه دستگاه (یک‌بار برای هر گوشی برای همیشه)"),
                    ("GET", "/servers", "فهرست سرورها فقط با متادیتا (پینگ/بار/کد اتصال)؛ بدون راز"),
                    ("GET", "/configs/revision", "شماره نسخه کانفیگ‌ها برای پولینگ تغییر"),
                    ("POST", "/configs/grant", "بلیت یک‌بارمصرف کوتاه‌عمر تحویل کانفیگ، مقید به دستگاه"),
                    ("POST", "/configs", "تحویل کانفیگ‌ها داخل پاکت رمزنگاری‌شده X25519 همان دستگاه"),
                    ("POST", "/connect/report", "گزارش مسیر موفق اتصال (حالت خودکار یادگیرنده)"),
                    ("POST", "/connect/code", "جستجوی سرور با کد اتصال کوتاه"),
                    ("GET", "/devices", "دستگاه‌های واردشده و سقف دستگاه"),
                    ("POST", "/devices/{id}/remove", "حذف دستگاه و ابطال توکنش"),
                    ("GET", "/app-password", "نمایش کوتاه‌عمر رمز اپ جدا از رمز حساب"),
                    ("POST", "/app-password/rotate", "رمز اپ تازه؛ توکن‌ها و سکرت پروکسی‌های قبلی باطل می‌شوند"),
                    ("GET", "/tickets", "تیکت‌های پشتیبانی"),
                    ("POST", "/tickets", "تیکت تازه با پیوست عکس؛ کد اتصال خودکار ضمیمه می‌شود"),
                    ("GET", "/account/export", "خروجی داده مشتری"),
                    ("POST", "/account/delete", "حذف حساب با تأیید رمز"),
                ))
            api_ref = f"""<div class=card><h3>📚 مرجع API اپ (برای سازنده اپ)</h3>
            <p class=muted>پایه همه مسیرها <span dir=ltr>/api/app/v1</span> روی
            همین دامنه پنل فروش است. هر پاسخ <span dir=ltr>api_version</span> و
            <span dir=ltr>server_time</span> دارد و خطاها فارسی‌اند. بعد از ورود،
            توکن دسترسی در هدر <span dir=ltr>Authorization: Bearer …</span> می‌آید.
            هیچ کانفیگی داخل اپ یا push نیست؛ کانفیگ فقط با بلیت یک‌بارمصرف و
            پاکت رمزنگاری‌شده مقید به همان گوشی تحویل داده می‌شود و کاربر منقضی
            ورود و خریدش آزاد است ولی کانفیگ نمی‌گیرد.</p>
            <div class=scroll><table><tr><th>روش</th><th>مسیر</th>
            <th>کار</th></tr>{api_rows}</table></div></div>"""
            body = f"""<div class=card><h2>📱 اپ موبایل و تحویل کانفیگ</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            <p class=muted>اپ فقط با پنل فروش حرف می‌زند. کانفیگ‌ها روی پنل
            اصلی‌اند و فقط داخل پاکت رمزنگاری‌شده مقید به همان گوشی تحویل
            داده می‌شوند؛ هیچ کانفیگی داخل اپ یا پیام push نیست. کاربر
            منقضی قفل نمی‌شود: ورود و خرید آزاد است، فقط کانفیگ نمی‌گیرد.
            همه عمر توکن‌ها، سقف دستگاه، زمان نمایش رمز اپ و بقیه رفتارها
            در <a href="/settings">تنظیمات فروش</a> (گروه «اپ موبایل»)
            قابل تنظیم‌اند.</p>
            <div class=grid>
            <div class=card><div class=big>{counts['devices']}</div>دستگاه فعال اپ</div>
            <div class=card><div class=big>{counts['sessions']}</div>نشست زنده اپ</div>
            <div class=card><div class=big>{counts['deliveries_today']}</div>تحویل کانفیگ امروز</div>
            <div class=card><div class=big dir=ltr>v{APP_API_VERSION}</div>نسخه قرارداد API اپ<br><span class=muted>حداقل نسخه اپ: {esc(s['app_min_client_version'])}</span></div>
            </div>
            <p>وضعیت API اپ: <b>{'روشن' if s['app_api_enabled'] else 'خاموش'}</b>
            — توکن دسترسی {s['app_access_token_minutes']} دقیقه، تمدید
            {s['app_refresh_token_days']} روز چرخشی، بلیت کانفیگ
            {s['app_config_grant_seconds']} ثانیه یک‌بارمصرف، نمایش رمز اپ
            {s['app_password_reveal_seconds']} ثانیه.</p></div>
            <div class=card><h3>دستگاه‌های اپ مشتری‌ها</h3>
            <div class=scroll><table><tr><th>مشتری</th><th>گوشی</th>
            <th>کد اتصال</th><th>آخرین ورود</th><th>آخرین مسیر موفق</th>
            <th></th></tr>{rows or '<tr><td colspan=6>هنوز دستگاهی وارد اپ نشده.</td></tr>'}
            </table></div>{api_ref}"""
            self.page("اپ موبایل", body, operator, "/app")


        # ---- pages
        def setup_page(self, error=""):
            if app.operator_count() > 0:
                return self.redirect("/login")
            body = f"""<div class=card><h2>ساخت حساب مالک پنل فروش</h2>
            <p class=muted>اولین ورود: نام کاربری و رمز خودت را بساز. ورود
            دومرحله‌ای (TOTP) برای مالک اجباری است؛ در قدم بعد کد را در اپ
            احراز هویت وارد می‌کنی.</p>
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <form method=post action=/setup>
            <label>نام کاربری</label><input name=username required autocomplete=username>
            <label>رمز (حداقل ۱۰ حرف)</label>
            <input name=password type=password required minlength=10 autocomplete=new-password>
            <button>ادامه و فعال‌سازی ورود دومرحله‌ای</button></form></div>"""
            self.page("راه‌اندازی", body)

        def setup_submit(self, form):
            if app.operator_count() > 0:
                return self.send_json(409, {"error": "already set up"})
            step = form.get("step", "1")
            if step == "1":
                username = (form.get("username") or "").strip()
                password = form.get("password") or ""
                if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
                    return self.setup_page("نام کاربری باید ۳ تا ۳۲ حرف انگلیسی/عدد باشد.")
                if len(password) < 10:
                    return self.setup_page("رمز حداقل ۱۰ حرف باشد.")
                secret = totp_secret()
                pending = encrypt_secret(app.store.key, json.dumps(
                    {"u": username, "p": hash_password(password), "s": secret,
                     "exp": int(time.time()) + 600}))
                otpauth = (f"otpauth://totp/SalesPanel:{username}"
                           f"?secret={secret}&issuer=SalesPanel")
                body = f"""<div class=card><h2>ورود دومرحله‌ای</h2>
                <p>این کلید را در اپ احراز هویت (Google Authenticator و مانند آن)
                وارد کن، بعد کد ۶ رقمی را این‌جا بزن:</p>
                <p dir=ltr style="word-break:break-all"><b>{esc(secret)}</b></p>
                <p class=muted dir=ltr style="word-break:break-all">{esc(otpauth)}</p>
                <form method=post action=/setup>
                <input type=hidden name=step value=2>
                <input type=hidden name=pending value="{esc(pending)}">
                <label>کد ۶ رقمی</label>
                <input name=code inputmode=numeric autocomplete=one-time-code required>
                <button>تأیید و ساخت حساب</button></form></div>"""
                return self.page("ورود دومرحله‌ای", body)
            try:
                data = json.loads(decrypt_secret(app.store.key, form["pending"]))
            except Exception:
                return self.setup_page("نشست راه‌اندازی منقضی شد؛ از اول شروع کن.")
            if data["exp"] < time.time() or not totp_verify(data["s"], form.get("code", "")):
                return self.setup_page("کد دومرحله‌ای درست نیست یا منقضی شده.")
            with app.store.lock, app.store.conn() as c:
                cur = c.execute(
                    "INSERT INTO operators(username,password_hash,role,"
                    "totp_secret_enc,totp_enabled,created_at) VALUES(?,?,'owner',?,1,?)",
                    (data["u"], data["p"],
                     encrypt_secret(app.store.key, data["s"]), int(time.time())))
                operator_id = int(cur.lastrowid)
            app.store.audit(data["u"], "operator.setup")
            token, _ = app.create_session(operator_id,
                                          ip=self.client_ip())
            self.redirect("/", {"Set-Cookie": self.cookie_header(
                "sales_session", token)})

        def login_page(self, error=""):
            if app.operator_count() == 0:
                return self.redirect("/setup")
            body = f"""<div class=card><h2>ورود اپراتور</h2>
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <form method=post action=/login>
            <label>نام کاربری</label><input name=username required autocomplete=username>
            <label>رمز</label><input name=password type=password required
              autocomplete=current-password>
            <label>کد دومرحله‌ای</label>
            <input name=code inputmode=numeric autocomplete=one-time-code>
            <button>ورود</button></form></div>"""
            self.page("ورود", body)

        def login_submit(self, form):
            ip = self.client_ip()
            now = time.time()
            cfg = app.store.get_settings()
            window = int(cfg["rate_limit_window_seconds"])
            attempts = [t for t in app.login_attempts.get(ip, [])
                        if now - t < window]
            if len(attempts) >= int(cfg["operator_login_max_attempts"]):
                return self.login_page("تلاش زیاد شد؛ چند دقیقه صبر کن.")
            with app.store.conn() as c:
                row = c.execute("SELECT * FROM operators WHERE username=?",
                                ((form.get("username") or "").strip(),)).fetchone()
            ok = bool(row) and not row["disabled"] and \
                check_password(form.get("password") or "",
                               row["password_hash"])
            if ok and row["totp_enabled"]:
                secret = decrypt_secret(app.store.key, row["totp_secret_enc"])
                ok = totp_verify(secret, form.get("code", ""))
            if not ok:
                attempts.append(now)
                app.login_attempts[ip] = attempts
                return self.login_page("نام کاربری، رمز یا کد دومرحله‌ای درست نیست.")
            app.login_attempts.pop(ip, None)
            token, _ = app.create_session(row["id"], ip=ip)
            app.store.audit(row["username"], "operator.login", ip=ip)
            self.redirect("/", {"Set-Cookie": self.cookie_header(
                "sales_session", token)})

        def logout(self):
            jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            morsel = jar.get("sales_session")
            if morsel:
                with app.store.lock, app.store.conn() as c:
                    c.execute("DELETE FROM sessions WHERE token_hash=?",
                              (hashlib.sha256(morsel.value.encode()).hexdigest(),))
            self.redirect("/login", {"Set-Cookie": self.cookie_header(
                "sales_session", "", max_age=0)})

        def pair(self, form):
            """Installer pairing: main panel already authenticated the token;
            here the sales side accepts the bridge key only when the local
            pairing secret (written by the installer) matches."""
            expected = app.config.get("pairing_secret", "")
            if not expected or not hmac.compare_digest(
                    str(form.get("pairing_secret", "")), expected):
                return self.send_json(403, {"error": "pairing refused"})
            if app.store.connection() and app.store.connection().get("api_key_enc"):
                return self.send_json(409, {"error": "already paired"})
            app.store.set_connection(form["main_panel_url"], form["api_key"],
                                     form.get("fingerprint", ""))
            app.store.audit("system", "pairing.accepted", form["main_panel_url"])
            threading.Thread(target=app.worker.sync_once, daemon=True).start()
            self.send_json(200, {"ok": True, "version": VERSION})

        def dashboard(self, operator):
            app.shop.expire_orders()
            now = int(time.time())
            with app.store.conn() as c:
                def count(q, args=()):
                    return c.execute(q, args).fetchone()["n"]
                customers = count("SELECT COUNT(*) n FROM customers")
                active_subs = count(
                    "SELECT COUNT(*) n FROM subscriptions WHERE status='active'"
                    " AND (expires_at IS NULL OR expires_at>?)", (now,))
                awaiting = count(
                    "SELECT COUNT(*) n FROM orders"
                    " WHERE status='awaiting_review'")
                # net paid on purchase kinds (card remainder + wallet
                # share); wallet charges are cash-in but not sales, and
                # counting both would double-count the same Toman
                revenue = c.execute(
                    "SELECT COALESCE(SUM(amount_toman+wallet_used_toman),0) n"
                    " FROM orders WHERE status='approved'"
                    " AND kind<>'wallet_charge'").fetchone()["n"]
                wallet_liability = c.execute(
                    "SELECT COALESCE(SUM(wallet_balance_toman),0) n"
                    " FROM customers").fetchone()["n"]
                charge_awaiting = count(
                    "SELECT COUNT(*) n FROM orders"
                    " WHERE status='awaiting_review'"
                    " AND kind='wallet_charge'")
                expiring = count(
                    "SELECT COUNT(*) n FROM subscriptions WHERE status='active'"
                    " AND expires_at BETWEEN ? AND ?", (now, now + 3 * 86400))
                pending = count(
                    "SELECT COUNT(*) n FROM outbox"
                    " WHERE status IN ('pending','retry')")
                failed = count(
                    "SELECT COUNT(*) n FROM outbox WHERE status='failed'")
            conn = app.store.connection() or {}
            s = app.store.get_settings()
            warn = ""
            if not s["card_number"]:
                warn = ('<p class=warn>شماره کارت برای کارت‌به‌کارت هنوز در '
                        '<a href="/settings">تنظیمات فروش</a> وارد نشده؛ '
                        'مشتری هنگام سفارش شماره‌ای نمی‌بیند.</p>')
            trial = app.shop.trial_stats()
            reseller_stats = app.shop.reseller_stats()
            invite_stats = app.shop.invite_stats()
            bot_status = app.bot.public_status()
            app_stats = app.shop.app_admin_stats()["counts"]
            offer = app.shop.trial_offer(s)
            if offer["enabled"] and (not offer["service_id"]
                                     or offer["volume_gb"] <= 0
                                     or offer["duration_days"] <= 0):
                warn += ('<p class=warn>تست رایگان روشن است ولی سرویس/حجم/'
                         'مدتش کامل نیست؛ در <a href="/settings">تنظیمات '
                         'فروش</a> درستش کن وگرنه تست داده نمی‌شود.</p>')

            # ---- section-10 ordinary-operator dashboard: setup
            # checklist, today's sales, 7-day chart, nearest expiries
            # (design v2 dashboard), all from the same order basis as
            # the financial reports.
            tz = app.shop._report_tz(s)
            today = _dt.datetime.fromtimestamp(now, tz).date()
            day_start = int(_dt.datetime(
                today.year, today.month, today.day, tzinfo=tz).timestamp())
            with app.store.conn() as c:
                def sales_between(a, b):
                    return c.execute(
                        "SELECT COALESCE(SUM(amount_toman"
                        "+wallet_used_toman),0) n FROM orders"
                        " WHERE status='approved'"
                        " AND kind<>'wallet_charge'"
                        " AND COALESCE(reviewed_at,created_at)>=?"
                        " AND COALESCE(reviewed_at,created_at)<?",
                        (a, b)).fetchone()["n"]
                sales_today = sales_between(day_start, day_start + 86400)
                week = []
                for back in range(6, -1, -1):
                    d0 = day_start - back * 86400
                    week.append((d0, sales_between(d0, d0 + 86400)))
                active_plans = count(
                    "SELECT COUNT(*) n FROM plans WHERE active=1")
                nearest = [dict(r) for r in c.execute(
                    "SELECT cu.username, sub.expires_at FROM subscriptions"
                    " sub JOIN customers cu ON cu.id=sub.customer_id"
                    " WHERE sub.status='active'"
                    " AND sub.expires_at IS NOT NULL AND sub.expires_at>?"
                    " ORDER BY sub.expires_at LIMIT 5", (now,))]
            checklist_html = ""
            if (operator.get("role") == "owner"
                    and s.get("dashboard_show_setup_checklist", True)):
                backup_ready = bool(app.store.get_secret(
                    "backup_schedule_passphrase"))
                steps = [
                    (bool(s["card_number"] and s["card_holder"]),
                     "شماره کارت و صاحب کارت برای کارت‌به‌کارت",
                     "/settings"),
                    (active_plans > 0, "ساخت حداقل یک پلن فعال", "/plans"),
                    (bool(s["shop_name"]), "نام فروشگاه", "/settings"),
                    (bool(s["support_username"]),
                     "یوزرنیم پشتیبانی برای مشتری", "/settings"),
                    (bool(bot_status["installed"]),
                     "نصب ربات تلگرام با توکن BotFather", "/bot"),
                    (backup_ready, "رمز بکاپ خودکار روزانه", "/backup"),
                ]
                if not all(done for done, _t, _h in steps):
                    items = "".join(
                        f"<li>{'✅' if done else '⬜'} {esc(text)}"
                        + ("" if done else
                           f' — <a href="{href}">انجام بده</a>')
                        + "</li>"
                        for done, text, href in steps)
                    checklist_html = (
                        "<div class=card><h3>🧭 راه‌اندازی فروشگاه</h3>"
                        "<p class=muted>این‌ها را کامل کن تا فروشگاه آماده "
                        "مشتری شود؛ هر وقت خواستی در تنظیمات فروش "
                        "(گروه «داشبورد و راه‌اندازی») خاموشش کن.</p>"
                        f"<ul class=check>{items}</ul></div>")
            week_max = max([v for _d, v in week] + [1])
            bars = "".join(
                f"<div class=bar><span>{self.money(operator, v)}</span>"
                f"<i style='height:{max(3, round(70 * v / week_max))}px'>"
                f"</i><span>{_dt.datetime.fromtimestamp(d0, tz).strftime('%m-%d')}"
                "</span></div>"
                for d0, v in week)
            nearest_rows = "".join(
                f"<tr><td dir=ltr>{esc(r['username'])}</td>"
                f"<td>{fmt_ts(r['expires_at'])}</td></tr>"
                for r in nearest)
            dash_extra = (
                "<div class=card><h3>📈 فروش ۷ روز اخیر "
                f"({esc(s['currency_label'])})</h3>"
                f"<div class=bars>{bars}</div></div>"
                "<div class=card><h3>⏳ نزدیک‌ترین انقضاها</h3>"
                + (f"<div class=scroll><table><tr><th>مشتری</th>"
                   f"<th>انقضا</th></tr>{nearest_rows}</table></div>"
                   if nearest_rows else
                   "<p class=muted>اشتراک فعالی با تاریخ انقضا نیست.</p>")
                + "</div>")
            body = f"""<div class=card><h2>داشبورد</h2>{warn}
            {checklist_html}
            <div class=grid>
            <div class=card><div class=big>{self.money(operator, sales_today)}</div>
            <a href="/reports?preset=today">فروش امروز</a> ({esc(s['currency_label'])})</div>
            <div class=card><div class=big>{customers}</div>مشتری ثبت‌نامی</div>
            <div class=card><div class=big>{active_subs}</div>اشتراک فعال</div>
            <div class=card><div class=big>{awaiting}</div>
            <a href="/orders">سفارش در انتظار بررسی رسید</a></div>
            <div class=card><div class=big>{self.money(operator, revenue)}</div>
            فروش تأییدشده ({esc(s['currency_label'])})</div>
            <div class=card><div class=big>{self.money(operator, wallet_liability)}</div>
            <a href="/wallet">موجودی کیف پول مشتری‌ها</a> ({esc(s['currency_label'])})
            <br><span class=muted>{charge_awaiting} شارژ در انتظار تأیید</span></div>
            <div class=card><div class=big>{trial['active']} / {trial['granted']}</div>
            <a href="/trials">تست رایگان فعال / کل تست‌های داده‌شده</a>
            <br><span class=muted>خرید بعد از تست: {trial['converted']}
            ({trial['conversion_percent']}٪) — ردشده: {trial['rejected']}
            — پرچم سوءاستفاده: {trial['flagged']}</span></div>
            <div class=card><div class=big>{reseller_stats['active']} / {reseller_stats['restricted']}</div>
            <a href="/resellers">نماینده فعال / محدود</a>
            <br><span class=muted>{reseller_stats['linked_customers']} مشتری نماینده —
            فروش نماینده‌ها {self.money(operator, reseller_stats['paid_toman'])} تومان</span></div>
            <div class=card><div class=big>{invite_stats['buyers']} / {invite_stats['invited_customers']}</div>
            <a href="/invites">خریدار دعوت‌شده / کل دعوت‌شده‌ها</a>
            <br><span class=muted>کمیسیون در انتظار {self.money(operator, invite_stats['pending_toman'])} تومان —
            تسویه‌شده {self.money(operator, invite_stats['settled_toman'])} تومان</span></div>
            <div class=card><div class=big>{'روشن' if bot_status['running'] else 'خاموش' if bot_status['installed'] else 'نصب نشده'}</div>
            <a href="/bot">ربات تلگرام و مینی‌اپ</a><br>
            <span class=muted>{esc(('@' + bot_status['bot_username']) if bot_status['bot_username'] else 'با توکن BotFather نصب کن')}
            — مشتری وصل: {bot_status['counters']['linked_customers']}
            — تیکت باز: {bot_status['counters']['open_tickets']}</span></div>
            <div class=card><div class=big>{app_stats['devices']}</div>
            <a href="/app">اپ موبایل و تحویل کانفیگ</a><br>
            <span class=muted>دستگاه فعال — تحویل کانفیگ امروز: {app_stats['deliveries_today']}</span></div>
            <div class=card><div class=big>{expiring}</div>انقضا در ۳ روز آینده</div>
            <div class=card><div class=big>{pending} / {failed}</div>
            فرمان در صف / ناموفق</div>
            <div class=card><div class=big>{'متصل' if conn.get('last_sync_ok') else '—'}</div>
            وضعیت پنل اصلی<br><span class=muted>آخرین همگام‌سازی:
            {fmt_ts(conn.get('last_sync_at'))}</span></div>
            {'' if operator.get('role') == 'support' else f"""
            <div class=card><div class=big>📊</div>
            <a href="/reports">گزارش مالی</a><br>
            <span class=muted>فروش روزانه/پلن/نماینده/روش پرداخت،
            درآمد خالص و خروجی اکسل شمسی+میلادی</span></div>"""}
            {'' if operator.get('role') != 'owner' else f"""
            <div class=card><div class=big>💾</div>
            <a href="/backup">بکاپ و بازیابی</a><br>
            <span class=muted>بکاپ کامل رمزنگاری‌شده، روزانه خودکار،
            بازیابی آزموده‌شده</span></div>"""}
            </div></div>{dash_extra}"""
            self.page("داشبورد", body, operator, "/")

        def connection_page(self, operator):
            conn = app.store.connection() or {}
            services = json.loads(conn.get("services_json") or "[]")
            svc_rows = "".join(
                f"<tr><td>{esc(s.get('id'))}</td><td>{esc(s.get('name'))}</td>"
                f"<td>{esc(s.get('users_count'))}</td></tr>" for s in services)
            with app.store.conn() as c:
                outbox = [dict(r) for r in c.execute(
                    "SELECT * FROM outbox ORDER BY id DESC LIMIT 30")]
            ob_rows = ""
            for r in outbox:
                retry = ""
                if r["status"] == "failed":
                    retry = (f"<form method=post action=/connection/retry>"
                             f"<input type=hidden name=_csrf value={operator['csrf']}>"
                             f"<input type=hidden name=id value={r['id']}>"
                             f"<button class=ghost>تلاش دوباره</button></form>")
                cls = {"done": "ok", "failed": "bad"}.get(r["status"], "warn")
                ob_rows += (f"<tr><td>{r['id']}</td><td>{esc(r['kind'])}</td>"
                            f"<td class={cls}>{esc(r['status'])}</td>"
                            f"<td>{r['attempts']}</td>"
                            f"<td>{esc((r['last_error'] or '')[:120])}</td>"
                            f"<td>{retry}</td></tr>")
            body = f"""<div class=card><h2>اتصال به پنل اصلی</h2>
            <table>
            <tr><td>آدرس پنل اصلی</td><td dir=ltr>{esc(conn.get('main_panel_url') or '—')}</td></tr>
            <tr><td>اثر انگشت پنل اصلی</td><td dir=ltr>{esc(conn.get('fingerprint') or '—')}</td></tr>
            <tr><td>زمان جفت‌سازی</td><td>{fmt_ts(conn.get('paired_at'))}</td></tr>
            <tr><td>آخرین همگام‌سازی</td><td>{fmt_ts(conn.get('last_sync_at'))}
              {'<span class=ok>موفق</span>' if conn.get('last_sync_ok') else
               '<span class=bad>ناموفق</span>'}</td></tr>
            <tr><td>آخرین خطا</td><td>{esc(conn.get('last_error') or '—')}</td></tr>
            </table>
            <form method=post action=/connection/sync>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <button>همگام‌سازی و اجرای صف همین حالا</button></form></div>
            <div class=card><h3>سرویس‌های پنل اصلی (از همگام‌سازی)</h3>
            <table><tr><th>شناسه</th><th>نام</th><th>کاربر</th></tr>{svc_rows}</table></div>
            <div class=card><h3>صف فرمان</h3>
            <table><tr><th>#</th><th>فرمان</th><th>وضعیت</th><th>تلاش</th>
            <th>خطا</th><th></th></tr>{ob_rows}</table></div>"""
            self.page("اتصال", body, operator, "/connection")

        def settings_page(self, operator, message="", error="",
                          submitted=None):
            values = app.store.get_settings()
            if submitted:
                # re-show what the operator typed when validation fails,
                # instead of a raw JSON error (section-10 review)
                for key, spec in SETTINGS_SCHEMA.items():
                    if key in submitted:
                        values[key] = submitted[key]
            groups: dict[str, list[str]] = {}
            for key, spec in SETTINGS_SCHEMA.items():
                v = values[key]
                if spec["type"] == "bool":
                    checked = v if isinstance(v, bool) else \
                        str(v).lower() in ("1", "true", "on", "yes")
                    field = (f"<label><input type=checkbox name={key} value=1"
                             f"{' checked' if checked else ''}>{esc(spec['label'])}</label>"
                             f"<input type=hidden name=__bool_{key} value=1>")
                elif spec["type"] in ("json",):
                    text = v if isinstance(v, str) else \
                        json.dumps(v, ensure_ascii=False)
                    field = (f"<label>{esc(spec['label'])}</label>"
                             f"<textarea name={key} rows=3 dir=ltr>"
                             f"{esc(text)}</textarea>")
                elif spec["type"] == "list_int":
                    text = v if isinstance(v, str) else ",".join(map(str, v))
                    field = (f"<label>{esc(spec['label'])}</label>"
                             f"<input name={key} dir=ltr inputmode=numeric "
                             f"value=\"{esc(text)}\">")
                else:
                    extra = ""
                    if spec["type"] in ("int", "float"):
                        extra = " inputmode=decimal dir=ltr"
                    elif key in ("card_number",):
                        extra = " inputmode=numeric dir=ltr autocomplete=off"
                    elif key.endswith(("_username", "_url", "_email")) or \
                            "channel" in key:
                        extra = " dir=ltr"
                    field = (f"<label>{esc(spec['label'])}</label>"
                             f"<input name={key}{extra} value=\"{esc(v)}\">")
                groups.setdefault(spec["group"], []).append(
                    f"<div class=field data-search=\"{esc(spec['label'])} "
                    f"{esc(key)}\">" + field + "</div>")
            groups.setdefault("ایمیل خروجی", []).append(
                "<div class=field data-search=\"رمز SMTP ایمیل\">"
                "<label>رمز SMTP (رمزنگاری‌شده ذخیره می‌شود؛ خالی = بدون تغییر)</label>"
                "<input name=smtp_password type=password autocomplete=new-password></div>")
            sections = "".join(
                f"<div class=card data-group=\"{esc(g)}\" "
                f"id=\"grp-{i}\"><h3>{esc(g)}</h3>{''.join(fields)}</div>"
                for i, (g, fields) in enumerate(groups.items()))
            chips = "".join(
                f"<a href=\"#grp-{i}\">{esc(g)}</a>"
                for i, g in enumerate(groups))
            body = (f"<form method=post action=/settings>"
                    f"<input type=hidden name=_csrf value={operator['csrf']}>"
                    f"<div class=card><h2>تنظیمات فروش</h2>"
                    f"<p class=muted>همه‌چیز دست اپراتور است؛ مقدارها همین‌جا "
                    f"عوض می‌شوند و روی مشتری/سفارش تازه اثر می‌گذارند. "
                    f"برای پیدا کردن یک تنظیم، اسمش را در جستجو بنویس.</p>"
                    f"{'<p class=ok>' + esc(message) + '</p>' if message else ''}"
                    f"{'<p class=bad>ذخیره نشد: ' + esc(error) + '</p>' if error else ''}"
                    "<label>جستجو در تنظیمات</label>"
                    "<input type=search id=settings-search "
                    "placeholder='مثلاً: شماره کارت، تست، کمیسیون'>"
                    f"<div class=chips>{chips}</div></div>{sections}"
                    "<div class=stickysave><button>ذخیره همه تنظیمات</button>"
                    "<span class=muted>تغییرها فقط با همین دکمه ذخیره "
                    "می‌شوند.</span></div></form>"
                    "<script>(function(){var q=document.getElementById("
                    "'settings-search');if(!q)return;q.addEventListener("
                    "'input',function(){var t=q.value.trim();"
                    "document.querySelectorAll('[data-group]').forEach("
                    "function(g){var any=false;"
                    "g.querySelectorAll('.field').forEach(function(f){"
                    "var show=!t||f.getAttribute('data-search')"
                    ".indexOf(t)>=0;f.style.display=show?'':'none';"
                    "if(show)any=true});"
                    "g.style.display=any?'':'none'})})})();</script>")
            self.page("تنظیمات فروش", body, operator, "/settings")

        def settings_submit(self, operator, form):
            values = {}
            for key, spec in SETTINGS_SCHEMA.items():
                if spec["type"] == "bool":
                    values[key] = key in form
                elif key in form:
                    values[key] = form[key]
            try:
                cleaned = app.store.set_settings(values)
            except ValueError as e:
                return self.settings_page(operator, error=str(e),
                                          submitted=values)
            if form.get("smtp_password"):
                app.store.set_secret("smtp_password",
                                     str(form["smtp_password"]))
            app.store.audit(operator["username"], "settings.update",
                            ",".join(sorted(cleaned)))
            self.settings_page(operator, "ذخیره شد ✓")

        def test_user_page(self, operator, message=""):
            conn = app.store.connection() or {}
            services = json.loads(conn.get("services_json") or "[]")
            options = "".join(
                f"<option value={esc(s.get('id'))}>{esc(s.get('name'))} "
                f"(#{esc(s.get('id'))})</option>" for s in services)
            with app.store.conn() as c:
                users = [dict(r) for r in c.execute(
                    "SELECT * FROM tracked_users ORDER BY created_at DESC")]
            rows = "".join(
                f"<tr><td dir=ltr>{esc(u['username'])}</td><td>{esc(u['service_id'])}</td>"
                f"<td>{fmt_bytes(u['used_traffic'])} از {fmt_bytes(u['data_limit'])}</td>"
                f"<td>{fmt_ts(u['expire'])}</td><td>{esc(u['status'])}</td>"
                f"<td>{'آنلاین' if u['online'] else '—'}</td>"
                f"<td>{fmt_ts(u['last_sync_at'])}</td></tr>" for u in users)
            body = f"""<div class=card><h2>کاربر آزمایشی</h2>
            <p class=muted>اثبات بخش ۱: ساخت کاربر روی سرویس پنل اصلی از داخل
            پنل فروش (از صف فرمان) و خواندن مصرفش با همگام‌سازی.</p>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            <form method=post action=/test-user>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>یوزرنیم</label><input name=username required dir=ltr
              placeholder="sales-test-1">
            <label>سرویس پنل اصلی</label><select name=service_id>{options}</select>
            <label>حجم (گیگ)</label><input name=gb type=number step=any value=1>
            <label>مدت (روز)</label><input name=days type=number step=any value=30>
            <button>ساخت از صف فرمان</button></form></div>
            <div class=card><h3>کاربرهای ساخته‌شده</h3>
            <table><tr><th>یوزرنیم</th><th>سرویس</th><th>مصرف</th><th>انقضا</th>
            <th>وضعیت</th><th>آنلاین</th><th>آخرین همگام‌سازی</th></tr>{rows}</table>
            </div>"""
            self.page("کاربر آزمایشی", body, operator, "/test-user")

        def test_user_submit(self, operator, form, path):
            username = (form.get("username") or "").strip()
            if not re.fullmatch(r"[A-Za-z0-9_@.-]{3,32}", username):
                raise ValueError("username must be 3-32 chars a-z0-9_@.-")
            service_id = int(form.get("service_id") or 0)
            if service_id <= 0:
                raise ValueError("choose a main-panel service first (sync once)")
            gb = float(form.get("gb") or 1)
            days = float(form.get("days") or 30)
            payload = {"username": username, "service_id": service_id,
                       "data_limit": int(gb * 1024 ** 3),
                       "expire": int(time.time() + days * 86400),
                       "status": "active"}
            outbox_id = app.worker.enqueue("create_user", payload)
            app.store.audit(operator["username"], "test_user.enqueue", username)
            app.worker.drain_once()
            app.worker.sync_once()
            if path.startswith("/api/"):
                with app.store.conn() as c:
                    row = c.execute("SELECT * FROM outbox WHERE id=?",
                                    (outbox_id,)).fetchone()
                    user = c.execute("SELECT * FROM tracked_users WHERE username=?",
                                     (username,)).fetchone()
                return self.send_json(200, {"outbox_id": outbox_id,
                                            "outbox_status": row["status"],
                                            "error": row["last_error"],
                                            "user": dict(user) if user else None})
            self.test_user_page(operator, f"فرمان #{outbox_id} اجرا شد؛ نتیجه در جدول زیر است.")

        # ------------------------------------------- section 2: operator
        def orders_page(self, operator):
            app.shop.expire_orders()
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            status_filter = (query.get("status") or [""])[0]
            with app.store.conn() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT o.*, cu.username, cu.email FROM orders o"
                    " JOIN customers cu ON cu.id=o.customer_id"
                    " ORDER BY o.id DESC LIMIT 200")]
            if status_filter:
                rows = [r for r in rows if r["status"] == status_filter]
            trs = ""
            for r in rows:
                snap = json.loads(r["plan_snapshot_json"])
                dup = (' <span class="badge bad">رسید تکراری</span>'
                       if r["duplicate_of_order_id"] else "")
                trs += (f"<tr><td><a href='/orders/{r['id']}' dir=ltr>"
                        f"{esc(r['code'])}</a></td>"
                        f"<td dir=ltr>{esc(r['username'])}</td>"
                        f"<td>{esc(ORDER_KIND_FA.get(r['kind'], r['kind']))}"
                        f" — {esc(snap.get('name'))}</td>"
                        f"<td>{self.money(operator, r['amount_toman'])}</td>"
                        f"<td>{status_badge(r['status'], ORDER_STATUS_FA)}{dup}</td>"
                        f"<td>{esc(ACTIVATION_FA.get(r['activation_state'], r['activation_state']))}</td>"
                        f"<td>{fmt_ts(r['created_at'])}</td></tr>")
            filters = "".join(
                f'<a class="btn ghost" href="/orders?status={k}">{v}</a> '
                for k, v in ORDER_STATUS_FA.items())
            body = f"""<div class=card><h2>سفارش‌ها</h2>
            <p><a class="btn ghost" href="/orders">همه</a> {filters}</p>
            <div class=scroll><table><tr><th>کد پیگیری</th><th>مشتری</th>
            <th>نوع و پلن</th><th>مبلغ (تومان)</th><th>وضعیت</th>
            <th>فعال‌سازی</th><th>زمان</th></tr>{trs}</table></div>
            {'<p class=muted>سفارشی نیست.</p>' if not rows else ''}</div>"""
            self.page("سفارش‌ها", body, operator, "/orders")

        def order_detail_page(self, operator, order_id, message="",
                              error=""):
            order = app.shop.order(order_id)
            if not order:
                return self.send_json(404, {"error": "order not found"})
            cust = app.shop.customer(order["customer_id"]) or {}
            payer = app.shop.customer(
                order.get("payer_customer_id") or order["customer_id"]) or {}
            snap = json.loads(order["plan_snapshot_json"])
            bulk_items_html = ""
            if order.get("bulk_count"):
                with app.store.conn() as c:
                    items = [dict(r) for r in c.execute(
                        "SELECT i.status,cu.username,cu.id AS cid"
                        " FROM reseller_order_items i"
                        " JOIN customers cu ON cu.id=i.customer_id"
                        " WHERE i.order_id=? ORDER BY i.id", (order["id"],))]
                bulk_items_html = (
                    "<h3>حساب‌های این فاکتور گروهی</h3><div class=scroll>"
                    "<table><tr><th>یوزرنیم</th><th>فعال‌سازی</th></tr>"
                    + "".join(
                        f"<tr><td><a href='/customers/{i['cid']}' dir=ltr>"
                        f"{esc(i['username'])}</a></td>"
                        f"<td>{esc(i['status'])}</td></tr>" for i in items)
                    + "</table></div>")
            s = app.store.get_settings()
            receipt = ""
            if order["receipt_path"] and \
                    operator.get("role") != "support":
                receipt = (f"<h3>عکس رسید</h3>"
                           f"<img class=receipt src='/orders/{order_id}/receipt'"
                           f" alt='رسید پرداخت'>"
                           f"<p class=muted>ارسال: {fmt_ts(order['receipt_uploaded_at'])}"
                           f" — اثر انگشت: <span dir=ltr>"
                           f"{esc((order['receipt_hash'] or '')[:16])}…</span></p>")
            dup_warn = ""
            if order["duplicate_of_order_id"]:
                dup_warn = (f'<p class=bad>⚠️ این رسید قبلاً روی سفارش '
                            f'<a href="/orders/{order["duplicate_of_order_id"]}">'
                            f'#{order["duplicate_of_order_id"]}</a> استفاده شده. '
                            f'{"طبق تنظیمات تأییدش مسدود است." if s["duplicate_receipt_action"] == "block" else "اگر مطمئنی پرداخت واقعی است، عبور از هشدار را تیک بزن."}</p>')
            review = ""
            if order["status"] == "awaiting_review" and \
                    operator.get("role") == "owner":
                override = ""
                if order["duplicate_of_order_id"] and \
                        s["duplicate_receipt_action"] == "warn":
                    override = ('<label><input type=checkbox '
                                'name=override_duplicate value=1>'
                                'از هشدار رسید تکراری عبور می‌کنم و پرداخت '
                                'را خودم بررسی کردم</label>')
                immediate = ""
                if order["kind"] == "plan_change" and \
                        not s["plan_change_immediate_allowed"]:
                    immediate = ('<label><input type=checkbox '
                                 'name=immediate_plan_change value=1>'
                                 'تغییر پلن فوری اعمال شود (پیش‌فرض: از پایان '
                                 'دوره فعلی)</label>')
                review = f"""<div class=card><h3>بررسی رسید</h3>{dup_warn}
                <form method=post action=/orders/{order_id}/approve>
                <input type=hidden name=_csrf value={operator['csrf']}>
                <input type=hidden name=version value={order['version']}>
                {override}{immediate}
                <button>✅ تأیید پرداخت و فعال‌سازی خودکار</button></form>
                <form method=post action=/orders/{order_id}/reject>
                <input type=hidden name=_csrf value={operator['csrf']}>
                <label>دلیل رد (به مشتری نشان داده می‌شود)</label>
                <input name=reason placeholder="مثلاً مبلغ رسید با سفارش یکی نیست">
                <button class=ghost>رد رسید</button></form></div>"""
            refund = ""
            if order["status"] == "approved" and \
                    operator.get("role") == "owner":
                paid = (order["charge_amount_toman"] + order["bonus_toman"]
                        if order["kind"] == "wallet_charge"
                        else order["amount_toman"]
                        + order["wallet_used_toman"])
                refundable = paid - order["refunded_toman"]
                if refundable > 0:
                    refund = f"""<div class=card><h3>بازپرداخت</h3>
                    <p class=muted>قابل بازپرداخت: {fmt_toman(refundable)}
                    {esc(s['currency_label'])} (پرداخت‌شده {fmt_toman(paid)}).
                    پیش‌فرض به کیف پول مشتری برمی‌گردد و در دفتر پول ثبت
                    می‌شود؛ هیچ رکوردی ویرایش یا حذف نمی‌شود.</p>
                    <form method=post action=/orders/{order_id}/refund>
                    <input type=hidden name=_csrf value={operator['csrf']}>
                    <label>مبلغ بازپرداخت (تومان؛ خالی = همه باقی‌مانده)</label>
                    <input name=amount_toman type=number min=1 max={refundable}>
                    <label>مقصد</label><select name=target>
                    <option value=wallet{' selected' if s['refund_to_wallet'] else ''}>کیف پول مشتری</option>
                    <option value=card{' selected' if not s['refund_to_wallet'] else ''}>کارت (ثبت دستی)</option></select>
                    <label>اشتراک چه شود؟</label><select name=cut_mode>
                    <option value=proportional{' selected' if s['refund_cut_default'] == 'proportional' else ''}>متناسب کوتاه شود</option>
                    <option value=cut_now{' selected' if s['refund_cut_default'] == 'cut_now' else ''}>فوری قطع شود</option>
                    <option value=none{' selected' if s['refund_cut_default'] == 'none' else ''}>دست نخورد</option></select>
                    <label>دلیل بازپرداخت</label>
                    <input name=reason placeholder="مثلاً مشتری منصرف شد">
                    <button class=ghost>ثبت بازپرداخت</button></form></div>"""
            body = f"""<div class=card><h2>سفارش <span dir=ltr>{esc(order['code'])}</span></h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <table>
            <tr><td>مشتری</td><td><a href="/customers/{cust.get('id')}" dir=ltr>
            {esc(cust.get('username'))}</a> — <span dir=ltr>{esc(cust.get('email'))}</span></td></tr>
            {'<tr><td>پرداخت‌کننده (نماینده)</td><td><a href="/customers/' + str(payer.get('id')) + '" dir=ltr>' + esc(payer.get('username')) + '</a></td></tr>' if payer.get('id') != cust.get('id') else ''}
            <tr><td>نوع</td><td>{esc(ORDER_KIND_FA.get(order['kind'], order['kind']))}
            {'× ' + str(order['bulk_count']) + ' حساب' if order.get('bulk_count') else ''}
            {'(ریست مصرف)' if order['renewal_mode'] == 'reset' else '(افزودن به باقی‌مانده)'}</td></tr>
            <tr><td>پلن (هنگام سفارش)</td><td>{esc(snap.get('name'))} —
            {esc(snap.get('volume_gb'))} گیگ / {esc(snap.get('duration_days'))} روز /
            سقف روزانه {esc(snap.get('daily_cap_gb'))} گیگ /
            {esc(snap.get('device_limit'))} دستگاه / سرویس {esc(snap.get('service_name') or snap.get('service_id'))}</td></tr>
            <tr><td>قیمت پلن</td><td>{self.money(operator, order['list_amount_toman'] or order['amount_toman'])} {esc(s['currency_label'])}</td></tr>
            {'<tr><td>تخفیف وفاداری</td><td>−' + self.money(operator, order['loyalty_discount_toman']) + ' (' + esc(order['loyalty_percent']) + '٪)</td></tr>' if order['loyalty_discount_toman'] else ''}
            {'<tr><td>کد تخفیف</td><td>−' + self.money(operator, order['code_discount_toman']) + ' (<span dir=ltr>' + esc(order['discount_code_text']) + '</span>)</td></tr>' if order['code_discount_toman'] else ''}
            {'<tr><td>تخفیف نماینده</td><td>−' + self.money(operator, order['reseller_discount_toman']) + ' (' + esc(order['reseller_discount_percent']) + '٪)</td></tr>' if order.get('reseller_discount_toman') else ''}
            {'<tr><td>سهم کیف پول</td><td>−' + self.money(operator, order['wallet_used_toman']) + (' (برگشته)' if order['wallet_released'] else '') + '</td></tr>' if order['wallet_used_toman'] else ''}
            {'<tr><td>پاداش شارژ</td><td>+' + self.money(operator, order['bonus_toman']) + ' (' + esc(order['bonus_percent']) + '٪)</td></tr>' if order['bonus_toman'] else ''}
            <tr><td>{'مبلغ شارژ (کارت‌به‌کارت)' if order['kind'] == 'wallet_charge' else 'قابل پرداخت کارت‌به‌کارت'}</td><td class=price>{self.money(operator, order['amount_toman'])} {esc(s['currency_label'])}</td></tr>
            {'<tr><td>بازپرداخت‌شده</td><td class=warn>' + self.money(operator, order['refunded_toman']) + ' ' + esc(s['currency_label']) + '</td></tr>' if order['refunded_toman'] else ''}
            <tr><td>وضعیت</td><td>{status_badge(order['status'], ORDER_STATUS_FA)}
            فعال‌سازی: {esc(ACTIVATION_FA.get(order['activation_state'], order['activation_state']))}</td></tr>
            <tr><td>ساخته‌شده</td><td>{fmt_ts(order['created_at'])}</td></tr>
            <tr><td>مهلت رسید</td><td>{fmt_ts(order['expires_at'])}</td></tr>
            {'<tr><td>دلیل رد</td><td>' + esc(order['reject_reason']) + '</td></tr>' if order['reject_reason'] else ''}
            {'<tr><td>بررسی‌کننده</td><td>' + esc(order['reviewed_by']) + ' — ' + fmt_ts(order['reviewed_at']) + '</td></tr>' if order['reviewed_by'] else ''}
            </table>{bulk_items_html}{receipt}</div>{review}{refund}"""
            self.page("جزئیات سفارش", body, operator, "/orders")

        def order_receipt_file(self, order_id):
            order = app.shop.order(order_id)
            if not order or not order["receipt_path"]:
                return self.send_json(404, {"error": "no receipt"})
            path = (app.store.data_dir / order["receipt_path"]).resolve()
            if app.store.data_dir.resolve() not in path.parents \
                    or not path.exists():
                return self.send_json(404, {"error": "no receipt"})
            self.send_body(200, path.read_bytes(),
                           order["receipt_mime"] or "application/octet-stream",
                           {"Content-Security-Policy": "default-src 'none'; sandbox"})

        def order_review_submit(self, operator, form, path):
            order_id = int(path.split("/")[-2])
            action = path.rsplit("/", 1)[1]
            api = path.startswith("/api/")
            try:
                if action == "approve":
                    result = app.shop.approve_order(
                        order_id, operator["username"],
                        override_duplicate=form.get("override_duplicate")
                        in ("1", "true", True),
                        immediate_plan_change=form.get("immediate_plan_change")
                        in ("1", "true", True),
                        version=form.get("version"))
                    app.worker.drain_once()
                    app.worker.sync_once()
                    order = app.shop.order(order_id)
                    if api:
                        return self.send_json(200, {
                            "ok": True, "scheduled": result["scheduled"],
                            "order": self.public_order(order)})
                    msg = ("تغییر پلن برای پایان دوره ثبت شد."
                           if result["scheduled"] else
                           "تأیید شد و فرمان فعال‌سازی اجرا شد؛ وضعیت: "
                           + str(order["activation_state"]))
                    return self.order_detail_page(operator, order_id, msg)
                order = app.shop.reject_order(
                    order_id, operator["username"], form.get("reason", ""))
                if api:
                    return self.send_json(200, {"ok": True,
                                                "order": self.public_order(order)})
                return self.order_detail_page(operator, order_id,
                                              "سفارش رد شد و دلیل به مشتری رسید.")
            except ShopError as e:
                if api:
                    raise
                return self.order_detail_page(operator, order_id,
                                              error=str(e))

        def plans_page(self, operator, message="", error=""):
            s = app.store.get_settings()
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            edit_id = (query.get("edit") or [""])[0]
            edit = None
            if edit_id.isdigit():
                edit = next((x for x in app.shop.plans()
                             if x["id"] == int(edit_id)), None)
            services = app.shop.services()
            options = "".join(
                f"<option value={esc(x.get('id'))}"
                f"{' selected' if edit and int(x.get('id') or 0) == int(edit['service_id']) else ''}>"
                f"{esc(x.get('name'))} (#{esc(x.get('id'))})</option>"
                for x in services)
            rows = ""
            for p in app.shop.plans():
                rows += (f"<tr><td>{esc(p['name'])}</td>"
                         f"<td>{'افزودن حجم' if p['kind'] == 'topup' else 'اشتراک'}</td>"
                         f"<td>{p['volume_gb']:g} گیگ</td>"
                         f"<td>{esc(p['duration_days'])} روز</td>"
                         f"<td>{p['daily_cap_gb']:g} گیگ</td>"
                         f"<td>{esc(p['device_limit']) or 'پیش‌فرض'}</td>"
                         f"<td>{fmt_toman(p['price_toman'])}</td>"
                         f"<td>{esc(p['service_name'] or p['service_id'])}</td>"
                         f"<td>{'فعال' if p['active'] else 'مخفی'}</td>"
                         f"<td><a class=btn href='/plans?edit={p['id']}#plan-form'>"
                         f"ویرایش</a></td>"
                         f"<td><form method=post action=/plans/{p['id']}/delete>"
                         f"<input type=hidden name=_csrf value={operator['csrf']}>"
                         f"<button class=ghost>حذف/مخفی</button></form></td></tr>")
            body = f"""<div class=card><h2>پلن‌ها</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>قیمت تومان صحیح است؛ تغییر قیمت روی اشتراک فعال و
            سفارش ساخته‌شده اثر ندارد (شرایط هنگام سفارش قفل می‌شود).
            مدت‌های مجاز از تنظیمات: {esc(s['plan_durations_days'])} روز.
            حجم ۰ = نامحدود. سقف دستگاه ۰ = پیش‌فرض تنظیمات
            ({esc(s['default_device_limit'])}).</p>
            <div class=scroll><table><tr><th>نام</th><th>نوع</th><th>حجم</th>
            <th>مدت</th><th>سقف روزانه</th><th>دستگاه</th><th>قیمت تومان</th>
            <th>سرویس پنل اصلی</th><th>وضعیت</th><th></th><th></th></tr>{rows}</table></div>
            {'<p class=muted>هنوز پلنی نیست؛ از فرم زیر بساز.</p>' if not rows else ''}
            </div>
            <div class=card id=plan-form><h3>{'ویرایش پلن «' + esc(edit['name']) + '»' if edit else 'پلن تازه'}</h3>
            {'<p class=muted>داری همین پلن را ویرایش می‌کنی؛ تغییر قیمت روی اشتراک فعال و سفارش ساخته‌شده اثر ندارد. <a href="/plans">انصراف و ساخت پلن تازه</a></p>' if edit else ''}
            <form method=post action=/plans>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=plan_id value="{edit['id'] if edit else ''}">
            <label>نام پلن</label><input name=name required placeholder="مثلاً ۵۰ گیگ یک‌ماهه" value="{esc(edit['name']) if edit else ''}">
            <label>نوع</label><select name=kind>
            <option value=subscription{' selected' if edit and edit['kind'] == 'subscription' else ''}>اشتراک (خرید/تمدید/تغییر پلن)</option>
            <option value=topup{' selected' if edit and edit['kind'] == 'topup' else ''}>افزودن حجم فوری</option></select>
            <label>حجم (گیگ، ۰=نامحدود)</label>
            <input name=volume_gb type=number step=any min=0 value="{(edit['volume_gb'] if edit else 50):g}" required>
            <label>مدت (روز؛ مدت‌های مجاز: {esc(s['plan_durations_days'])}؛ برای افزودن حجم لازم نیست)</label>
            <input name=duration_days type=number min=0 value="{edit['duration_days'] if edit else 30}">
            <label>سقف روزانه (گیگ، ۰=بدون سقف)</label>
            <input name=daily_cap_gb type=number step=any min=0
              value="{(edit['daily_cap_gb'] if edit else s['plan_daily_cap_default_gb']):g}">
            <label>سقف دستگاه (۰=پیش‌فرض تنظیمات)</label>
            <input name=device_limit type=number min=0 value="{edit['device_limit'] if edit else 0}">
            <label>قیمت (تومان)</label>
            <input name=price_toman type=number min=0 required placeholder="150000" value="{edit['price_toman'] if edit else ''}">
            <label>سرویس پنل اصلی</label><select name=service_id>{options}</select>
            <label>ترتیب نمایش</label><input name=sort_order type=number value="{edit['sort_order'] if edit else 0}">
            <label>مهلت مخصوص این پلن — روز (خالی=تنظیمات کلی)</label>
            <input name=grace_days type=number step=any min=0 value="{esc(edit.get('grace_days') or '') if edit else ''}">
            <label>مهلت مخصوص این پلن — گیگ (خالی=تنظیمات کلی)</label>
            <input name=grace_gb type=number step=any min=0 value="{esc(edit.get('grace_gb') or '') if edit else ''}">
            <label>توضیح برای مشتری</label><textarea name=description rows=2>{esc(edit.get('description') or '') if edit else ''}</textarea>
            <label><input type=checkbox name=active value=1{' checked' if not edit or edit['active'] else ''}>فعال و قابل خرید</label>
            <button>{'ذخیره ویرایش پلن' if edit else 'ساخت پلن'}</button></form></div>"""
            self.page("پلن‌ها", body, operator, "/plans")

        def plan_submit(self, operator, form, path):
            api = path.startswith("/api/")
            data = dict(form)
            data["active"] = form.get("active") in ("1", "true", True) \
                if not api else form.get("active", True)
            plan_id = form.get("plan_id") or form.get("id")
            try:
                plan = app.shop.save_plan(
                    data, plan_id=int(plan_id) if plan_id else None)
            except ShopError as e:
                if api:
                    raise
                return self.plans_page(operator, error=str(e))
            app.store.audit(operator["username"], "plan.save",
                            f"#{plan['id']} {plan['name']}")
            if api:
                return self.send_json(200, {"ok": True, "plan": plan})
            return self.plans_page(operator, f"پلن «{plan['name']}» ذخیره شد ✓")

        def customers_page(self, operator):
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            q = (query.get("q") or [""])[0].lower()
            with app.store.conn() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT * FROM customers ORDER BY id DESC LIMIT 300")]
            if q:
                rows = [r for r in rows if q in r["username"].lower()
                        or q in r["email"].lower()]
            trs = ""
            for r in rows:
                sub = app.shop.current_subscription(r["id"])
                state = app.shop.subscription_state(sub)
                trs += (f"<tr><td><a href='/customers/{r['id']}' dir=ltr>"
                        f"{esc(r['username'])}</a></td>"
                        f"<td dir=ltr>{esc(r['email'])}</td>"
                        f"<td>{fmt_toman(r.get('wallet_balance_toman'))}</td>"
                        f"<td>{status_badge(state, SUB_STATE_FA)}</td>"
                        f"<td>{fmt_ts(sub['expires_at']) if sub else '—'}</td>"
                        f"<td>{esc(r['status'])}</td>"
                        f"<td>{fmt_ts(r['created_at'])}</td></tr>")
            body = f"""<div class=card><h2>مشتری‌ها</h2>
            <form method=get action=/customers>
            <label>جستجو (یوزرنیم یا جیمیل)</label>
            <input name=q value="{esc(q)}"><button class=ghost>جستجو</button></form>
            <div class=scroll><table><tr><th>یوزرنیم سیستمی</th><th>جیمیل</th>
            <th>کیف پول (تومان)</th><th>اشتراک</th><th>انقضا</th><th>حساب</th><th>ثبت‌نام</th></tr>
            {trs}</table></div>
            {'<p class=muted>مشتری‌ای نیست.</p>' if not rows else ''}</div>"""
            self.page("مشتری‌ها", body, operator, "/customers")

        def privacy_card_html(self, operator, cust):
            if operator.get("role") == "support":
                return ""
            delete_form = ""
            if operator.get("role") == "owner" and \
                    cust["status"] != "deleted":
                delete_form = f"""
            <form method=post
              action=/customers/{cust['id']}/delete-account>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>دلیل حذف حساب مشتری</label><input name=reason>
            <label><input type=checkbox name=force value=1>
            حذف اجباری حتی با موجودی/سفارش باز (موجودی با تراکنش
            دفتر صفر می‌شود)</label>
            <button class=ghost>حذف حساب مشتری و قطع اشتراک</button>
            </form>"""
            return f"""<div class=card><h3>حریم خصوصی مشتری</h3>
            <p><a class=btn href="/customers/{cust['id']}/export">
            خروجی داده مشتری (سفارش‌ها و تراکنش‌ها)</a></p>
            {delete_form}</div>"""

        def customer_detail_page(self, operator, customer_id, message=""):
            cust = app.shop.customer(customer_id)
            if not cust:
                return self.send_json(404, {"error": "customer not found"})
            sub = app.shop.current_subscription(customer_id)
            state = app.shop.subscription_state(sub)
            with app.store.conn() as c:
                orders = [dict(r) for r in c.execute(
                    "SELECT * FROM orders WHERE customer_id=? ORDER BY id DESC",
                    (customer_id,))]
                notices = [dict(r) for r in c.execute(
                    "SELECT * FROM notices WHERE customer_id=?"
                    " ORDER BY id DESC LIMIT 20", (customer_id,))]
            sub_html = "<p class=muted>اشتراکی ندارد.</p>"
            if sub:
                remaining = "نامحدود" if sub["volume_bytes"] is None else \
                    fmt_bytes(max(sub["volume_bytes"] - sub["used_bytes"], 0))
                sub_html = f"""<table>
                <tr><td>وضعیت</td><td>{status_badge(state, SUB_STATE_FA)}</td></tr>
                <tr><td>کاربر پنل اصلی</td><td dir=ltr>{esc(sub['main_username'])}</td></tr>
                <tr><td>مصرف</td><td>{fmt_bytes(sub['used_bytes'])} از
                {fmt_bytes(sub['volume_bytes'])} (باقی‌مانده: {remaining})</td></tr>
                <tr><td>انقضا</td><td>{fmt_ts(sub['expires_at'])}</td></tr>
                <tr><td>سقف روزانه / دستگاه</td><td>
                {fmt_bytes(sub['daily_cap_bytes']) if sub['daily_cap_bytes'] else 'بدون سقف'}
                / {esc(sub['device_limit'])}</td></tr>
                <tr><td>آنلاین</td><td>{'بله' if sub['online'] else 'نه'}</td></tr>
                {'<tr><td>پلن بعدی</td><td>' + esc(json.loads(sub['pending_plan_json']).get('name')) + ' (از پایان دوره)</td></tr>' if sub['pending_plan_json'] else ''}
                </table>"""
            order_rows = "".join(
                f"<tr><td><a href='/orders/{o['id']}' dir=ltr>{esc(o['code'])}</a></td>"
                f"<td>{esc(ORDER_KIND_FA.get(o['kind'], o['kind']))}</td>"
                f"<td>{self.money(operator, o['amount_toman'])}</td>"
                f"<td>{status_badge(o['status'], ORDER_STATUS_FA)}</td>"
                f"<td>{fmt_ts(o['created_at'])}</td></tr>" for o in orders)
            notice_rows = "".join(
                f"<tr><td>{esc(n['title'])}</td><td>{esc(n['body'])}</td>"
                f"<td>{fmt_ts(n['created_at'])}</td></tr>" for n in notices)
            toggle = "disabled" if cust["status"] == "active" else "active"
            toggle_label = "غیرفعال‌کردن حساب" if toggle == "disabled" \
                else "فعال‌کردن حساب"
            body = f"""<div class=card><h2>مشتری <span dir=ltr>{esc(cust['username'])}</span></h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            <table>
            <tr><td>جیمیل</td><td dir=ltr>{esc(cust['email'])}</td></tr>
            <tr><td>ثبت‌نام</td><td>{fmt_ts(cust['created_at'])}</td></tr>
            <tr><td>آخرین ورود</td><td>{fmt_ts(cust['last_login_at'])}</td></tr>
            <tr><td>وضعیت حساب</td><td>{esc(cust['status'])}</td></tr></table>
            <form method=post action=/customers/{customer_id}/status>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=status value={toggle}>
            <button class=ghost>{toggle_label}</button></form></div>
            <div class=card><h3>اشتراک</h3>{sub_html}</div>
            {'' if operator.get('role') == 'support'
             else self.customer_wallet_card(operator, cust)}
            {self.customer_reseller_card(operator, cust)}
            {'' if operator.get('role') == 'support'
             else self.customer_invite_card(operator, cust)}
            {self.privacy_card_html(operator, cust)}

            {self.customer_trial_card(operator, cust)}
            <div class=card><h3>سفارش‌ها</h3><div class=scroll><table>
            <tr><th>کد</th><th>نوع</th><th>مبلغ</th><th>وضعیت</th><th>زمان</th></tr>
            {order_rows}</table></div></div>
            <div class=card><h3>اعلان‌های مشتری</h3><div class=scroll><table>
            {notice_rows}</table></div></div>"""
            self.page("جزئیات مشتری", body, operator, "/customers")

        def customer_wallet_card(self, operator, cust):
            info = app.shop.wallet_info(cust["id"])
            tier = info["loyalty"]
            entries = app.shop.ledger_entries(cust["id"], limit=50)
            next_tier = (
                f"پله بعد: {tier['next_percent']:g}٪ با "
                f"{fmt_toman(tier['to_next_toman'])} تومان خرید دیگر"
                if tier["next_percent"] is not None else "بالاترین پله وفاداری")
            return f"""<div class=card><h3>کیف پول و وفاداری</h3>
            <table>
            <tr><td>موجودی کیف پول</td><td class=price>
            {fmt_toman(info['balance_toman'])} تومان</td></tr>
            <tr><td>مجموع خرید انباشته</td><td>
            {fmt_toman(info['lifetime_spent_toman'])} تومان</td></tr>
            <tr><td>تخفیف وفاداری فعلی</td><td>{tier['percent']:g}٪
            <span class=muted>({next_tier})</span></td></tr></table>
            <form method=post action=/customers/{cust['id']}/wallet-adjust>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>اصلاح موجودی (تومان؛ منفی = کم‌کردن، با دلیل در دفتر)</label>
            <input name=amount_toman type=number placeholder="مثلاً 50000 یا -20000">
            <label>دلیل اصلاح</label><input name=reason
              placeholder="مثلاً جبران قطعی سرویس">
            <button class=ghost>ثبت اصلاح در دفتر</button></form>
            <h3>دفتر پول مشتری</h3><div class=scroll><table>
            <tr><th>#</th><th>مشتری</th><th>نوع</th><th>مبلغ</th>
            <th>موجودی بعدش</th><th>سفارش</th><th>دلیل</th>
            <th>انجام‌دهنده</th><th>زمان</th><th></th></tr>
            {self.ledger_rows_html(entries, operator)}</table></div>
            {'<p class=muted>هنوز تراکنشی نیست.</p>' if not entries else ''}
            </div>"""

        def customer_status_submit(self, operator, form, path):
            customer_id = int(path.split("/")[2])
            status = form.get("status")
            if status not in ("active", "disabled"):
                raise ShopError("وضعیت معتبر نیست.")
            with app.store.lock, app.store.conn() as c:
                c.execute("UPDATE customers SET status=? WHERE id=?",
                          (status, customer_id))
                if status == "disabled":
                    c.execute("DELETE FROM customer_sessions"
                              " WHERE customer_id=?", (customer_id,))
            app.store.audit(operator["username"], "customer.status",
                            f"#{customer_id} {status}")
            return self.customer_detail_page(operator, customer_id,
                                             "وضعیت حساب عوض شد.")

        def api_orders(self, operator=None):
            app.shop.expire_orders()
            with app.store.conn() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT o.*, cu.username FROM orders o"
                    " JOIN customers cu ON cu.id=o.customer_id"
                    " ORDER BY o.id DESC LIMIT 200")]
            orders = [self.public_order(r, operator=True) for r in rows]
            if self.operator_role(operator) == "support":
                for o in orders:  # support: no money (spec §5)
                    for key in list(o):
                        if key.endswith("_toman"):
                            o[key] = None
                    o["card_number"] = ""
                    o["card_holder"] = ""
            self.send_json(200, {"orders": orders})

        def api_customers(self, operator=None):
            with app.store.conn() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT id,email,username,status,email_verified,"
                    "wallet_balance_toman,lifetime_spent_toman,"
                    "invite_code,invited_by_customer_id,invite_disabled,"
                    "created_at,last_login_at FROM customers ORDER BY id DESC")]
            for r in rows:
                sub = app.shop.current_subscription(r["id"])
                r["subscription_state"] = app.shop.subscription_state(sub)
                r["subscription"] = self.public_subscription(sub)
                if self.operator_role(operator) == "support":
                    r["wallet_balance_toman"] = None
                    r["lifetime_spent_toman"] = None
            self.send_json(200, {"customers": rows})

        # ------------------------------------------- section 3: operator
        def ledger_rows_html(self, entries, operator=None):
            rows = ""
            for e in entries:
                amount = e["amount_toman"]
                cls = "ok" if amount > 0 else "bad"
                sign = "+" if amount > 0 else "−"
                order_link = (f"<a href='/orders/{e['order_id']}'>"
                              f"سفارش #{e['order_id']}</a>"
                              if e["order_id"] else "—")
                reverse = ""
                if operator and e["kind"] != "reversal":
                    reverse = (
                        f"<form method=post "
                        f"action=/wallet/ledger/{e['id']}/reverse>"
                        f"<input type=hidden name=_csrf "
                        f"value={operator['csrf']}>"
                        f"<input name=reason placeholder='دلیل برگشت' "
                        f"style='width:130px;display:inline-block'>"
                        f"<button class=ghost>برگشت</button></form>")
                rows += (f"<tr><td>{e['id']}</td>"
                         f"<td dir=ltr>{esc(e.get('username') or '')}</td>"
                         f"<td>{esc(LEDGER_KIND_FA.get(e['kind'], e['kind']))}</td>"
                         f"<td class={cls}>{sign}{fmt_toman(abs(amount))}</td>"
                         f"<td>{fmt_toman(e['balance_after'])}</td>"
                         f"<td>{order_link}</td>"
                         f"<td>{esc(e['reason'])}</td>"
                         f"<td>{esc(e['actor'])}</td>"
                         f"<td>{fmt_ts(e['created_at'])}</td>"
                         f"<td>{reverse}</td></tr>")
            return rows


        def tickets_page(self, operator, message="", error=""):
            """Operator support inbox (Over-Panel §8): every ticket from
            bot/app/mini-app in one tidy list with reply + close. The
            wallet side was already complete; this closes the support
            gap (previously tickets were only visible on the bot page).
            """
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            status = query.get("status", [""])[0]
            if status not in ("", "open", "answered", "closed"):
                status = ""
            tickets = app.shop.tickets(limit=100, status=status)
            counts = {st: len(app.shop.tickets(limit=500, status=st))
                      for st in ("open", "answered", "closed")}
            csrf = operator["csrf"]
            status_fa = {"open": "باز", "answered": "پاسخ‌داده‌شده",
                         "closed": "بسته"}
            filters = "".join(
                f'<a class="btn{" " if status == st else " ghost"}" '
                f'href="/tickets{("?status=" + st) if st else ""}">'
                f'{label}</a> '
                for st, label in (("", "همه"),
                                  ("open", f"باز ({counts['open']})"),
                                  ("answered",
                                   f"پاسخ‌داده‌شده ({counts['answered']})"),
                                  ("closed", f"بسته ({counts['closed']})")))
            rows = ""
            for t in tickets:
                attach = (f'<br><a href="/tickets/{t["id"]}/attachment">'
                          "📎 پیوست</a>"
                          if t.get("attachment_path") else "")
                reply_html = (
                    f'<br><span class=ok>پاسخ'
                    f'{(" (" + esc(t["replied_by"]) + ")") if t.get("replied_by") else ""}: '
                    f'{esc(t["operator_reply"][:500])}</span>'
                    if t.get("operator_reply") else "")
                subject = (f"<b>{esc(t['subject'])}</b><br>"
                           if t.get("subject") else "")
                rows += f"""<tr><td>#{t['id']}</td>
                <td>{esc(t.get('username') or '—')}<br>
                <span class=muted>{esc(t['channel'])} — {fmt_ts(t['created_at'])}</span></td>
                <td>{subject}{esc(t['message'][:600])}{attach}{reply_html}</td>
                <td>{status_fa.get(t['status'], esc(t['status']))}</td>
                <td><form method=post action=/tickets/reply>
                <input type=hidden name=_csrf value={csrf}>
                <input type=hidden name=ticket_id value={t['id']}>
                <input name=reply placeholder="پاسخ به مشتری">
                <label><input type=checkbox name=close value=1> بستن تیکت</label>
                <button class=ghost>ارسال پاسخ</button></form></td></tr>"""
            body = f"""<div class=card><h2>🆘 تیکت‌های پشتیبانی</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>همهٔ تیکت‌های مشتری از ربات، اپ و مینی‌اپ این‌جا
            جمع می‌شوند؛ پاسخ از همین‌جا به مشتری می‌رسد. کیف پول و
            دفتر تراکنش‌ها در <a href="/wallet">صفحهٔ کیف پول</a> است.</p>
            <p>{filters}</p>
            {'<table><tr><th>#</th><th>مشتری</th><th>پیام</th><th>وضعیت</th><th>پاسخ</th></tr>' + rows + '</table>' if rows else '<p>تیکتی نیست 🎉</p>'}
            </div>"""
            self.page("تیکت‌های پشتیبانی", body, operator, "/tickets")

        def wallet_page(self, operator, message="", error=""):
            s = app.store.get_settings()
            verify = app.shop.verify_wallet()
            with app.store.conn() as c:
                totals = {r["kind"]: (r["n"], r["total"]) for r in c.execute(
                    "SELECT kind, COUNT(*) n, SUM(amount_toman) total"
                    " FROM wallet_ledger GROUP BY kind")}
                liability = c.execute(
                    "SELECT COALESCE(SUM(wallet_balance_toman),0) n,"
                    " COALESCE(SUM(lifetime_spent_toman),0) spent"
                    " FROM customers").fetchone()
            entries = app.shop.ledger_entries(limit=100)
            tiers = "".join(
                f"<tr><td>{fmt_toman(t.get('spent_toman', 0))}</td>"
                f"<td>{esc(t.get('percent'))}٪</td></tr>"
                for t in s["loyalty_tiers"])
            total_rows = "".join(
                f"<tr><td>{esc(LEDGER_KIND_FA.get(k, k))}</td><td>{n}</td>"
                f"<td>{fmt_toman(total)}</td></tr>"
                for k, (n, total) in sorted(totals.items()))
            body = f"""<div class=card><h2>کیف پول و وفاداری</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <div class=grid>
            <div class=card><div class=big>{fmt_toman(liability['n'])}</div>
            مجموع موجودی کیف پول‌ها ({esc(s['currency_label'])})</div>
            <div class=card><div class=big>{fmt_toman(liability['spent'])}</div>
            مجموع خرید انباشته مشتری‌ها</div>
            <div class=card><div class=big>{'سالم ✓' if verify['ok'] else 'ناسازگار ✗'}</div>
            دفتر پول ({verify['customers_checked']} مشتری بررسی شد)
            {'<br><span class=bad>' + esc(verify['problems'][:3]) + '</span>' if not verify['ok'] else ''}</div>
            </div>
            <p class=muted>دفتر پول فقط افزودنی است: هیچ تراکنشی ویرایش یا
            حذف نمی‌شود؛ اصلاح با تراکنش معکوس (دکمه برگشت) و دلیل انجام
            می‌شود. موجودی منفی و خرج دوباره با قفل تراکنش ناممکن است.
            پاداش شارژ فعلی: {esc(s['wallet_topup_bonus_percent'])}٪ —
            وفاداری: {'فعال' if s['loyalty_enabled'] else 'خاموش'} —
            همه از <a href="/settings">تنظیمات فروش</a> قابل تغییر است.</p>
            <h3>پله‌های وفاداری (مجموع خرید ← تخفیف خودکار خرید/تمدید)</h3>
            <table><tr><th>مجموع خرید (تومان)</th><th>تخفیف</th></tr>{tiers}</table>
            <h3>جمع هر نوع تراکنش</h3>
            <table><tr><th>نوع</th><th>تعداد</th><th>جمع (تومان)</th></tr>
            {total_rows}</table></div>
            <div class=card><h3>دفتر پول (۱۰۰ تراکنش آخر)</h3>
            <div class=scroll><table><tr><th>#</th><th>مشتری</th><th>نوع</th>
            <th>مبلغ</th><th>موجودی بعدش</th><th>سفارش</th><th>دلیل</th>
            <th>انجام‌دهنده</th><th>زمان</th><th></th></tr>
            {self.ledger_rows_html(entries, operator)}</table></div>
            {'<p class=muted>هنوز تراکنشی نیست.</p>' if not entries else ''}
            </div>"""
            self.page("کیف پول و وفاداری", body, operator, "/wallet")

        def api_wallet(self):
            self.send_json(200, {
                "verify": app.shop.verify_wallet(),
                "ledger": app.shop.ledger_entries(limit=200)})

        def discount_codes_page(self, operator, message="", error=""):
            codes = app.shop.discount_codes()
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            edit_id = (query.get("edit") or [""])[0]
            edit = next((d for d in codes if edit_id.isdigit()
                         and d["id"] == int(edit_id)), None)
            rows = ""
            for d in codes:
                value = (f"{d['value_percent']:g}٪"
                         if d["kind"] == "percent"
                         else f"{fmt_toman(d['value_toman'])} تومان")
                limits = []
                if d["max_uses_total"]:
                    limits.append(f"کل: {d['used_count']}/{d['max_uses_total']}")
                else:
                    limits.append(f"مصرف: {d['used_count']}")
                if d["max_uses_per_customer"]:
                    limits.append(f"هر مشتری {d['max_uses_per_customer']}")
                if d["min_order_toman"]:
                    limits.append(f"حداقل سفارش {fmt_toman(d['min_order_toman'])}")
                if d["max_discount_toman"]:
                    limits.append(f"سقف تخفیف {fmt_toman(d['max_discount_toman'])}")
                if d["first_purchase_only"]:
                    limits.append("فقط خرید اول")
                rows += (f"<tr><td dir=ltr><b>{esc(d['code'])}</b></td>"
                         f"<td>{value}</td><td>{'، '.join(limits)}</td>"
                         f"<td>{esc(d['applies_to'])}</td>"
                         f"<td>{fmt_ts(d['expires_at']) if d['expires_at'] else 'بدون انقضا'}</td>"
                         f"<td>{'فعال' if d['active'] else 'غیرفعال'}</td>"
                         f"<td>{esc(d['note'])}</td>"
                         f"<td><a class=btn href='/discount-codes?edit={d['id']}#code-form'>ویرایش</a></td>"
                         f"<td><form method=post "
                         f"action=/discount-codes/{d['id']}/delete>"
                         f"<input type=hidden name=_csrf "
                         f"value={operator['csrf']}>"
                         f"<button class=ghost>حذف/غیرفعال</button></form></td></tr>")
            body = f"""<div class=card><h2>کدهای تخفیف</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>درصدی یا مبلغ ثابت، با سقف استفاده کل و هر
            مشتری، حداقل سفارش، سقف تخفیف، انقضا و محدودیت نوع سفارش/پلن.
            مصرف کد هنگام ساخت سفارش رزرو می‌شود تا سقفش با سفارش هم‌زمان
            رد نشود؛ سفارش منقضی/لغوشده رزروش را آزاد می‌کند.</p>
            <div class=scroll><table><tr><th>کد</th><th>مقدار</th>
            <th>سقف‌ها</th><th>کاربرد</th><th>انقضا</th><th>وضعیت</th>
            <th>یادداشت</th><th></th><th></th></tr>{rows}</table></div>
            {'<p class=muted>هنوز کد تخفیفی نیست.</p>' if not codes else ''}
            </div>
            <div class=card id=code-form><h3>{'ویرایش کد «' + esc(edit['code']) + '»' if edit else 'کد تخفیف تازه'}</h3>
            {'<p class=muted><a href="/discount-codes">انصراف و ساخت کد تازه</a></p>' if edit else ''}
            <form method=post action=/discount-codes>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=code_id value="{edit['id'] if edit else ''}">
            <label>کد (خالی = ساخت خودکار)</label>
            <input name=code dir=ltr placeholder="WELCOME10" value="{esc(edit['code']) if edit else ''}">
            <label>نوع</label><select name=kind>
            <option value=percent{' selected' if edit and edit['kind'] == 'percent' else ''}>درصدی</option>
            <option value=fixed{' selected' if edit and edit['kind'] == 'fixed' else ''}>مبلغ ثابت (تومان)</option></select>
            <label>درصد (برای نوع درصدی)</label>
            <input name=value_percent type=number step=any min=0 max=100 value="{('%g' % edit['value_percent']) if edit else ''}">
            <label>مبلغ ثابت تومان (برای نوع ثابت)</label>
            <input name=value_toman type=number min=0 value="{edit['value_toman'] if edit else ''}">
            <label>سقف تخفیف هر سفارش (تومان، ۰=بدون سقف)</label>
            <input name=max_discount_toman type=number min=0 value="{edit['max_discount_toman'] if edit else 0}">
            <label>حداقل مبلغ سفارش (تومان، ۰=بدون حداقل)</label>
            <input name=min_order_toman type=number min=0 value="{edit['min_order_toman'] if edit else 0}">
            <label>حداکثر استفاده کل (۰=نامحدود)</label>
            <input name=max_uses_total type=number min=0 value="{edit['max_uses_total'] if edit else 0}">
            <label>حداکثر استفاده هر مشتری (۰=نامحدود)</label>
            <input name=max_uses_per_customer type=number min=0 value="{edit['max_uses_per_customer'] if edit else 0}">
            <label>انقضا (روز از امروز، خالی=بدون انقضا)</label>
            <input name=expires_days type=number step=any min=0>
            <label>کاربرد</label><select name=applies_to>
            <option value=all>همه سفارش‌ها</option>
            <option value=purchase>فقط خرید</option>
            <option value=renewal>فقط تمدید</option>
            <option value=topup>فقط افزودن حجم</option>
            <option value=plan_change>فقط تغییر پلن</option>
            <option value="purchase,renewal">خرید و تمدید</option></select>
            <label>شناسه پلن‌های مجاز (با کاما، خالی=همه پلن‌ها)</label>
            <input name=plan_ids dir=ltr placeholder="1,2">
            <label><input type=checkbox name=first_purchase_only value=1>
            فقط خرید اول مشتری</label>
            <label>یادداشت</label><input name=note value="{esc(edit['note']) if edit else ''}">
            <label><input type=checkbox name=active value=1{' checked' if not edit or edit['active'] else ''}>فعال</label>
            <button>{'ذخیره ویرایش کد' if edit else 'ساخت کد تخفیف'}</button></form></div>"""
            self.page("کدهای تخفیف", body, operator, "/discount-codes")

        def discount_code_submit(self, operator, form, path):
            api = path.startswith("/api/")
            data = dict(form)
            if not api:
                data["active"] = form.get("active") in ("1", "true", True)
                data["first_purchase_only"] = \
                    form.get("first_purchase_only") in ("1", "true", True)
                if form.get("expires_days"):
                    data["expires_at"] = int(
                        time.time() + float(form["expires_days"]) * 86400)
            code_id = form.get("code_id") or form.get("id")
            try:
                code = app.shop.save_discount_code(
                    data, code_id=int(code_id) if code_id else None,
                    operator=operator["username"])
            except ShopError as e:
                if api:
                    raise
                return self.discount_codes_page(operator, error=str(e))
            app.store.audit(operator["username"], "discount.save",
                            code["code"])
            if api:
                return self.send_json(200, {"ok": True, "discount_code": code})
            return self.discount_codes_page(
                operator, f"کد «{code['code']}» ذخیره شد ✓")

        def order_refund_submit(self, operator, form, path):
            order_id = int(path.split("/")[-2])
            api = path.startswith("/api/")
            try:
                result = app.shop.refund_order(
                    order_id, operator["username"],
                    amount_toman=form.get("amount_toman"),
                    reason=form.get("reason", ""),
                    target=form.get("target") or None,
                    cut_mode=form.get("cut_mode") or None)
            except ShopError as e:
                if api:
                    raise
                return self.order_detail_page(operator, order_id,
                                              error=str(e))
            app.worker.drain_once()
            if api:
                return self.send_json(200, {
                    "ok": True, "refund_id": result["refund_id"],
                    "amount_toman": result["amount_toman"],
                    "target": result["target"],
                    "order": self.public_order(result["order"],
                                               operator=True),
                    "wallet": result["wallet"]})
            return self.order_detail_page(
                operator, order_id,
                f"بازپرداخت {fmt_toman(result['amount_toman'])} تومان "
                "ثبت شد ✓")

        # ------------------------------------------- section 4: operator
        def trial_flags_html(self, row):
            flags = json.loads(row.get("abuse_flags_json") or "[]")
            return " ".join(
                f'<span class="badge warn">'
                f'{esc(TRIAL_FLAG_FA.get(f, f))}</span>' for f in flags) \
                or '<span class=muted>—</span>'

        def trials_page(self, operator, message="", error=""):
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            status = (query.get("status") or [""])[0]
            flagged = (query.get("flagged") or [""])[0] == "1"
            q = (query.get("q") or [""])[0]
            pre_customer = (query.get("customer_id") or [""])[0]
            pre_ledger = (query.get("ledger_id") or [""])[0]
            s = app.store.get_settings()
            offer = app.shop.trial_offer(s)
            stats = app.shop.trial_stats()
            abuse = app.shop.trial_abuse_summary()
            rows = app.shop.trial_ledger_rows(status=status,
                                              flagged=flagged, query=q)
            with app.store.conn() as c:
                customers = [dict(r) for r in c.execute(
                    "SELECT id,username,email FROM customers"
                    " ORDER BY id DESC LIMIT 300")]
            cust_options = "".join(
                f"<option value={cu['id']}"
                f"{' selected' if str(cu['id']) == pre_customer else ''}>"
                f"{esc(cu['username'])} — {esc(cu['email'])}</option>"
                for cu in customers)
            trs = ""
            for r in rows:
                actions = (
                    f"<a class=btn href=\"/trials?customer_id="
                    f"{r['customer_id']}&ledger_id={r['id']}\">"
                    "استثنا برای این گوشی</a> "
                    f"<form method=post action=/trials/block>"
                    f"<input type=hidden name=_csrf "
                    f"value={operator['csrf']}>"
                    f"<input type=hidden name=ledger_id value={r['id']}>"
                    "<input name=reason placeholder='دلیل مسدودی'"
                    " style='width:120px;display:inline-block'>"
                    "<button class=ghost>مسدودکردن گوشی</button></form>")
                trs += (
                    f"<tr><td>{r['id']}</td>"
                    f"<td><a href='/customers/{r['customer_id']}' dir=ltr>"
                    f"{esc(r['username'])}</a><br>"
                    f"<span class=muted dir=ltr>{esc(r['email'])}</span></td>"
                    f"<td>{status_badge(r['status'], TRIAL_STATUS_FA)}"
                    f"<br><span class=muted dir=ltr>"
                    f"{esc(r['reason'])}</span></td>"
                    f"<td>{esc(r['model'] or '—')}<br>"
                    f"<span class=muted>{esc(r['platform'])} "
                    f"{esc(r['os_version'])} — {esc(r['channel'])}</span>"
                    f"<br><span class=muted dir=ltr>dev:"
                    f"{esc((r['device_hash'] or '')[:12])} fp:"
                    f"{esc((r['fingerprint_hash'] or '')[:12])}</span></td>"
                    f"<td>{esc(r['attestation_status'])}"
                    f"{'<br><span class=bad>شبیه‌ساز</span>' if r['is_emulator'] else ''}"
                    f"{'<br><span class=warn>روت</span>' if r['is_rooted'] else ''}</td>"
                    f"<td>{fmt_bytes(r['volume_bytes'])} / "
                    f"{fmt_ts(r['expires_at'])}</td>"
                    f"<td>{self.trial_flags_html(r)}</td>"
                    f"<td>{fmt_ts(r['created_at'])}</td>"
                    f"<td>{actions}</td></tr>")
            device_rows = "".join(
                f"<tr><td dir=ltr>{esc(d['device_hash'])}</td>"
                f"<td>{esc(d['model'] or '—')}</td><td>{d['attempts']}</td>"
                f"<td class=bad>{d['rejected']}</td>"
                f"<td>{d['customers']}</td><td>{fmt_ts(d['last_at'])}</td>"
                f"<td><form method=post action=/trials/block>"
                f"<input type=hidden name=_csrf value={operator['csrf']}>"
                f"<input type=hidden name=ledger_id "
                f"value={d['last_ledger_id']}>"
                "<button class=ghost>مسدودکردن گوشی</button></form></td></tr>"
                for d in abuse["devices"])
            account_rows = "".join(
                f"<tr><td><a href='/customers/{a['customer_id']}' dir=ltr>"
                f"{esc(a['username'])}</a></td><td>{a['attempts']}</td>"
                f"<td class=bad>{a['rejected']}</td><td>{a['devices']}</td>"
                f"<td>{fmt_ts(a['last_at'])}</td></tr>"
                for a in abuse["accounts"])
            exception_rows = ""
            for e in abuse["exceptions"]:
                revoke = ""
                if e["status"] == "active":
                    revoke = (
                        f"<form method=post "
                        f"action=/trials/exception/{e['id']}/revoke>"
                        f"<input type=hidden name=_csrf "
                        f"value={operator['csrf']}>"
                        "<button class=ghost>لغو</button></form>")
                exception_rows += (
                    f"<tr><td>{e['id']}</td>"
                    f"<td><a href='/customers/{e['customer_id']}' dir=ltr>"
                    f"{esc(e['username'])}</a></td>"
                    f"<td>{esc(e['status'])} — مصرف {e['used_count']}/"
                    f"{e['max_uses']}</td><td>{esc(e['reason'])}</td>"
                    f"<td>{esc(e['operator'])}</td>"
                    f"<td dir=ltr>{esc(e['device_hash'] or 'هر گوشی')}</td>"
                    f"<td>{fmt_ts(e['expires_at'])}</td><td>{revoke}</td></tr>")
            block_rows = ""
            for bl in abuse["blocks"]:
                unblock = ""
                if bl["active"]:
                    unblock = (
                        f"<form method=post "
                        f"action=/trials/block/{bl['id']}/unblock>"
                        f"<input type=hidden name=_csrf "
                        f"value={operator['csrf']}>"
                        "<button class=ghost>برداشتن مسدودی</button></form>")
                block_rows += (
                    f"<tr><td>{bl['id']}</td>"
                    f"<td dir=ltr>{esc(bl['device_hash'])}</td>"
                    f"<td>{'فعال' if bl['active'] else 'برداشته‌شده'}</td>"
                    f"<td>{esc(bl['reason'])}</td>"
                    f"<td>{esc(bl['operator'])}</td>"
                    f"<td>{fmt_ts(bl['created_at'])}</td>"
                    f"<td>{unblock}</td></tr>")
            status_options = "".join(
                f"<option value={k}{' selected' if status == k else ''}>"
                f"{esc(v)}</option>" for k, v in TRIAL_STATUS_FA.items())
            body = f"""<div class=card><h2>🎁 تست رایگان و سوءاستفاده</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>قانون: <b>یک تست برای هر گوشی برای همیشه</b> —
            نه هر جیمیل. جیمیل تازه روی همان گوشی خودکار رد می‌شود و
            تلاشش همین‌جا در دفتر می‌ماند. مقدار فعلی تست:
            <b>{offer['volume_gb']:g} گیگ / {offer['duration_days']:g} روز
            / سقف روزانه {offer['daily_cap_gb']:g} گیگ / سرویس
            #{offer['service_id'] or '—'}</b> — تغییرش در
            <a href="/settings">تنظیمات فروش</a> است و فقط روی تست‌های
            تازه اثر دارد. شناسه گوشی‌ها فقط به‌صورت هش نگه داشته می‌شود.</p>
            <div class=grid>
            <div class=card><div class=big>{stats['active']}</div>تست فعال</div>
            <div class=card><div class=big>{stats['granted']}</div>کل تست داده‌شده</div>
            <div class=card><div class=big>{stats['converted']}
            ({stats['conversion_percent']}٪)</div>بعد از تست خرید کردند</div>
            <div class=card><div class=big>{stats['ended']}</div>تست تمام‌شده</div>
            <div class=card><div class=big>{stats['rejected']}</div>تلاش ردشده</div>
            <div class=card><div class=big>{stats['flagged']}</div>رکورد پرچم‌دار</div>
            <div class=card><div class=big>{stats['exceptions_active']}</div>
            استثنای فعال (مصرف‌شده: {stats['exceptions_used']})</div>
            <div class=card><div class=big>{stats['device_blocks']}</div>گوشی مسدود</div>
            </div></div>
            <div class=card><h3>🚩 پرچم‌های سوءاستفاده
            (آستانه: {abuse['threshold']} تلاش ردشده/حساب)</h3>
            <h3>گوشی‌های مشکوک</h3><div class=scroll><table>
            <tr><th>هش گوشی</th><th>مدل</th><th>تلاش</th><th>ردشده</th>
            <th>حساب</th><th>آخرین</th><th></th></tr>{device_rows}</table></div>
            {'<p class=muted>گوشی مشکوکی نیست ✓</p>' if not device_rows else ''}
            <h3>حساب‌های مشکوک</h3><div class=scroll><table>
            <tr><th>مشتری</th><th>تلاش</th><th>ردشده</th><th>گوشی</th>
            <th>آخرین</th></tr>{account_rows}</table></div>
            {'<p class=muted>حساب مشکوکی نیست ✓</p>' if not account_rows else ''}
            </div>
            <div class=card><h3>استثنای اپراتور (تنها راه تست دوم)</h3>
            <p class=muted>استثنا با دلیل در دفتر ثبت می‌شود و با اولین
            تست موفق مصرف می‌شود. اگر از ردیف دفتر آمده‌ای، به همان گوشی
            بسته شده است.</p>
            <form method=post action=/trials/exception>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=device_ledger_id value="{esc(pre_ledger)}">
            <label>مشتری</label><select name=customer_id>{cust_options}</select>
            <label>دلیل استثنا</label><input name=reason
              placeholder="مثلاً گوشی مشتری عوض شده و تست قبلی سوخته">
            <label>تعداد دفعات (معمولاً ۱)</label>
            <input name=max_uses type=number value=1 min=1 max=100>
            <label>اعتبار (روز؛ خالی = تنظیمات)</label>
            <input name=valid_days type=number min=0>
            <button>ثبت استثنا</button></form>
            <div class=scroll><table><tr><th>#</th><th>مشتری</th>
            <th>وضعیت/مصرف</th><th>دلیل</th><th>اپراتور</th><th>گوشی</th>
            <th>انقضا</th><th></th></tr>{exception_rows}</table></div>
            {'<p class=muted>استثنایی ثبت نشده.</p>' if not exception_rows else ''}
            </div>
            <div class=card><h3>گوشی‌های مسدود برای تست</h3>
            <div class=scroll><table><tr><th>#</th><th>هش گوشی</th>
            <th>وضعیت</th><th>دلیل</th><th>اپراتور</th><th>زمان</th><th></th>
            </tr>{block_rows}</table></div>
            {'<p class=muted>گوشی مسدودی نیست.</p>' if not block_rows else ''}
            </div>
            <div class=card><h3>دفتر تست (همه تلاش‌ها)</h3>
            <form method=get action=/trials>
            <label>جستجو (یوزرنیم/جیمیل/مدل/دلیل)</label>
            <input name=q value="{esc(q)}">
            <label>وضعیت</label><select name=status>
            <option value="">همه</option>{status_options}</select>
            <label><input type=checkbox name=flagged value=1
            {' checked' if flagged else ''}>فقط پرچم‌دارها</label>
            <button class=ghost>فیلتر</button></form>
            <div class=scroll><table><tr><th>#</th><th>مشتری</th>
            <th>نتیجه</th><th>گوشی</th><th>گواهی دستگاه</th>
            <th>حجم/انقضا</th><th>پرچم‌ها</th><th>زمان</th><th>اقدام</th></tr>
            {trs}</table></div>
            {'<p class=muted>هنوز تلاش تستی ثبت نشده.</p>' if not rows else ''}
            </div>"""
            self.page("تست رایگان و سوءاستفاده", body, operator, "/trials")

        def api_trials(self):
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            rows = app.shop.trial_ledger_rows(
                status=(query.get("status") or [""])[0],
                flagged=(query.get("flagged") or [""])[0] == "1",
                query=(query.get("q") or [""])[0])
            self.send_json(200, {
                "offer": app.shop.trial_offer(),
                "stats": app.shop.trial_stats(),
                "abuse": app.shop.trial_abuse_summary(),
                "ledger": [app.shop._trial_public(r, operator=True)
                           for r in rows]})

        def trial_exception_submit(self, operator, form, path):
            result = app.shop.grant_trial_exception(
                int(form.get("customer_id") or 0), operator["username"],
                form.get("reason", ""),
                device_ledger_id=form.get("device_ledger_id") or None,
                valid_days=form.get("valid_days"),
                max_uses=form.get("max_uses") or 1)
            if path.startswith("/api/"):
                return self.send_json(200, {"ok": True, **result})
            return self.trials_page(
                operator,
                f"استثنا برای {result['username']} ثبت شد ✓ مشتری حالا "
                "می‌تواند یک‌بار دیگر تست بگیرد.")

        def customer_trial_card(self, operator, cust):
            rows = app.shop.trial_ledger_rows(customer_id=cust["id"],
                                              limit=50)
            trs = "".join(
                f"<tr><td>{r['id']}</td>"
                f"<td>{status_badge(r['status'], TRIAL_STATUS_FA)}</td>"
                f"<td>{esc(r['model'] or '—')} ({esc(r['channel'])})</td>"
                f"<td dir=ltr>{esc(r['reason'])}</td>"
                f"<td>{self.trial_flags_html(r)}</td>"
                f"<td>{fmt_ts(r['created_at'])}</td></tr>" for r in rows)
            return f"""<div class=card><h3>🎁 تست رایگان مشتری</h3>
            <div class=scroll><table><tr><th>#</th><th>نتیجه</th><th>گوشی</th>
            <th>دلیل</th><th>پرچم‌ها</th><th>زمان</th></tr>{trs}</table></div>
            {'<p class=muted>این مشتری تلاش تستی نداشته.</p>' if not rows else ''}
            <form method=post action=/trials/exception>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=customer_id value={cust['id']}>
            <label>استثنای تست دوم (با دلیل، در دفتر ثبت می‌شود)</label>
            <input name=reason placeholder="دلیل استثنا">
            <button class=ghost>ثبت استثنا برای این مشتری</button></form>
            <p class=muted><a href="/trials">دفتر تست و پرچم‌های
            سوءاستفاده ←</a></p></div>"""

        def wallet_adjust_submit(self, operator, form, path):
            customer_id = int(path.split("/")[-2])
            api = path.startswith("/api/")
            try:
                result = app.shop.adjust_wallet(
                    customer_id, int(float(str(form.get("amount_toman") or 0)
                                           .replace(",", "")
                                           .replace("٬", ""))),
                    form.get("reason", ""), operator["username"])
            except (ShopError, ValueError) as e:
                if api:
                    raise ShopError(str(e))
                return self.customer_detail_page(operator, customer_id,
                                                 message=str(e))
            if api:
                return self.send_json(200, {"ok": True, **result})
            return self.customer_detail_page(
                operator, customer_id, "موجودی کیف پول اصلاح و در دفتر "
                "ثبت شد ✓")

        # ------------------------------------------- section 5: operator
        def _reseller_form_fields(self, operator, info=None):
            s = app.store.get_settings()
            caps = info["caps"] if info else {}
            selected = set(info["plan_ids"]) if info else set()
            plan_checks = ""
            for plan in app.shop.plans():
                plan_checks += (
                    f"<label><input type=checkbox name=plan_{plan['id']} "
                    f"value=1{' checked' if plan['id'] in selected else ''}>"
                    f"{esc(plan['name'])} — {plan['volume_gb']:g} گیگ / "
                    f"{esc(plan['duration_days'])} روز / "
                    f"{fmt_toman(plan['price_toman'])} تومان / سرویس "
                    f"{esc(plan.get('service_name') or plan['service_id'])}"
                    f"{'' if plan['active'] else ' (مخفی)'}</label>")
            if not plan_checks:
                plan_checks = ('<p class=warn>هنوز پلنی نیست؛ اول در '
                               '<a href="/plans">پلن‌ها</a> پلن بساز.</p>')
            status = info["status"] if info else "active"
            discount = ""
            if info:
                raw = app.shop.reseller_for(info["customer_id"])
                discount = "" if raw["discount_percent"] is None \
                    else raw["discount_percent"]
            return f"""
            <label>پلن‌های واگذارشده (نماینده فقط همین‌ها را می‌فروشد؛
            اینباند دست نماینده نیست، ترکیب سرویس دست توست)</label>
            {plan_checks}
            <label>وضعیت</label><select name=status
            onchange="if(this.value=='disabled_full'&&!confirm('غیرفعال کامل یعنی مشتری‌های این نماینده هم همین حالا قطع می‌شوند. مطمئنی؟'))this.selectedIndex=0">
            <option value=active{' selected' if status == 'active' else ''}>فعال</option>
            <option value=restricted{' selected' if status == 'restricted' else ''}>محدود (فروش تازه بسته، مشتری‌های موجود قطع نمی‌شوند)</option>
            <option value=disabled{' selected' if status == 'disabled' else ''}>غیرفعال (مشتری‌های موجود قطع نمی‌شوند)</option>
            <option value=disabled_full{' selected' if status == 'disabled_full' else ''}>غیرفعال کامل (مشتری‌ها هم قطع می‌شوند)</option></select>
            <label>سقف مشتری (۰ = پیش‌فرض تنظیمات: {esc(s['reseller_default_max_customers'])}؛ ۰ در تنظیمات = بدون سقف)</label>
            <input name=max_customers type=number min=0 value={esc(caps.get('max_customers', 0) if info else 0)}>
            <label>حداقل حجم پلن مجاز (گیگ، ۰ = پیش‌فرض)</label>
            <input name=min_volume_gb type=number step=any min=0 value={esc(caps.get('min_volume_gb', 0) if info else 0)}>
            <label>حداکثر حجم پلن مجاز (گیگ، ۰ = پیش‌فرض)</label>
            <input name=max_volume_gb type=number step=any min=0 value={esc(caps.get('max_volume_gb', 0) if info else 0)}>
            <label>حداقل مدت پلن مجاز (روز، ۰ = پیش‌فرض)</label>
            <input name=min_duration_days type=number min=0 value={esc(caps.get('min_duration_days', 0) if info else 0)}>
            <label>حداکثر مدت پلن مجاز (روز، ۰ = پیش‌فرض)</label>
            <input name=max_duration_days type=number min=0 value={esc(caps.get('max_duration_days', 0) if info else 0)}>
            <label>تخفیف خرید نماینده (٪، جدا از وفاداری؛ خالی = پیش‌فرض تنظیمات {esc(s['reseller_default_discount_percent'])}٪)</label>
            <input name=discount_percent type=number step=any min=0 max=100 value="{esc(discount)}">
            <label>حداکثر خرید گروهی در یک فاکتور (۰ = پیش‌فرض {esc(s['reseller_group_buy_max'])})</label>
            <input name=max_bulk_per_order type=number min=0 value={esc(caps.get('max_bulk_per_order', 0) if info else 0)}>
            <label>یادداشت</label>
            <input name=note value="{esc(info['note'] if info else '')}">"""

        def resellers_page(self, operator, message="", error=""):
            stats = app.shop.reseller_stats()
            rows = ""
            for info in app.shop.resellers_list():
                caps = info["caps"]
                cap_text = (f"{info['customer_count']} / "
                            f"{caps['max_customers'] or '∞'}")
                rows += (
                    f"<tr><td><a href='/resellers/{info['customer_id']}' "
                    f"dir=ltr>{esc(info['username'])}</a><br>"
                    f"<span class=muted dir=ltr>{esc(info['email'])}</span></td>"
                    f"<td>{status_badge(info['status'], RESELLER_STATUS_FA)}</td>"
                    f"<td>{esc(', '.join(p['name'] for p in info['allowed_plans']) or '—')}</td>"
                    f"<td>{cap_text}</td>"
                    f"<td>{fmt_toman(info['wallet']['balance_toman'])}</td>"
                    f"<td>{info['wallet']['loyalty']['percent']:g}٪"
                    f" + {caps['discount_percent']:g}٪</td>"
                    f"<td>{fmt_toman(info['totals']['paid_toman'])}</td></tr>")
            body = f"""<div class=card><h2>نماینده‌ها</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>نماینده همان حساب مشتری است + نقش نمایندگی؛
            ورود و کیف پول خودش را دارد و فقط <b>پلن‌های واگذارشده</b>
            را می‌فروشد (اینباند دست نماینده نیست). محدودکردن نماینده
            فروش تازه را می‌بندد و <b>مشتری‌های موجودش را قطع نمی‌کند</b>.
            قیمت خرید نماینده = قیمت پلن − وفاداری − تخفیف نماینده.</p>
            <div class=grid>
            <div class=card><div class=big>{stats['active']}</div>نماینده فعال</div>
            <div class=card><div class=big>{stats['restricted']}</div>نماینده محدود</div>
            <div class=card><div class=big>{stats['linked_customers']}</div>مشتری لینک‌شده و گروهی</div>
            <div class=card><div class=big>{stats['bulk_accounts']}</div>حساب گروهی ساخته‌شده</div>
            <div class=card><div class=big>{fmt_toman(stats['paid_toman'])}</div>فروش نماینده‌ها (تومان)</div>
            </div>
            <div class=scroll><table><tr><th>نماینده</th><th>وضعیت</th>
            <th>پلن‌های واگذارشده</th><th>مشتری / سقف</th>
            <th>موجودی (تومان)</th><th>وفاداری + تخفیف</th>
            <th>فروش (تومان)</th></tr>{rows}</table></div>
            {'<p class=muted>هنوز نماینده‌ای نیست؛ از فرم زیر بساز.</p>' if not rows else ''}
            </div>
            <div class=card><h3>نماینده تازه</h3>
            <form method=post action=/resellers>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>یوزرنیم یا جیمیل مشتری موجود</label>
            <input name=customer dir=ltr placeholder="username یا email@gmail.com">
            <p class=muted>یا حساب تازه برایش بساز (رمز را خودش بعداً عوض می‌کند):</p>
            <label>جیمیل حساب تازه</label><input name=email dir=ltr>
            <label>رمز حساب تازه</label><input name=password type=password>
            {self._reseller_form_fields(operator)}
            <button>ساخت نماینده</button></form></div>"""
            self.page("نماینده‌ها", body, operator, "/resellers")

        def reseller_detail_page(self, operator, customer_id,
                                 message="", error=""):
            info = app.shop.reseller_info(customer_id, operator=True)
            if not info:
                return self.send_json(404, {"error": "reseller not found"})
            caps = info["caps"]
            linked_rows = ""
            for row in info["linked_customers"]:
                linked_rows += (
                    f"<tr><td><a href='/customers/{row['customer_id']}' "
                    f"dir=ltr>{esc(row['username'])}</a></td>"
                    f"<td>{'گروهی' if row['source'] == 'bulk' else 'لینک‌شده'}"
                    f"{' (در انتظار تأیید)' if row['status'] == 'pending' else ''}</td>"
                    f"<td>{status_badge(row['subscription_state'], SUB_STATE_FA)}</td>"
                    f"<td>{fmt_bytes(row['used_bytes'])} از "
                    f"{fmt_bytes(row['volume_bytes'])}</td>"
                    f"<td>{fmt_ts(row['expires_at'])}</td>"
                    f"<td><form method=post "
                    f"action=/resellers/{customer_id}/unlink>"
                    f"<input type=hidden name=_csrf value={operator['csrf']}>"
                    f"<input type=hidden name=customer_id "
                    f"value={row['customer_id']}>"
                    f"<button class=ghost>قطع لینک</button></form></td></tr>")
            order_rows = "".join(
                f"<tr><td><a href='/orders/{o['id']}' dir=ltr>"
                f"{esc(o['code'])}</a></td>"
                f"<td>{esc(ORDER_KIND_FA.get(o['kind'], o['kind']))}"
                f"{' ×' + str(o['bulk_count']) if o.get('bulk_count') else ''}</td>"
                f"<td>{fmt_toman(o['amount_toman'] + o['wallet_used_toman'])}</td>"
                f"<td>{status_badge(o['status'], ORDER_STATUS_FA)}</td>"
                f"<td>{esc(ACTIVATION_FA.get(o['activation_state'], o['activation_state']))}</td>"
                f"<td>{fmt_ts(o['created_at'])}</td></tr>"
                for o in info["orders"])
            status_forms = ""
            for value, label in (("active", "فعال‌کردن"),
                                 ("restricted", "محدودکردن (فروش تازه بسته، مشتری‌ها می‌مانند)"),
                                 ("disabled", "غیرفعال‌کردن نقش"),
                                 ("disabled_full",
                                  "غیرفعال کامل (مشتری‌ها هم قطع می‌شوند)")):
                if info["status"] != value:
                    confirm = (" onsubmit=\"return confirm('غیرفعال "
                               "کامل یعنی مشتری‌های این نماینده هم "
                               "همین حالا قطع می‌شوند. مطمئنی؟')\""
                               if value == "disabled_full" else "")
                    status_forms += (
                        f"<form method=post{confirm} "
                        f"action=/resellers/{customer_id}/status>"
                        f"<input type=hidden name=_csrf "
                        f"value={operator['csrf']}>"
                        f"<input type=hidden name=status value={value}>"
                        f"<button class=ghost>{label}</button></form>")
            body = f"""<div class=card><h2>نماینده
            <span dir=ltr>{esc(info['username'])}</span></h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <table>
            <tr><td>جیمیل</td><td dir=ltr>{esc(info['email'])}</td></tr>
            <tr><td>وضعیت</td><td>{status_badge(info['status'], RESELLER_STATUS_FA)}</td></tr>
            <tr><td>موجودی کیف پول</td><td class=price>
            {fmt_toman(info['wallet']['balance_toman'])} تومان</td></tr>
            <tr><td>وفاداری / تخفیف نماینده</td><td>
            {info['wallet']['loyalty']['percent']:g}٪ /
            {caps['discount_percent']:g}٪</td></tr>
            <tr><td>مشتری / سقف</td><td>{info['customer_count']} /
            {caps['max_customers'] or 'بدون سقف'}</td></tr>
            <tr><td>بازه حجم / مدت مجاز</td><td>
            {caps['min_volume_gb']:g} تا {caps['max_volume_gb']:g} گیگ /
            {caps['min_duration_days']} تا {caps['max_duration_days']} روز
            <span class=muted>(۰ = بدون حد)</span></td></tr>
            <tr><td>فروش تأییدشده</td><td>
            {fmt_toman(info['totals']['paid_toman'])} تومان در
            {info['totals']['approved_orders']} فاکتور</td></tr></table>
            {status_forms}
            <p><a class="btn ghost" href="/customers/{customer_id}">
            کارت مشتری و کیف پول</a></p></div>
            <div class=card><h3>مشتری‌های نماینده</h3>
            <div class=scroll><table><tr><th>مشتری</th><th>نوع</th>
            <th>اشتراک</th><th>مصرف</th><th>انقضا</th><th></th></tr>
            {linked_rows}</table></div>
            {'<p class=muted>مشتری‌ای ندارد.</p>' if not linked_rows else ''}
            <form method=post action=/resellers/{customer_id}/link>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>لینک مشتری موجود (یوزرنیم یا جیمیل)</label>
            <input name=customer dir=ltr>
            <button class=ghost>لینک‌کردن</button></form></div>
            <div class=card><h3>فاکتورهای نماینده</h3>
            <div class=scroll><table><tr><th>کد</th><th>نوع</th>
            <th>پرداخت‌شده</th><th>وضعیت</th><th>فعال‌سازی</th><th>زمان</th>
            </tr>{order_rows}</table></div></div>
            <div class=card><h3>ویرایش سقف و پلن‌های واگذارشده</h3>
            <form method=post action=/resellers>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=customer_id value={customer_id}>
            {self._reseller_form_fields(operator, info)}
            <button>ذخیره نماینده</button></form></div>"""
            self.page("جزئیات نماینده", body, operator, "/resellers")

        def _reseller_form_data(self, form):
            data = dict(form)
            if "plan_ids" not in data:
                data["plan_ids"] = [
                    int(k.split("_", 1)[1]) for k in form
                    if k.startswith("plan_") and k.split("_", 1)[1].isdigit()
                    and form[k] in ("1", "true", True)]
            return data

        def reseller_submit(self, operator, form, path):
            api = path.startswith("/api/")
            try:
                info = app.shop.save_reseller(
                    self._reseller_form_data(form),
                    operator=operator["username"])
            except ShopError as e:
                if api:
                    raise
                return self.resellers_page(operator, error=str(e))
            if api:
                return self.send_json(200, {
                    "ok": True, "reseller": self.public_reseller(info)})
            return self.reseller_detail_page(
                operator, info["customer_id"], "نماینده ذخیره شد ✓")

        def public_reseller(self, info, include_orders=True):
            result = {k: info[k] for k in (
                "customer_id", "username", "email", "status", "note",
                "caps", "plan_ids", "allowed_plans", "customer_count",
                "wallet", "linked_customers", "bulk_accounts", "totals",
                "created_at", "updated_at")}
            if include_orders:
                result["orders"] = [self.public_order(o, operator=True)
                                    for o in info["orders"]]
            return result

        def customer_reseller_card(self, operator, cust):
            info = app.shop.reseller_info(cust["id"], operator=True)
            link = app.shop.reseller_link_of_customer(cust["id"])
            parts = ""
            if info:
                parts += (
                    f"<p>این مشتری <b>نماینده</b> است: "
                    f"{status_badge(info['status'], RESELLER_STATUS_FA)} — "
                    f"{info['customer_count']} مشتری، فروش "
                    f"{fmt_toman(info['totals']['paid_toman'])} تومان. "
                    f"<a href='/resellers/{cust['id']}'>صفحه نماینده</a></p>")
            if link:
                parts += (
                    f"<p>به نماینده <b dir=ltr>"
                    f"{esc(link['reseller_username'])}</b> لینک است "
                    f"({'گروهی' if link['source'] == 'bulk' else 'لینک‌شده'}"
                    f"{'، در انتظار تأیید' if link['status'] == 'pending' else ''}).</p>")
            if not parts:
                parts = ('<p class=muted>نماینده نیست و به نماینده‌ای '
                         'لینک نیست. ساخت نماینده از صفحه '
                         '<a href="/resellers">نماینده‌ها</a>.</p>')
            return f"<div class=card><h3>نمایندگی</h3>{parts}</div>"

        # ------------------------------------------- section 5: reseller
        def reseller_page(self, customer, message="", error=""):
            info = app.shop.reseller_info(customer["id"])
            s = app.store.get_settings()
            if not info:
                body = f"""<div class=card><h2>بخش نماینده</h2>
                <p>حساب تو نماینده نیست. نماینده همان حساب مشتری است با
                نقش نمایندگی؛ اگر فروشنده‌ای با پشتیبانی تماس بگیر تا
                نقش و پلن‌های مجازت را فعال کند.</p>
                <p><a class="btn" href="/shop">دیدن پلن‌ها</a></p></div>"""
                return self.customer_page("بخش نماینده", body, customer)
            caps = info["caps"]
            restricted = ""
            if info["status"] == "restricted":
                restricted = ('<p class=bad>نمایندگی‌ات <b>محدود</b> شده: '
                              'فروش تازه بسته است، ولی مشتری‌های موجودت '
                              'قطع نشده‌اند و اشتراکشان کار می‌کند.</p>')
            elif info["status"] == "disabled_full":
                restricted = ('<p class=bad>نمایندگی‌ات <b>به‌طور کامل '
                              'غیرفعال</b> شده و مشتری‌هایت هم '
                              'قطع‌اند.</p>')
            elif info["status"] != "active":
                restricted = ('<p class=bad>نقش نمایندگی‌ات غیرفعال است؛ '
                              'مشتری‌های موجودت قطع نشده‌اند.</p>')
            plan_rows = ""
            bulk_options = ""
            for plan in info["allowed_plans"]:
                volume = "نامحدود" if not plan["volume_gb"] else \
                    f"{plan['volume_gb']:g} گیگ"
                plan_rows += (
                    f"<tr><td>{esc(plan['name'])}</td><td>{volume} / "
                    f"{esc(plan['duration_days'])} روز</td>"
                    f"<td>{fmt_toman(plan['list_price_toman'])}</td>"
                    f"<td class=price>"
                    f"{fmt_toman(plan['reseller_price_toman'])} تومان</td></tr>")
                if plan["kind"] == "subscription":
                    bulk_options += (
                        f"<option value={plan['id']}>{esc(plan['name'])} — "
                        f"هر حساب {fmt_toman(plan['reseller_price_toman'])}"
                        f" تومان</option>")
            pay_options = "".join(
                f"<option value={plan['id']}>{esc(plan['name'])} — "
                f"{fmt_toman(plan['reseller_price_toman'])} تومان</option>"
                for plan in info["allowed_plans"])
            bulk_rows = ""
            for account in info["bulk_accounts"]:
                bulk_rows += (
                    f"<tr><td dir=ltr>{esc(account['username'])}</td>"
                    f"<td dir=ltr>{esc(account['password'] or '••••••')}</td>"
                    f"<td>{status_badge(account['subscription_state'], SUB_STATE_FA)}</td>"
                    f"<td>{fmt_bytes(account['used_bytes'])} از "
                    f"{fmt_bytes(account['volume_bytes'])}</td>"
                    f"<td>{fmt_ts(account['expires_at'])}</td></tr>")
            linked_rows = ""
            for row in info["linked_customers"]:
                pay_form = ""
                if row["status"] == "active" and pay_options \
                        and info["status"] == "active":
                    pay_form = f"""
                    <form method=post action=/customer/reseller/pay>
                    <input type=hidden name=_csrf value={customer['csrf']}>
                    <input type=hidden name=customer_id
                      value={row['customer_id']}>
                    <select name=plan_id>{pay_options}</select>
                    <select name=kind>
                    <option value=renewal>تمدید</option>
                    <option value=purchase>خرید</option>
                    <option value=topup>افزودن حجم</option>
                    <option value=plan_change>تغییر پلن</option></select>
                    <button>پرداخت از موجودی من</button></form>"""
                linked_rows += (
                    f"<tr><td dir=ltr>{esc(row['username'])}</td>"
                    f"<td>{'گروهی' if row['source'] == 'bulk' else 'لینک‌شده'}"
                    f"{' (در انتظار تأیید مشتری)' if row['status'] == 'pending' else ''}</td>"
                    f"<td>{status_badge(row['subscription_state'], SUB_STATE_FA)}</td>"
                    f"<td>{fmt_bytes(row['used_bytes'])} از "
                    f"{fmt_bytes(row['volume_bytes'])}</td>"
                    f"<td>{fmt_ts(row['expires_at'])}</td>"
                    f"<td>{pay_form}"
                    f"<form method=post action=/customer/reseller/unlink>"
                    f"<input type=hidden name=_csrf value={customer['csrf']}>"
                    f"<input type=hidden name=customer_id "
                    f"value={row['customer_id']}>"
                    f"<button class=ghost>قطع لینک</button></form></td></tr>")
            order_rows = "".join(
                f"<tr><td><a href='/customer/order/{o['id']}' dir=ltr>"
                f"{esc(o['code'])}</a></td>"
                f"<td>{esc(ORDER_KIND_FA.get(o['kind'], o['kind']))}"
                f"{' ×' + str(o['bulk_count']) if o.get('bulk_count') else ''}</td>"
                f"<td>{fmt_toman(o['amount_toman'] + o['wallet_used_toman'])}</td>"
                f"<td>{status_badge(o['status'], ORDER_STATUS_FA)}</td>"
                f"<td>{esc(ACTIVATION_FA.get(o['activation_state'], o['activation_state']))}</td>"
                f"<td>{fmt_ts(o['created_at'])}</td></tr>"
                for o in info["orders"])
            body = f"""<div class=card><h2>بخش نماینده</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            {restricted}
            <table>
            <tr><td>وضعیت نمایندگی</td><td>
            {status_badge(info['status'], RESELLER_STATUS_FA)}</td></tr>
            <tr><td>موجودی کیف پول</td><td class=price>
            {fmt_toman(info['wallet']['balance_toman'])} تومان</td></tr>
            <tr><td>تخفیف تو</td><td>وفاداری
            {info['wallet']['loyalty']['percent']:g}٪ + تخفیف نماینده
            {caps['discount_percent']:g}٪</td></tr>
            <tr><td>مشتری / سقف</td><td>{info['customer_count']} /
            {caps['max_customers'] or 'بدون سقف'}</td></tr>
            <tr><td>فروش تو تا حالا</td><td>
            {fmt_toman(info['totals']['paid_toman'])} تومان</td></tr></table>
            <p><a class="btn" href="/customer/wallet">شارژ کیف پول</a></p>
            <h3>پلن‌های واگذارشده به تو و قیمت خریدت</h3>
            <div class=scroll><table><tr><th>پلن</th><th>حجم / مدت</th>
            <th>قیمت مشتری</th><th>قیمت خرید تو</th></tr>{plan_rows}</table></div>
            {'<p class=warn>هنوز پلنی به تو واگذار نشده؛ با فروشگاه تماس بگیر.</p>' if not plan_rows else ''}
            </div>
            <div class=card><h3>خرید گروهی (یک فاکتور)</h3>
            <p class=muted>بین {esc(s['reseller_bulk_min'])} تا
            {esc(caps['max_bulk_per_order'])} حساب از یک پلن در یک فاکتور،
            از موجودی‌ات. هر حساب یوزرنیم و رمز خودش را می‌گیرد و
            فهرستشان همین‌جا می‌ماند. قیمت فروش به مشتری نهایی دست خودت است.</p>
            <form method=post action=/customer/reseller/bulk>
            <input type=hidden name=_csrf value={customer['csrf']}>
            <label>پلن</label><select name=plan_id>{bulk_options}</select>
            <label>تعداد حساب</label>
            <input name=count type=number min={esc(s['reseller_bulk_min'])}
              max={esc(caps['max_bulk_per_order'])} value=1 required>
            {'<label>کد تخفیف (اختیاری)</label><input name=discount_code dir=ltr>' if s['reseller_allow_discount_codes'] else ''}
            <button>خرید گروهی از موجودی</button></form>
            <h3>حساب‌های گروهی من</h3>
            <div class=scroll><table><tr><th>یوزرنیم</th><th>رمز</th>
            <th>اشتراک</th><th>مصرف</th><th>انقضا</th></tr>{bulk_rows}</table></div>
            {'<p class=muted>هنوز حساب گروهی نداری.</p>' if not bulk_rows else ''}
            </div>
            <div class=card><h3>مشتری‌های من</h3>
            <p class=muted>مشتری لینک‌شده هویت و اپ خودش را نگه می‌دارد؛
            تو از موجودی‌ات برایش پرداخت/تمدید می‌کنی و او هر وقت خواست
            می‌تواند لینک را قطع کند.</p>
            <form method=post action=/customer/reseller/link>
            <input type=hidden name=_csrf value={customer['csrf']}>
            <label>یوزرنیم یا جیمیل مشتری موجود</label>
            <input name=customer dir=ltr required>
            <button>لینک‌کردن مشتری</button></form>
            <div class=scroll><table><tr><th>مشتری</th><th>نوع</th>
            <th>اشتراک</th><th>مصرف</th><th>انقضا</th><th>پرداخت</th></tr>
            {linked_rows}</table></div>
            {'<p class=muted>هنوز مشتری‌ای نداری.</p>' if not linked_rows else ''}
            </div>
            <div class=card><h3>فاکتورهای من</h3>
            <div class=scroll><table><tr><th>کد</th><th>نوع</th>
            <th>پرداخت‌شده</th><th>وضعیت</th><th>فعال‌سازی</th><th>زمان</th>
            </tr>{order_rows}</table></div></div>"""
            self.customer_page("بخش نماینده", body, customer)

        def reseller_account_card_html(self, customer):
            info = app.shop.reseller_info(customer["id"])
            link = app.shop.reseller_link_of_customer(customer["id"])
            parts = ""
            if info:
                parts += (
                    f"<p>تو <b>نماینده</b> هستی "
                    f"({esc(RESELLER_STATUS_FA.get(info['status'], info['status']))}) — "
                    f"{info['customer_count']} مشتری. "
                    f"<a class=\"btn\" href=\"/customer/reseller\">"
                    f"بخش نماینده: خرید گروهی و مشتری‌ها</a></p>")
            if link:
                if link["status"] == "pending":
                    parts += f"""<p>نماینده <b dir=ltr>
                    {esc(link['reseller_username'])}</b> می‌خواهد برایت
                    پرداخت/تمدید کند.</p>
                    <form method=post action=/customer/reseller/link-decide>
                    <input type=hidden name=_csrf value={customer['csrf']}>
                    <input type=hidden name=approve value=1>
                    <button>تأیید لینک</button></form>
                    <form method=post action=/customer/reseller/link-decide>
                    <input type=hidden name=_csrf value={customer['csrf']}>
                    <input type=hidden name=approve value=0>
                    <button class=ghost>رد لینک</button></form>"""
                else:
                    parts += f"""<p>به نماینده <b dir=ltr>
                    {esc(link['reseller_username'])}</b> لینک هستی؛ او
                    می‌تواند از موجودی خودش برایت پرداخت/تمدید کند.
                    هویت و حسابت مال خودت است.</p>
                    <form method=post action=/customer/reseller/unlink-self>
                    <input type=hidden name=_csrf value={customer['csrf']}>
                    <button class=ghost>قطع لینک نماینده</button></form>"""
            if not parts:
                return ""
            return f"<div class=card><h3>نمایندگی</h3>{parts}</div>"


        # ------------------------------------------- section 2: customer
        def public_plan(self, plan):
            s = app.store.get_settings()
            return {"id": plan["id"], "name": plan["name"],
                    "kind": plan["kind"], "volume_gb": plan["volume_gb"],
                    "duration_days": plan["duration_days"],
                    "daily_cap_gb": plan["daily_cap_gb"]
                    if s["plan_daily_cap_enabled"] else 0,
                    "device_limit": plan["device_limit"]
                    or s["default_device_limit"],
                    "price_toman": plan["price_toman"],
                    "description": plan.get("description") or ""}

        def public_order(self, order, operator=False):
            snap = json.loads(order["plan_snapshot_json"])
            result = {"id": order["id"], "code": order["code"],
                      "kind": order["kind"], "status": order["status"],
                      "amount_toman": order["amount_toman"],
                      "list_amount_toman": order.get("list_amount_toman"),
                      "loyalty_percent": order.get("loyalty_percent"),
                      "loyalty_discount_toman":
                          order.get("loyalty_discount_toman"),
                      "discount_code": order.get("discount_code_text") or "",
                      "code_discount_toman": order.get("code_discount_toman"),
                      "wallet_used_toman": order.get("wallet_used_toman"),
                      "wallet_released": bool(order.get("wallet_released")),
                      "charge_amount_toman": order.get("charge_amount_toman"),
                      "bonus_percent": order.get("bonus_percent"),
                      "bonus_toman": order.get("bonus_toman"),
                      "payer_customer_id": order.get("payer_customer_id"),
                      "reseller_customer_id":
                          order.get("reseller_customer_id"),
                      "bulk_count": order.get("bulk_count") or 0,
                      "reseller_discount_percent":
                          order.get("reseller_discount_percent") or 0,
                      "reseller_discount_toman":
                          order.get("reseller_discount_toman") or 0,
                      "refunded_toman": order.get("refunded_toman"),
                      "payment_method": order.get("payment_method"),
                      "source_channel": order.get("source_channel")
                      or "web",
                      "plan": {k: snap.get(k) for k in
                               ("plan_id", "name", "kind", "volume_gb",
                                "duration_days", "daily_cap_gb",
                                "device_limit")},
                      "renewal_mode": order["renewal_mode"],
                      "activation_state": order["activation_state"],
                      "reject_reason": order["reject_reason"],
                      "card_number": order["card_number"],
                      "card_holder": order["card_holder"],
                      "created_at": order["created_at"],
                      "expires_at": order["expires_at"],
                      "receipt_uploaded_at": order["receipt_uploaded_at"]}
            if order.get("bulk_count"):
                with app.store.conn() as c:
                    result["bulk_items"] = [dict(r) for r in c.execute(
                        "SELECT i.customer_id,i.subscription_id,i.status,"
                        "cu.username FROM reseller_order_items i"
                        " JOIN customers cu ON cu.id=i.customer_id"
                        " WHERE i.order_id=? ORDER BY i.id",
                        (order["id"],))]
            if operator:
                with app.store.conn() as c:
                    comm = c.execute(
                        "SELECT * FROM invite_commissions WHERE order_id=?",
                        (order["id"],)).fetchone()
                result["invite_commission"] = dict(comm) if comm else None
                result["customer_id"] = order["customer_id"]
                result["username"] = order.get("username")
                result["duplicate_of_order_id"] = \
                    order["duplicate_of_order_id"]
            return result

        def public_subscription(self, sub):
            if not sub:
                return None
            now = int(time.time())
            remaining_seconds = max((sub["expires_at"] or now) - now, 0) \
                if sub["expires_at"] else None
            return {"state": app.shop.subscription_state(sub, now),
                    "username": sub["main_username"],
                    "volume_bytes": sub["volume_bytes"],
                    "used_bytes": sub["used_bytes"],
                    "remaining_bytes": None if sub["volume_bytes"] is None
                    else max(sub["volume_bytes"] - sub["used_bytes"], 0),
                    "daily_cap_bytes": sub["daily_cap_bytes"],
                    "device_limit": sub["device_limit"],
                    "starts_at": sub["starts_at"],
                    "expires_at": sub["expires_at"],
                    "remaining_days": None if remaining_seconds is None
                    else remaining_seconds // 86400,
                    "remaining_hours": None if remaining_seconds is None
                    else (remaining_seconds % 86400) // 3600,
                    "online": bool(sub["online"]),
                    "is_trial": bool(sub.get("is_trial")),
                    "grace_until": sub["grace_until"],
                    "pending_plan": json.loads(sub["pending_plan_json"])["name"]
                    if sub["pending_plan_json"] else None}

        # ------------------------------------------- section 6: invite UI
        def invite_card_html(self, customer):
            info = app.shop.invite_info(customer["id"])
            if not info["enabled"]:
                return ""
            tier = info["tier"]
            totals = info["totals"]
            return f"""<div class=card><h3>🎁 دعوت و درآمد</h3>
            <p>لینک دعوتت را بفرست؛ از خرید اول و تمدید دعوت‌شده‌ها
            <b>{tier.get('effective_percent', tier['percent']):g}٪</b>
            کمیسیون می‌گیری
            ({'از اولین خریدار دعوت‌شده' if not totals['buyers'] else 'پله فعلی با ' + str(totals['buyers']) + ' خریدار'}).</p>
            <p>دعوت‌شده: <b>{totals['invitees']}</b> — خریدار:
            <b>{totals['buyers']}</b><br>
            در انتظار تسویه: <b>{fmt_toman(totals['pending_toman'])} تومان</b> —
            تسویه‌شده: <b>{fmt_toman(totals['settled_toman'])} تومان</b></p>
            <p><a class="btn" href="/customer/invite">لینک دعوت و درآمد من</a></p></div>"""

        def customer_invite_page(self, customer, message="", error=""):
            s = app.store.get_settings()
            info = app.shop.invite_info(customer["id"])
            host = self.headers.get("Host", "")
            scheme = "https" if isinstance(self.request, ssl.SSLSocket) \
                else "http"
            link = f"{scheme}://{host}{info['invite_link_path']}" \
                if host else info["invite_link_path"]
            tier, totals = info["tier"], info["totals"]
            tiers_rows = "".join(
                f"<tr><td>{t['buyers']}+ خریدار</td>"
                f"<td>{t['percent']:g}٪</td></tr>" for t in tier["tiers"])
            next_tier = (
                f"پله بعد: {tier['next_percent']:g}٪ با "
                f"{tier['to_next_buyers']} خریدار دیگر"
                if tier["next_percent"] is not None
                else "به بالاترین پله کمیسیون رسیده‌ای 🎉")
            invitee_rows = ""
            for i in info["invitees"]:
                who = esc(i["username"])
                if i.get("email"):
                    who += f"<br><span dir=ltr>{esc(i['email'])}</span>"
                invitee_rows += (
                    f"<tr><td dir=ltr>{who}</td>"
                    f"<td>{fmt_ts(i['joined_at'])}</td>"
                    f"<td>{'خرید کرد ✓' if i['bought'] else 'هنوز نخریده'}"
                    f"<br><span class=muted>{i['orders_count']} سفارش — "
                    f"{fmt_toman(i['paid_toman'])} تومان</span></td>"
                    f"<td>{fmt_toman(i['pending_toman'])}</td>"
                    f"<td>{fmt_toman(i['settled_toman'])}</td>"
                    f"<td>{fmt_toman(i['reversed_toman'])}</td></tr>")
            comm_rows = ""
            for cm in info["commissions"]:
                comm_rows += (
                    f"<tr><td dir=ltr>{esc(cm['invitee_username'])}</td>"
                    f"<td>{esc(INVITE_KIND_FA.get(cm['kind'], cm['kind']))}"
                    f"<br><span class=muted dir=ltr>"
                    f"{esc(cm['order_code'])}</span></td>"
                    f"<td>{fmt_toman(cm['base_amount_toman'])}</td>"
                    f"<td>{cm['percent']:g}٪</td>"
                    f"<td>{fmt_toman(cm['net_toman'])}"
                    + (f"<br><span class=bad>برگشتی: "
                       f"{fmt_toman(cm['reversed_toman'])}</span>"
                       if cm["reversed_toman"] else "")
                    + f"</td><td>{status_badge(cm['status'], INVITE_STATUS_FA)}"
                    f"<br><span class=muted>"
                    f"{'تسویه: ' + fmt_ts(cm['settled_at']) if cm['settled_at'] else 'موعد تسویه: ' + fmt_ts(cm['settlement_due_at'])}"
                    f"</span></td></tr>")
            rejected = sum(a["n"] for a in info["rejected_attempts"])
            inviter_html = ""
            if info["invited_by"]:
                inviter_html = (
                    f"<p class=muted>تو با دعوت "
                    f"<b dir=ltr>{esc(info['invited_by']['username'])}</b> "
                    "آمدی.</p>")
            regen = ""
            if s["invite_customer_can_regenerate"]:
                regen = f"""<form method=post
                  action=/customer/invite/regenerate>
                <input type=hidden name=_csrf value={customer['csrf']}>
                <button class=ghost>عوض‌کردن کد دعوت (کد قبلی باطل می‌شود)</button>
                </form>"""
            body = f"""<div class=card><h2>🎁 دعوت و درآمد</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            {inviter_html}
            {'<p class=warn>دعوت و درآمد در حال حاضر خاموش است.</p>' if not info['enabled'] else ''}
            {'<p class=warn>کد دعوت حسابت توسط فروشگاه غیرفعال شده است.</p>' if info['invite_disabled'] else ''}
            <p>لینک دعوت تو را برای دوستت بفرست؛ با ثبت‌نام و خریدش،
            از خرید اول{' و تمدیدهایش' if info['commission_on_renewal'] else ''}
            کمیسیون می‌گیری. کمیسیون اول «در انتظار» می‌ماند و بعد از
            {info['settlement_days']} روز به کیف پولت می‌آید
            {'(حداقل تسویه: ' + fmt_toman(info['min_payout_toman']) + ' تومان)' if info['min_payout_toman'] else '(بدون حداقل برداشت)'}
            و قابل خرج برای خرید و تمدید خودت است. دعوت از خودت
            (همان جیمیل یا همان گوشی) کمیسیون ندارد.</p>
            <label>لینک دعوت</label>
            <input dir=ltr readonly value="{esc(link)}"
              onclick="this.select()">
            <button type=button class=copybtn data-copy="{esc(link)}">کپی لینک دعوت</button>
            <label>کد دعوت</label>
            <input dir=ltr readonly value="{esc(info['invite_code'])}"
              onclick="this.select()">
            <button type=button class=copybtn data-copy="{esc(info['invite_code'])}">کپی کد دعوت</button>
            {regen}
            <div class=grid>
            <div class=card><div class=big>{totals['invitees']}</div>نفر با دعوتت آمدند</div>
            <div class=card><div class=big>{totals['buyers']}</div>نفر خرید کردند</div>
            <div class=card><div class=big>{tier.get('effective_percent', tier['percent']):g}٪</div>
            {'کمیسیون از اولین خریدار' if not totals['buyers'] else 'پله کمیسیون فعلی'}<br><span class=muted>{next_tier}</span></div>
            <div class=card><div class=big>{fmt_toman(totals['pending_toman'])}</div>
            تومان در انتظار تسویه</div>
            <div class=card><div class=big>{fmt_toman(totals['settled_toman'])}</div>
            تومان تسویه‌شده به کیف پول</div>
            <div class=card><div class=big>{fmt_toman(totals['earned_toman'])}</div>
            تومان کل درآمد دعوت</div>
            </div>
            {'<p class=warn>بدهی برگشت کمیسیون: ' + fmt_toman(totals['clawback_pending_toman']) + ' تومان از تسویه‌های بعدی کم می‌شود.</p>' if totals['clawback_pending_toman'] else ''}
            {'<p class=muted>' + str(rejected) + ' تلاش دعوت از خود/نامعتبر رد شده و کمیسیون نگرفته است.</p>' if rejected else ''}
            </div>
            <div class=card><h3>پله‌های کمیسیون</h3>
            <table><tr><th>خریدار</th><th>کمیسیون</th></tr>{tiers_rows}</table></div>
            <div class=card><h3>چه کسی آمد، چه کسی خرید</h3>
            <div class=scroll><table><tr><th>دعوت‌شده</th><th>آمدن</th>
            <th>خرید</th><th>در انتظار (تومان)</th>
            <th>تسویه‌شده (تومان)</th><th>برگشتی (تومان)</th></tr>
            {invitee_rows}</table></div>
            {'<p class=muted>هنوز کسی با دعوتت نیامده است.</p>' if not info['invitees'] else ''}
            </div>
            <div class=card><h3>کمیسیون‌های من</h3>
            <div class=scroll><table><tr><th>دعوت‌شده</th><th>نوع/سفارش</th>
            <th>مبنای کمیسیون</th><th>درصد</th><th>مبلغ (تومان)</th>
            <th>وضعیت</th></tr>{comm_rows}</table></div>
            {'<p class=muted>هنوز کمیسیونی ثبت نشده است.</p>' if not info['commissions'] else ''}
            </div>"""
            self.customer_page("دعوت و درآمد", body, customer)

        def invites_page(self, operator, message="", error=""):
            s = app.store.get_settings()
            stats = app.shop.invite_stats()
            top_rows = "".join(
                f"<tr><td><a href='/customers/{t['inviter_customer_id']}'"
                f" dir=ltr>{esc(t['username'])}</a></td>"
                f"<td>{t['buyers']}</td><td>{fmt_toman(t['net'])}</td></tr>"
                for t in stats["top_inviters"])
            comm_rows = ""
            for cm in stats["commissions"]:
                actions = ""
                if cm["status"] == "pending":
                    actions = (
                        f"<form method=post action=/invites/settle>"
                        f"<input type=hidden name=_csrf "
                        f"value={operator['csrf']}>"
                        f"<input type=hidden name=commission_id "
                        f"value={cm['id']}>"
                        f"<button class=ghost>تسویه همین حالا</button></form>")
                if cm["status"] in ("pending", "settled",
                                    "partially_reversed"):
                    actions += (
                        f"<form method=post "
                        f"action=/invites/commission/{cm['id']}/cancel>"
                        f"<input type=hidden name=_csrf "
                        f"value={operator['csrf']}>"
                        f"<input name=reason placeholder='دلیل لغو' "
                        f"style='width:110px;display:inline-block'>"
                        f"<button class=ghost>لغو/برگشت</button></form>")
                comm_rows += (
                    f"<tr><td>{cm['id']}</td>"
                    f"<td dir=ltr>{esc(cm['inviter_username'])} ← "
                    f"{esc(cm['invitee_username'])}</td>"
                    f"<td>{esc(INVITE_KIND_FA.get(cm['kind'], cm['kind']))}"
                    f"<br><a href='/orders/{cm['order_id']}' dir=ltr>"
                    f"{esc(cm['order_code'])}</a></td>"
                    f"<td>{fmt_toman(cm['base_amount_toman'])}</td>"
                    f"<td>{cm['percent']:g}٪</td>"
                    f"<td>{fmt_toman(cm['amount_toman'] - cm['reversed_toman'])}"
                    + (f"<br><span class=bad>برگشتی "
                       f"{fmt_toman(cm['reversed_toman'])}</span>"
                       if cm["reversed_toman"] else "")
                    + (f"<br><span class=warn>بدهی "
                       f"{fmt_toman(cm['clawback_pending_toman'])}</span>"
                       if cm["clawback_pending_toman"] else "")
                    + f"</td><td>{status_badge(cm['status'], INVITE_STATUS_FA)}"
                    f"<br><span class=muted>موعد: "
                    f"{fmt_ts(cm['settlement_due_at'])}</span></td>"
                    f"<td>{actions}</td></tr>")
            attempt_rows = "".join(
                f"<tr><td>{fmt_ts(a['created_at'])}</td>"
                f"<td dir=ltr>{esc(a.get('inviter_username') or '—')}</td>"
                f"<td dir=ltr>{esc(a['code_text'])}</td>"
                f"<td>{esc(a['result'])}</td>"
                f"<td>{esc(INVITE_REASON_FA.get(a['reason'], a['reason']))}"
                f"</td></tr>" for a in stats["attempts"])
            body = f"""<div class=card><h2>دعوت و درآمد</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>هر حساب لینک/کد دعوت دارد. کمیسیون پلکانی
            {'/'.join(format(t['percent'], 'g') + '٪' for t in sorted(s['invite_commission_tiers'], key=lambda x: x['buyers']))}
            روی خرید اول{' و تمدید' if s['invite_commission_on_renewal'] else ''}
            دعوت‌شده، پس از تأیید پرداخت «در انتظار» و بعد از
            {s['invite_settlement_days']} روز موجودی کیف پول می‌شود
            {'(حداقل تسویه ' + fmt_toman(s['invite_min_payout_toman']) + ' تومان)' if s['invite_min_payout_toman'] else '(بدون حداقل برداشت)'}.
            روی افزودن حجم و تغییر پلن کمیسیون
            {'هست' if s['invite_commission_on_topup'] or s['invite_commission_on_plan_change'] else 'نیست'}.
            دعوت از خود (همان دستگاه/جیمیل) و حلقه دعوت کمیسیون ندارد؛
            بازپرداخت، کمیسیون را برمی‌گرداند. همه‌اش در
            <a href="/settings">تنظیمات فروش</a> قابل تنظیم است.</p>
            <div class=grid>
            <div class=card><div class=big>{stats['invited_customers']}</div>مشتری دعوت‌شده</div>
            <div class=card><div class=big>{stats['buyers']}</div>خریدار دعوت‌شده</div>
            <div class=card><div class=big>{fmt_toman(stats['pending_toman'])}</div>تومان در انتظار تسویه</div>
            <div class=card><div class=big>{fmt_toman(stats['settled_toman'])}</div>تومان تسویه‌شده</div>
            <div class=card><div class=big>{fmt_toman(stats['reversed_toman'])}</div>تومان برگشتی</div>
            <div class=card><div class=big>{stats['rejected_attempts']}</div>تلاش دعوت ردشده (خود/حلقه/نامعتبر)</div>
            </div>
            <form method=post action=/invites/settle>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <button>تسویه کمیسیون‌های موعدرسیده همین حالا</button></form>
            </div>
            <div class=card><h3>بهترین دعوت‌کننده‌ها</h3>
            <div class=scroll><table><tr><th>دعوت‌کننده</th><th>خریدار</th>
            <th>درآمد خالص (تومان)</th></tr>{top_rows}</table></div>
            {'<p class=muted>هنوز کمیسیونی نیست.</p>' if not stats['top_inviters'] else ''}
            </div>
            <div class=card><h3>همه کمیسیون‌ها</h3>
            <div class=scroll><table><tr><th>#</th><th>دعوت‌کننده ← دعوت‌شده</th>
            <th>نوع/سفارش</th><th>مبنا</th><th>درصد</th><th>مبلغ خالص</th>
            <th>وضعیت</th><th></th></tr>{comm_rows}</table></div></div>
            <div class=card><h3>تلاش‌های دعوت (شفافیت دفاع)</h3>
            <div class=scroll><table><tr><th>زمان</th><th>دعوت‌کننده</th>
            <th>کد</th><th>نتیجه</th><th>دلیل</th></tr>
            {attempt_rows}</table></div></div>"""
            self.page("دعوت و درآمد", body, operator, "/invites")

        def customer_invite_card(self, operator, cust):
            info = app.shop.invite_info(cust["id"], operator=True)
            totals, tier = info["totals"], info["tier"]
            invitee_rows = "".join(
                f"<tr><td><a href='/customers/{i['id']}' dir=ltr>"
                f"{esc(i['username'])}</a></td>"
                f"<td>{'خرید کرد ✓' if i['bought'] else 'نخریده'}</td>"
                f"<td>{fmt_toman(i['pending_toman'])}</td>"
                f"<td>{fmt_toman(i['settled_toman'])}</td></tr>"
                for i in info["invitees"])
            inviter = info["invited_by"]
            return f"""<div class=card><h3>دعوت و درآمد</h3>
            <table>
            <tr><td>کد دعوت</td><td dir=ltr>{esc(info['invite_code'])}
            {'<span class=bad>(غیرفعال)</span>' if info['invite_disabled'] else ''}</td></tr>
            <tr><td>دعوت‌کننده این حساب</td><td>
            {('<a href=/customers/' + str(inviter['id']) + ' dir=ltr>' + esc(inviter['username']) + '</a>') if inviter else '—'}</td></tr>
            <tr><td>دعوت‌شده / خریدار</td><td>{totals['invitees']} / {totals['buyers']}
            — پله فعلی {tier['percent']:g}٪</td></tr>
            <tr><td>در انتظار / تسویه‌شده / برگشتی</td><td>
            {fmt_toman(totals['pending_toman'])} /
            {fmt_toman(totals['settled_toman'])} /
            {fmt_toman(totals['reversed_toman'])} تومان</td></tr>
            </table>
            <div class=scroll><table><tr><th>دعوت‌شده</th><th>خرید</th>
            <th>در انتظار</th><th>تسویه‌شده</th></tr>{invitee_rows}</table></div>
            <form method=post action=/customers/{cust['id']}/invite>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>ثبت/اصلاح دعوت‌کننده (شناسه مشتری؛ خالی = حذف)</label>
            <input name=inviter_id type=number
              value="{inviter['id'] if inviter else ''}">
            <button class=ghost>ثبت دعوت‌کننده</button></form>
            <form method=post action=/customers/{cust['id']}/invite-disable>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <input type=hidden name=disabled
              value="{'0' if info['invite_disabled'] else '1'}">
            <button class=ghost>{'فعال‌کردن کد دعوت' if info['invite_disabled'] else 'غیرفعال‌کردن کد دعوت'}</button></form>
            <form method=post action=/customers/{cust['id']}/invite-regenerate>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <button class=ghost>ساخت کد دعوت تازه</button></form>
            <p><a href="/invites">صفحه دعوت و درآمد</a></p></div>"""

        # --------------------------------- section 9: privacy (§3.11)
        def privacy_page(self, customer, message="", error=""):
            s = app.store.get_settings()
            balance = app.shop.wallet_info(
                customer["id"])["balance_toman"]
            body = f"""<div class=card><h2>🔐 حریم خصوصی و داده من</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <h3>خروجی داده من</h3>
            <p class=muted>سفارش‌ها، تراکنش‌های کیف پول، اشتراک، تست،
            کمیسیون دعوت و تیکت‌هایت در یک فایل JSON.</p>
            <p><a class=btn href="/customer/export">
            دانلود داده من</a></p>
            <h3>تغییر رمز حساب</h3>
            <form method=post action=/customer/change-password>
            <input type=hidden name=_csrf value={customer['csrf']}>
            <label>رمز فعلی</label>
            <input name=current_password type=password required>
            <label>رمز تازه</label>
            <input name=password type=password required>
            <button class=ghost>تغییر رمز</button></form>
            <h3>خروج از همه دستگاه‌ها</h3>
            <form method=post action=/customer/logout-all>
            <input type=hidden name=_csrf value={customer['csrf']}>
            <button class=ghost>خروج از همه نشست‌ها و اپ</button></form>
            <h3>حذف حساب</h3>
            <p class=warn>حذف حساب یعنی: اشتراکت همین حالا قطع
            می‌شود، از همه دستگاه‌ها و ربات خارج می‌شوی و حسابت
            ناشناس می‌شود. رکوردهای مالی (سفارش و تراکنش) به‌صورت
            ناشناس برای حسابداری می‌مانند. هش جیمیل و دستگاهت فقط
            برای جلوگیری از تست رایگان دوباره نگه داشته می‌شود؛
            یعنی با همان جیمیل یا گوشی تست تازه نمی‌گیری.
            {'موجودی کیف پولت ' + fmt_toman(balance) + ' تومان است؛ '
             'اول تکلیف پول را با پشتیبانی روشن کن.' if balance and
             s['account_deletion_block_if_wallet_balance'] else ''}</p>
            <form method=post action=/customer/delete-account>
            <input type=hidden name=_csrf value={customer['csrf']}>
            <label>رمز حسابت برای تأیید حذف</label>
            <input name=password type=password required>
            <label><input type=checkbox name=confirm value=1 required>
            می‌دانم حساب و اشتراکم حذف و قطع می‌شود</label>
            <button>حذف کامل حساب من</button></form></div>"""
            self.customer_page("حریم خصوصی", body, customer)

        def customer_privacy_post(self, path, form, customer):
            api = path.startswith("/api/")
            if path in ("/customer/export", "/api/customer/export"):
                data = app.shop.customer_data_export(customer["id"])
                app.store.audit(customer["username"],
                                "customer.data_export_self",
                                ip=self.client_ip())
                if api:
                    return self.send_json(200, {"ok": True,
                                                "export": data})
                return self.send_body(
                    200, json.dumps(data, ensure_ascii=False,
                                    indent=1).encode(),
                    "application/json; charset=utf-8",
                    {"Content-Disposition":
                     "attachment; filename=my-data-export.json"})
            if path in ("/customer/delete-account",
                        "/api/customer/delete-account"):
                if form.get("confirm") not in ("1", "true", True):
                    raise ShopError("تأیید حذف حساب لازم است.")
                result = app.shop.delete_customer_account(
                    customer["id"], password=form.get("password") or "")
                app.worker.drain_once()
                if api:
                    return self.send_json(200, {"ok": True, **result})
                return self.redirect(
                    "/shop", {"Set-Cookie": self.cookie_header(
                        "sales_customer", "", max_age=0)})
            if path in ("/customer/logout-all",
                        "/api/customer/logout-all"):
                with app.store.lock, app.store.conn() as c:
                    c.execute("DELETE FROM customer_sessions"
                              " WHERE customer_id=?", (customer["id"],))
                    c.execute(
                        "UPDATE app_sessions SET revoked_at=?,"
                        "revoked_reason='logout_all'"
                        " WHERE customer_id=? AND revoked_at IS NULL",
                        (int(time.time()), customer["id"]))
                app.store.audit(customer["username"],
                                "customer.logout_all",
                                ip=self.client_ip())
                if api:
                    return self.send_json(200, {"ok": True})
                return self.redirect(
                    "/customer/login",
                    {"Set-Cookie": self.cookie_header(
                        "sales_customer", "", max_age=0)})
            if path in ("/customer/change-password",
                        "/api/customer/change-password"):
                cust = app.shop.customer(customer["id"])
                if not check_password(
                        form.get("current_password") or "",
                        cust["password_hash"]):
                    raise ShopError("رمز فعلی درست نیست.", 401)
                s = app.store.get_settings()
                if len(form.get("password") or "") < int(
                        s["password_min_length"]):
                    raise ShopError(
                        f"رمز تازه حداقل {s['password_min_length']} "
                        "حرف باشد.")
                with app.store.lock, app.store.conn() as c:
                    c.execute("UPDATE customers SET password_hash=?"
                              " WHERE id=?",
                              (hash_password(form["password"]),
                               customer["id"]))
                    c.execute(
                        "UPDATE app_sessions SET revoked_at=?,"
                        "revoked_reason='password_changed'"
                        " WHERE customer_id=? AND revoked_at IS NULL",
                        (int(time.time()), customer["id"]))
                app.store.audit(customer["username"],
                                "customer.password_change",
                                ip=self.client_ip())
                if api:
                    return self.send_json(200, {"ok": True})
                return self.privacy_page(
                    customer, "رمز عوض شد و نشست‌های اپ باطل شدند ✓")
            return None


        def customer_get(self, path):
            customer = app.session_customer(self)
            if path == "/customer/logout":
                jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
                morsel = jar.get("sales_customer")
                if morsel:
                    with app.store.lock, app.store.conn() as c:
                        c.execute("DELETE FROM customer_sessions"
                                  " WHERE token_hash=?",
                                  (hashlib.sha256(
                                      morsel.value.encode()).hexdigest(),))
                return self.redirect(
                    "/shop", {"Set-Cookie": self.cookie_header(
                        "sales_customer", "", max_age=0)})
            if path == "/shop":
                return self.shop_page(customer)
            if path == "/register":
                query = urllib.parse.parse_qs(
                    urllib.parse.urlparse(self.path).query)
                invite = (query.get("invite") or query.get("ref")
                          or [""])[0]
                return self.register_page(customer, invite_code=invite)
            if path == "/customer/login":
                return self.customer_login_page(customer)
            if path == "/customer/forgot":
                return self.forgot_page(customer)
            if customer is None:
                return self.redirect("/customer/login")
            if path == "/customer/account":
                return self.account_page(customer)
            if path == "/customer/wallet":
                return self.customer_wallet_page(customer)
            if path == "/customer/trial":
                return self.trial_page(customer)
            if path == "/customer/reseller":
                return self.reseller_page(customer)
            if path == "/customer/invite":
                return self.customer_invite_page(customer)
            if path == "/customer/privacy":
                return self.privacy_page(customer)
            if path == "/customer/export":
                return self.customer_privacy_post(path, {}, customer)
            order_id = int(path.rsplit("/", 1)[1])
            return self.customer_order_page(customer, order_id)

        def shop_page(self, customer, message="", error=""):
            s = app.store.get_settings()
            sub = app.shop.current_subscription(customer["id"]) \
                if customer else None
            state = app.shop.subscription_state(sub)
            wallet = app.shop.wallet_info(customer["id"]) if customer else None
            cards = ""
            for p in app.shop.plans(active_only=True):
                pub = self.public_plan(p)
                volume = "نامحدود" if not pub["volume_gb"] else \
                    f"{pub['volume_gb']:g} گیگ"
                duration = f"{pub['duration_days']} روز" \
                    if p["kind"] == "subscription" else "فوری، بدون تغییر انقضا"
                daily = f"<br>سقف روزانه: {pub['daily_cap_gb']:g} گیگ" \
                    if pub["daily_cap_gb"] else ""
                action = ""
                price_html = (f"<div class=price>{fmt_toman(p['price_toman'])}"
                              f" {esc(s['currency_label'])}</div>")
                if customer:
                    kinds = []
                    if p["kind"] == "topup":
                        kinds = [] if (sub and sub.get("is_trial")) \
                            else [("topup", "افزودن حجم")]
                    elif state in ("active", "grace", "daily_capped"):
                        if sub and sub.get("is_trial"):
                            kinds = [("renewal",
                                      "خرید این پلن (تبدیل تست)")]
                        else:
                            kinds = [("renewal", "تمدید با این پلن"),
                                     ("plan_change", "تغییر پلن به این")]
                    elif state != "pending_activation":
                        kinds = [("purchase", "خرید")]
                    # transparent estimate for the first offered kind:
                    # list - loyalty - wallet(auto) = payable before code
                    if kinds:
                        cust_row = app.shop.customer(customer["id"])
                        est = app.shop._price_order(
                            s, cust_row, kinds[0][0], p["price_toman"], None)
                        auto_wallet = min(wallet["balance_toman"],
                                          est["remainder_toman"]) \
                            if (s["pay_wallet"] and s["wallet_auto_apply"]) \
                            else 0
                        payable = est["remainder_toman"] - auto_wallet
                        lines = ""
                        if est["loyalty_discount_toman"]:
                            lines += (f"<br>تخفیف وفاداری "
                                      f"{est['loyalty_percent']:g}٪: −"
                                      f"{fmt_toman(est['loyalty_discount_toman'])}")
                        if auto_wallet:
                            lines += (f"<br>از کیف پول: −"
                                      f"{fmt_toman(auto_wallet)}")
                        price_html += (
                            f"<p>قابل پرداخت: <b>{fmt_toman(payable)}"
                            f" {esc(s['currency_label'])}</b>{lines}"
                            + ("<br><span class=ok>با موجودی کیف پولت "
                               "فوری فعال می‌شود ✓</span>"
                               if payable == 0 else "") + "</p>")
                    for kind, label in kinds:
                        renewal_mode = ""
                        if kind in ("renewal", "plan_change"):
                            renewal_mode = (
                                "<label>حجم:</label><select name=renewal_mode>"
                                "<option value=add>افزودن به باقی‌مانده</option>"
                                "<option value=reset>ریست مصرف</option></select>")
                        money_fields = ""
                        if s["discount_codes_enabled"]:
                            money_fields += (
                                "<label>کد تخفیف (اگر داری)</label>"
                                "<input name=discount_code dir=ltr "
                                "placeholder='مثلاً WELCOME10'>")
                        if s["pay_wallet"] and wallet["balance_toman"]:
                            money_fields += (
                                "<label>سهم کیف پول (تومان؛ خالی = خودکار "
                                "تا سقف موجودی)</label>"
                                "<input name=wallet_use_toman type=number "
                                f"min=0 max={wallet['balance_toman']}>")
                        action += f"""<form method=post action=/customer/orders>
                        <input type=hidden name=_csrf value={customer['csrf']}>
                        <input type=hidden name=plan_id value={p['id']}>
                        <input type=hidden name=kind value={kind}>
                        {renewal_mode}{money_fields}<button>{label}</button></form>"""
                else:
                    action = '<a class="btn" href="/register">ثبت‌نام و خرید</a>'
                cards += f"""<div class=card><h3>{esc(p['name'])}</h3>
                {price_html}
                <p>حجم: {volume}<br>مدت: {duration}<br>
                دستگاه: {pub['device_limit']}{daily}</p>
                <p class=muted>{esc(p.get('description') or '')}</p>{action}</div>"""
            wallet_banner = ""
            if wallet:
                tier = wallet["loyalty"]
                next_tier = (
                    f" — پله بعد {tier['next_percent']:g}٪ با "
                    f"{fmt_toman(tier['to_next_toman'])} تومان خرید دیگر"
                    if tier["next_percent"] is not None else "")
                wallet_banner = f"""<p>💰 موجودی کیف پول: <b>
                {fmt_toman(wallet['balance_toman'])} {esc(s['currency_label'])}</b>
                — تخفیف وفاداری تو: <b>{tier['percent']:g}٪</b>{next_tier}
                — <a href="/customer/wallet">شارژ کیف پول و دفتر تراکنش‌ها</a></p>"""
            body = f"""<div class=card><h2>پلن‌ها</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            {wallet_banner}</div>
            {self.trial_card_html(customer) if customer else ''}
            <div class=card><h3>پلن‌های پولی</h3>
            <p class=muted>قیمت نهایی شفاف است: قیمت پلن − تخفیف وفاداری −
            کد تخفیف − موجودی کیف پول = قابل پرداخت. اگر موجودی کیف پولت
            کامل پوشش دهد، همان لحظه فعال می‌شود؛ وگرنه باقی‌مانده
            کارت‌به‌کارت است و بعد از ارسال رسید و تأیید فعال می‌شود.
            تمدید قبل از انقضا روزها را از انقضای فعلی جلو می‌برد.
            تغییر پلن از پایان دوره فعلی شروع می‌شود و محاسبه تناسبی ندارد.</p>
            <div class=grid>{cards}</div>
            {('<p class=muted>هنوز پلن فعالی نیست؛ فروشگاه در حال آماده‌سازی است.'
               + (' برای سؤال با پشتیبانی تماس بگیر: <span dir=ltr>'
                  + esc(s['support_username']) + '</span>'
                  if s['support_username'] else '')
               + '</p>') if not cards else ''}
            </div>"""
            self.customer_page("پلن‌ها", body, customer)

        def register_page(self, customer, error="", invite_code=""):
            if customer:
                return self.redirect("/customer/account")
            s = app.store.get_settings()
            body = f"""<div class=card><h2>ثبت‌نام با جیمیل</h2>
            <p class=muted>یوزرنیم را سیستم از جیمیلت می‌سازد و ثابت می‌ماند؛
            رمز را خودت انتخاب می‌کنی (حداقل {esc(s['password_min_length'])} حرف).</p>
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <form method=post action=/register>
            <label>جیمیل</label><input name=email type=email required
              autocomplete=email dir=ltr placeholder="you@gmail.com">
            <label>رمز</label><input name=password type=password required
              autocomplete=new-password>
            <label>تکرار رمز</label><input name=password2 type=password required
              autocomplete=new-password>
            <label>کد دعوت (اگر با لینک دعوت آمدی، خودش پر شده)</label>
            <input name=invite_code dir=ltr value="{esc(invite_code)}"
              placeholder="INV-XXXXXXXX">
            <input type=hidden name=fingerprint id=reg-fp>
            <button>ساخت حساب</button></form>
            <script>
            (async function(){{
              var sig=[navigator.userAgent,navigator.platform,
                screen.width+'x'+screen.height+'x'+screen.colorDepth,
                Intl.DateTimeFormat().resolvedOptions().timeZone,
                navigator.language,navigator.hardwareConcurrency||'',
                navigator.maxTouchPoints||'',
                new Date().getTimezoneOffset()].join('|');
              try{{
                var buf=await crypto.subtle.digest('SHA-256',
                  new TextEncoder().encode(sig));
                document.getElementById('reg-fp').value=
                  Array.from(new Uint8Array(buf)).map(
                    function(b){{return b.toString(16).padStart(2,'0')}})
                    .join('');
              }}catch(e){{document.getElementById('reg-fp').value=sig;}}
            }})();
            </script>
            <p class=muted>حساب داری؟ <a href="/customer/login">وارد شو</a></p></div>"""
            self.customer_page("ثبت‌نام", body)

        def customer_login_page(self, customer, error="", message=""):
            if customer:
                return self.redirect("/customer/account")
            body = f"""<div class=card><h2>ورود مشتری</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <form method=post action=/customer/login>
            <label>جیمیل یا یوزرنیم</label><input name=identifier required
              autocomplete=username dir=ltr>
            <label>رمز</label><input name=password type=password required
              autocomplete=current-password>
            <button>ورود</button></form>
            <p class=muted><a href="/register">ثبت‌نام</a> ·
            <a href="/customer/forgot">رمز را فراموش کردم</a></p></div>"""
            self.customer_page("ورود", body)

        def forgot_page(self, customer, message="", error=""):
            body = f"""<div class=card><h2>بازیابی رمز</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <form method=post action=/customer/forgot>
            <label>جیمیل</label><input name=email type=email required dir=ltr>
            <button>ارسال کد بازیابی</button></form>
            <form method=post action=/customer/reset>
            <label>جیمیل</label><input name=email type=email required dir=ltr>
            <label>کد بازیابی</label><input name=code inputmode=numeric required>
            <label>رمز تازه</label><input name=password type=password required
              autocomplete=new-password>
            <button class=ghost>ثبت رمز تازه</button></form></div>"""
            self.customer_page("بازیابی رمز", body, customer)

        def customer_wallet_page(self, customer, message="", error=""):
            s = app.store.get_settings()
            info = app.shop.wallet_info(customer["id"])
            tier = info["loyalty"]
            entries = app.shop.ledger_entries(customer["id"], limit=100)
            next_tier = (
                f"پله بعد: {tier['next_percent']:g}٪ با "
                f"{fmt_toman(tier['to_next_toman'])} تومان خرید دیگر"
                if tier["next_percent"] is not None
                else "به بالاترین پله وفاداری رسیده‌ای 🎉")
            presets = "".join(
                f"<button class=ghost type=submit name=amount_toman"
                f" value={x}>{fmt_toman(x)}</button> "
                for x in info["charge_presets"])
            bonus_note = (
                f"<p class=ok>پاداش شارژ: {info['bonus_percent']:g}٪ "
                "به موجودی‌ات اضافه می‌شود.</p>"
                if info["bonus_percent"] else "")
            charge = ""
            if info["charge_enabled"]:
                charge = f"""<div class=card><h3>شارژ کیف پول</h3>
                {bonus_note}
                <p class=muted>کارت‌به‌کارت است: مبلغ را انتخاب کن، شماره
                کارت را می‌بینی، عکس رسید را می‌فرستی و پس از تأیید
                فروشگاه موجودی‌ات شارژ می‌شود.
                {'حداقل شارژ ' + fmt_toman(info['charge_min_toman']) + ' تومان. ' if info['charge_min_toman'] else ''}
                {'حداکثر هر شارژ ' + fmt_toman(info['charge_max_toman']) + ' تومان.' if info['charge_max_toman'] else ''}</p>
                <form method=post action=/customer/wallet/charge>
                <input type=hidden name=_csrf value={customer['csrf']}>
                <div class=rowbtns>{presets}</div>
                <label>یا مبلغ دلخواه (تومان)</label>
                <input name=amount_custom type=number min=1
                  placeholder="مثلاً 150000">
                <button>ساخت سفارش شارژ</button></form></div>"""
            else:
                charge = ('<div class=card><p class=muted>شارژ کیف پول در '
                          'حال حاضر فعال نیست.</p></div>')
            rows = ""
            for e in entries:
                amount = e["amount_toman"]
                cls = "ok" if amount > 0 else "bad"
                sign = "+" if amount > 0 else "−"
                rows += (f"<tr><td>{fmt_ts(e['created_at'])}</td>"
                         f"<td>{esc(LEDGER_KIND_FA.get(e['kind'], e['kind']))}</td>"
                         f"<td class={cls}>{sign}{fmt_toman(abs(amount))}</td>"
                         f"<td>{fmt_toman(e['balance_after'])}</td>"
                         f"<td>{esc(e['reason'])}</td></tr>")
            body = f"""<div class=card><h2>کیف پول من</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <div class=big>{fmt_toman(info['balance_toman'])}
            {esc(s['currency_label'])}</div>
            <p>مجموع خرید انباشته: {fmt_toman(info['lifetime_spent_toman'])}
            تومان<br>تخفیف وفاداری فعلی: <b>{tier['percent']:g}٪</b>
            روی خرید و تمدید خودکار کم می‌شود.<br>
            <span class=muted>{next_tier}</span></p></div>
            {charge}
            <div class=card><h3>دفتر تراکنش‌های کیف پول</h3>
            <p class=muted>هر تومان این‌جا قابل ردیابی است؛ موجودی بعد از
            هر تراکنش کنارش نوشته شده.</p>
            <div class=scroll><table><tr><th>زمان</th><th>نوع</th>
            <th>مبلغ (تومان)</th><th>موجودی بعدش</th><th>توضیح</th></tr>
            {rows}</table></div>
            {'<p class=muted>هنوز تراکنشی نیست.</p>' if not entries else ''}
            </div>"""
            self.customer_page("کیف پول", body, customer)

        def trial_card_html(self, customer):
            """Trial offer/status card for shop + account (spec §3.2)."""
            status = app.shop.trial_status(customer["id"])
            offer = status["offer"]
            if not offer["enabled"]:
                return ""
            active = status["active_trial"]
            if active:
                return f"""<div class=card><h3>🎁 تست رایگانت فعال است</h3>
                <p>{fmt_bytes(active['volume_bytes'])} تا
                {fmt_ts(active['expires_at'])}
                {'— سقف روزانه ' + fmt_bytes(active['daily_cap_bytes']) if active['daily_cap_bytes'] else ''}
                </p><p class=muted>بعد از تست، با خرید پلن همین یوزرنیم
                ادامه پیدا می‌کند.</p>
                <p><a class="btn" href="/shop">خرید پلن</a>
                <a class="btn ghost" href="/customer/trial">وضعیت تست</a></p></div>"""
            if status["has_used_trial"] and not status["exception_available"]:
                return f"""<div class=card><h3>🎁 تست رایگان</h3>
                <p>تست رایگان این گوشی/حساب قبلاً استفاده شده؛ تست فقط
                یک‌بار برای هر گوشی است.</p>
                <p><a class="btn" href="/shop">دیدن پلن‌ها و خرید</a></p></div>"""
            exception_note = ('<p class=ok>برای حسابت استثنای تست ثبت '
                              'شده؛ یک‌بار دیگر می‌توانی تست بگیری ✓</p>'
                              if status["exception_available"] else "")
            bot = app.bot.public_status()
            if offer["channels"]["web"]:
                trial_action = ('<p><a class="btn" href="/customer/trial">'
                                'گرفتن تست رایگان</a></p>')
            elif bot.get("bot_username"):
                trial_action = (
                    "<p class=muted>تست فقط داخل اپ یا ربات تلگرام فعال "
                    "می‌شود تا هر گوشی فقط یک‌بار تست بگیرد.</p>"
                    f"<p><a class=btn href='https://t.me/"
                    f"{esc(bot['bot_username'])}'>گرفتن تست در ربات "
                    f"@{esc(bot['bot_username'])}</a> "
                    "<a class='btn ghost' href='/customer/trial'>"
                    "توضیح تست</a></p>")
            else:
                trial_action = (
                    "<p class=muted>تست فقط داخل اپ یا ربات تلگرام فعال "
                    "می‌شود تا هر گوشی فقط یک‌بار تست بگیرد.</p>"
                    "<p><a class='btn ghost' href='/customer/trial'>"
                    "توضیح تست رایگان</a></p>")
            return f"""<div class=card><h3>🎁 تست رایگان</h3>
            <p class=price>{offer['volume_gb']:g} گیگ — {offer['duration_days']:g} روز</p>
            <p>{'سقف روزانه: ' + format(offer['daily_cap_gb'], 'g') + ' گیگ<br>' if offer['daily_cap_gb'] else ''}
            دستگاه: {offer['device_limit']}<br>
            <span class=muted>فقط یک‌بار برای هر گوشی برای همیشه — با
            جیمیل تازه روی همان گوشی دوباره نمی‌شود.</span></p>
            {exception_note}
            {trial_action}</div>"""

        def trial_page(self, customer, message="", error=""):
            status = app.shop.trial_status(customer["id"])
            offer = status["offer"]
            active = status["active_trial"]
            latest = status["latest_attempt"]
            action = ""
            if not offer["enabled"]:
                action = "<p class=warn>تست رایگان در حال حاضر خاموش است.</p>"
            elif active:
                action = f"""<p class=ok>تستت فعال است ✓</p><table>
                <tr><td>حجم</td><td>{fmt_bytes(active['volume_bytes'])}</td></tr>
                <tr><td>سقف روزانه</td><td>{fmt_bytes(active['daily_cap_bytes']) if active['daily_cap_bytes'] else 'بدون سقف'}</td></tr>
                <tr><td>انقضا</td><td>{fmt_ts(active['expires_at'])}</td></tr></table>
                <p><a class="btn" href="/shop">خرید پلن برای ادامه</a></p>"""
            elif status["has_used_trial"] \
                    and not status["exception_available"]:
                action = f"""<p class=warn>این گوشی/حساب قبلاً تست رایگان
                گرفته است؛ تست فقط یک‌بار برای هر گوشی است.</p>
                <p><a class="btn" href="/shop">دیدن پلن‌ها و خرید</a></p>"""
            elif offer["channels"]["web"]:
                action = f"""<form method=post action=/customer/trial
                  id=trial-form>
                <input type=hidden name=_csrf value={customer['csrf']}>
                <input type=hidden name=channel value=web>
                <input type=hidden name=fingerprint id=trial-fp>
                <input type=hidden name=platform id=trial-platform>
                <input type=hidden name=model id=trial-model>
                <input type=hidden name=screen id=trial-screen>
                <input type=hidden name=timezone id=trial-tz>
                <input type=hidden name=language id=trial-lang>
                <input type=hidden name=hardware_concurrency id=trial-hw>
                <input type=hidden name=touch_points id=trial-touch>
                <button>فعال‌کردن تست رایگان روی همین گوشی</button></form>
                <p class=muted>اثر انگشت همین گوشی ثبت می‌شود تا تست دوم
                با جیمیل تازه روی همین گوشی ممکن نباشد.</p>
                <script>
                (async function(){{
                  var sig=[navigator.userAgent,navigator.platform,
                    screen.width+'x'+screen.height+'x'+screen.colorDepth,
                    Intl.DateTimeFormat().resolvedOptions().timeZone,
                    navigator.language,navigator.hardwareConcurrency||'',
                    navigator.maxTouchPoints||'',
                    new Date().getTimezoneOffset()].join('|');
                  document.getElementById('trial-platform').value=
                    navigator.platform||'web';
                  document.getElementById('trial-model').value=
                    (navigator.userAgent||'').slice(0,80);
                  document.getElementById('trial-screen').value=
                    screen.width+'x'+screen.height;
                  document.getElementById('trial-tz').value=
                    Intl.DateTimeFormat().resolvedOptions().timeZone||'';
                  document.getElementById('trial-lang').value=
                    navigator.language||'';
                  document.getElementById('trial-hw').value=
                    navigator.hardwareConcurrency||'';
                  document.getElementById('trial-touch').value=
                    navigator.maxTouchPoints||'';
                  try{{
                    var buf=await crypto.subtle.digest('SHA-256',
                      new TextEncoder().encode(sig));
                    document.getElementById('trial-fp').value=
                      Array.from(new Uint8Array(buf)).map(
                        function(b){{return b.toString(16).padStart(2,'0')}})
                        .join('');
                  }}catch(e){{document.getElementById('trial-fp').value=sig;}}
                }})();
                </script>"""
            else:
                action = """<p>تست رایگان فقط داخل <b>اپ</b> یا <b>ربات
                تلگرام</b> فعال می‌شود، چون شناسه گوشی همان‌جا خوانده
                می‌شود تا هر گوشی فقط یک‌بار تست بگیرد.</p>
                <p><a class="btn" href="/shop">دیدن پلن‌ها</a></p>"""
            latest_html = ""
            if latest and not active:
                latest_html = (
                    f"<p class=muted>آخرین تلاش تست: "
                    f"{esc(TRIAL_STATUS_FA.get(latest['status'], latest['status']))}"
                    f" — {fmt_ts(latest['created_at'])}"
                    f"{'<br>' + esc(latest['message']) if latest['message'] else ''}</p>")
            body = f"""<div class=card><h2>🎁 تست رایگان</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=price>{offer['volume_gb']:g} گیگ — {offer['duration_days']:g} روز</p>
            <p>{'سقف روزانه: ' + format(offer['daily_cap_gb'], 'g') + ' گیگ<br>' if offer['daily_cap_gb'] else ''}
            دستگاه: {offer['device_limit']}<br>
            <span class=muted>قانون تست: فقط یک‌بار برای هر گوشی برای
            همیشه. عوض‌کردن جیمیل روی همان گوشی تست تازه نمی‌دهد.</span></p>
            {action}{latest_html}</div>"""
            self.customer_page("تست رایگان", body, customer)

        def account_page(self, customer, message="", error=""):
            app.shop.expire_orders()
            sub = app.shop.current_subscription(customer["id"])
            pub = self.public_subscription(sub)
            with app.store.conn() as c:
                orders = [dict(r) for r in c.execute(
                    "SELECT * FROM orders WHERE customer_id=?"
                    " ORDER BY id DESC LIMIT 30", (customer["id"],))]
                notices = [dict(r) for r in c.execute(
                    "SELECT * FROM notices WHERE customer_id=?"
                    " ORDER BY id DESC LIMIT 20", (customer["id"],))]
            if pub:
                remaining_time = "نامحدود" if pub["remaining_days"] is None \
                    else f"{pub['remaining_days']} روز و {pub['remaining_hours']} ساعت"
                sub_html = f"""<table>
                <tr><td>وضعیت</td><td>{status_badge(pub['state'], SUB_STATE_FA)}</td></tr>
                <tr><td>یوزرنیم</td><td dir=ltr>{esc(pub['username'])}</td></tr>
                <tr><td>مصرف</td><td>{fmt_bytes(pub['used_bytes'])} از
                {fmt_bytes(pub['volume_bytes'])} (باقی‌مانده:
                {fmt_bytes(pub['remaining_bytes'])})</td></tr>
                <tr><td>زمان باقی‌مانده</td><td>{remaining_time}</td></tr>
                <tr><td>انقضا</td><td>{fmt_ts(pub['expires_at'])}</td></tr>
                <tr><td>سقف دستگاه</td><td>{pub['device_limit']}</td></tr>
                {'<tr><td>پلن بعدی</td><td>' + esc(pub['pending_plan']) + '</td></tr>' if pub['pending_plan'] else ''}
                </table>
                <div class=card><h3>📱 چطور وصل شوم؟</h3>
                <p>{esc(app.store.get_settings().get('customer_connect_help_text') or '')}</p>
                <p>یوزرنیم تو: <b dir=ltr>{esc(customer['username'])}</b>
                <button type=button class=copybtn data-copy="{esc(customer['username'])}">کپی یوزرنیم</button></p>
                {('<p><a class=btn href="https://t.me/' + esc(app.bot.public_status().get('bot_username') or '') + '">ربات تلگرام فروشگاه</a></p>') if app.bot.public_status().get('bot_username') else ''}
                </div>
                <p><a class="btn" href="/shop">تمدید / افزودن حجم / تغییر پلن</a></p>"""
            else:
                sub_html = ('<p>هنوز اشتراکی نداری.</p>'
                            '<p><a class="btn" href="/shop">دیدن پلن‌ها و خرید</a></p>')
            verify = ""
            if not customer["email_verified"]:
                verify = f"""<div class=card><h3>تأیید ایمیل</h3>
                <p class=muted>کد تأیید به جیمیلت فرستاده شد؛ برای خرید اول آن را بزن.</p>
                <form method=post action=/customer/verify>
                <input type=hidden name=_csrf value={customer['csrf']}>
                <label>کد تأیید</label><input name=code inputmode=numeric required>
                <button>تأیید ایمیل</button></form></div>"""
            order_rows = "".join(
                f"<tr><td><a href='/customer/order/{o['id']}' dir=ltr>"
                f"{esc(o['code'])}</a></td>"
                f"<td>{esc(ORDER_KIND_FA.get(o['kind'], o['kind']))}</td>"
                f"<td>{fmt_toman(o['amount_toman'])}</td>"
                f"<td>{status_badge(o['status'], ORDER_STATUS_FA)}</td>"
                f"<td>{fmt_ts(o['created_at'])}</td></tr>" for o in orders)
            notice_rows = "".join(
                f"<tr><td>{esc(n['title'])}</td><td>{esc(n['body'])}</td>"
                f"<td>{fmt_ts(n['created_at'])}</td></tr>" for n in notices)
            body = f"""<div class=card><h2>حساب من</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p>یوزرنیم: <b dir=ltr>{esc(customer['username'])}</b><br>
            جیمیل: <span dir=ltr>{esc(customer['email'])}</span></p>
            <h3>اشتراک{' (تست رایگان 🎁)' if pub and pub.get('is_trial') else ''}</h3>{sub_html}</div>{verify}
            {self.trial_card_html(customer)}
            {self.invite_card_html(customer)}
            {self.reseller_account_card_html(customer)}
            <div class=card><h3>کیف پول و وفاداری</h3>
            <p>موجودی: <b class=price>{fmt_toman(app.shop.wallet_info(customer['id'])['balance_toman'])} تومان</b>
            — تخفیف وفاداری: <b>{app.shop.wallet_info(customer['id'])['loyalty']['percent']:g}٪</b></p>
            <p><a class="btn" href="/customer/wallet">شارژ کیف پول و دفتر تراکنش‌ها</a></p></div>
            <div class=card><h3>سفارش‌های من</h3><div class=scroll><table>
            <tr><th>کد پیگیری</th><th>نوع</th><th>مبلغ</th><th>وضعیت</th><th>زمان</th></tr>
            {order_rows}</table></div></div>
            <div class=card><h3>حریم خصوصی و داده من</h3>
            <p class=muted>خروجی داده، تغییر رمز، خروج از همه
            دستگاه‌ها و حذف حساب.</p>
            <p><a class=btn href="/customer/privacy">حریم خصوصی</a>
            </p></div>
            <div class=card><h3>اعلان‌ها</h3><div class=scroll><table>
            {notice_rows}</table></div></div>"""
            self.customer_page("حساب من", body, customer)

        def customer_order_page(self, customer, order_id, message="",
                                error=""):
            app.shop.expire_orders()
            order = app.shop.order(order_id)
            if not order or customer["id"] not in (
                    order["customer_id"], order.get("payer_customer_id")):
                return self.send_json(404, {"error": "order not found"})
            snap = json.loads(order["plan_snapshot_json"])
            s = app.store.get_settings()
            pay = ""
            if order["status"] in ("awaiting_receipt", "rejected"):
                card = order["card_number"] or s["card_number"]
                holder = order["card_holder"] or s["card_holder"]
                pay = f"""<div class=card><h3>پرداخت کارت‌به‌کارت</h3>
                <p>مبلغ دقیق: <span class=price>{fmt_toman(order['amount_toman'])}
                {esc(s['currency_label'])}</span>
                <button type=button class="copybtn" data-copy="{order['amount_toman']}">کپی مبلغ</button></p>
                <p>شماره کارت: <b dir=ltr>{esc(card) if card else 'هنوز از طرف فروشگاه اعلام نشده؛ با پشتیبانی تماس بگیر'}</b>
                {('<button type=button class="copybtn" data-copy="' + esc(card) + '">کپی شماره کارت</button>') if card else ''}<br>
                صاحب کارت: {esc(holder) if holder else '—'}<br>
                کد پیگیری سفارش: <b dir=ltr>{esc(order['code'])}</b></p>
                <form method=post enctype=multipart/form-data
                  action=/customer/order/{order_id}/receipt>
                <input type=hidden name=_csrf value={customer['csrf']}>
                <label>عکس رسید (حداکثر {esc(s['receipt_max_mb'])} مگابایت)</label>
                <input name=receipt type=file accept="image/*" required>
                <button>ارسال رسید</button></form>
                {'<form method=post action=/customer/order/' + str(order_id) + '/cancel><input type=hidden name=_csrf value=' + customer['csrf'] + '><button class=ghost>لغو سفارش</button></form>' if order['status'] == 'awaiting_receipt' else ''}
                </div>"""
            body = f"""<div class=card><h2>سفارش <span dir=ltr>{esc(order['code'])}</span></h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <table>
            <tr><td>نوع</td><td>{esc(ORDER_KIND_FA.get(order['kind'], order['kind']))}</td></tr>
            <tr><td>پلن</td><td>{esc(snap.get('name'))}
            {('— ' + esc(snap.get('volume_gb')) + ' گیگ / ' + esc(snap.get('duration_days')) + ' روز') if order['kind'] != 'wallet_charge' else ''}</td></tr>
            <tr><td>قیمت</td><td>{fmt_toman(order['list_amount_toman'] or order['amount_toman'])} {esc(s['currency_label'])}</td></tr>
            {'<tr><td>تخفیف وفاداری</td><td>−' + fmt_toman(order['loyalty_discount_toman']) + ' (' + esc(order['loyalty_percent']) + '٪)</td></tr>' if order['loyalty_discount_toman'] else ''}
            {'<tr><td>کد تخفیف</td><td>−' + fmt_toman(order['code_discount_toman']) + ' (<span dir=ltr>' + esc(order['discount_code_text']) + '</span>)</td></tr>' if order['code_discount_toman'] else ''}
            {'<tr><td>تخفیف نماینده</td><td>−' + fmt_toman(order['reseller_discount_toman']) + ' (' + esc(order['reseller_discount_percent']) + '٪)</td></tr>' if order.get('reseller_discount_toman') else ''}
            {'<tr><td>از کیف پول</td><td>−' + fmt_toman(order['wallet_used_toman']) + (' (به کیف پولت برگشته)' if order['wallet_released'] else '') + '</td></tr>' if order['wallet_used_toman'] else ''}
            {'<tr><td>پاداش شارژ</td><td>+' + fmt_toman(order['bonus_toman']) + ' تومان به موجودی اضافه می‌شود</td></tr>' if order['bonus_toman'] else ''}
            <tr><td>{'مبلغ شارژ کارت‌به‌کارت' if order['kind'] == 'wallet_charge' else 'قابل پرداخت کارت‌به‌کارت'}</td><td class=price>{fmt_toman(order['amount_toman'])} {esc(s['currency_label'])}</td></tr>
            {'<tr><td>بازپرداخت‌شده</td><td class=warn>' + fmt_toman(order['refunded_toman']) + ' تومان</td></tr>' if order['refunded_toman'] else ''}
            <tr><td>وضعیت</td><td>{status_badge(order['status'], ORDER_STATUS_FA)}
            {'فعال‌سازی: ' + esc(ACTIVATION_FA.get(order['activation_state'], order['activation_state'])) if order['status'] == 'approved' else ''}</td></tr>
            <tr><td>مهلت ارسال رسید</td><td>{fmt_ts(order['expires_at'])}</td></tr>
            {'<tr><td>دلیل رد</td><td class=bad>' + esc(order['reject_reason']) + '</td></tr>' if order['reject_reason'] else ''}
            </table>
            {'<p class=ok>کیف پولت شارژ شد ✓ موجودی را در صفحه کیف پول ببین.</p>' if order['kind'] == 'wallet_charge' and order['status'] == 'approved' else ''}
            {'<p class=ok>اشتراکت فعال شد ✓ از صفحه حساب من وضعیت را ببین.</p>' if order['activation_state'] == 'done' else ''}
            {'<p class=warn>پرداخت تأیید شده و فعال‌سازی در صف است؛ کمی صبر کن.</p>' if order['activation_state'] == 'queued' else ''}
            {'<p class=warn>تغییر پلن از پایان دوره فعلی اعمال می‌شود.</p>' if order['activation_state'] == 'scheduled' else ''}
            </div>{pay}"""
            self.customer_page("سفارش", body, customer)

        def customer_auth_post(self, path, form):
            api = path.startswith("/api/")
            ip = self.client_address[0]
            try:
                if path in ("/register", "/api/customer/register"):
                    cust = app.shop.register(
                        form.get("email"), form.get("password"),
                        form.get("password2"),
                        invite_code=form.get("invite_code")
                        or form.get("invite") or form.get("ref") or "",
                        device_id=form.get("device_id") or "",
                        fingerprint=form.get("fingerprint") or "",
                        ip=self.client_address[0])
                    token, csrf = app.create_customer_session(cust["id"])
                    if api:
                        return self.send_json(201, {
                            "ok": True, "token": token, "csrf": csrf,
                            "customer": {"id": cust["id"],
                                         "email": cust["email"],
                                         "username": cust["username"],
                                         "email_verified":
                                             bool(cust["email_verified"]),
                                         "invite_code":
                                             cust.get("invite_code"),
                                         "invited_by_customer_id":
                                             cust.get(
                                                 "invited_by_customer_id")}})
                    return self.redirect(
                        "/customer/account",
                        {"Set-Cookie": self.cookie_header(
                            "sales_customer", token)})
                if path in ("/customer/login", "/api/customer/login"):
                    now = time.time()
                    limit = int(app.store.get_settings()
                                ["customer_login_max_attempts"])
                    attempts = [t for t in
                                app.customer_login_attempts.get(ip, [])
                                if now - t < 600]
                    if len(attempts) >= limit:
                        raise ShopError("تلاش زیاد شد؛ چند دقیقه صبر کن.", 429)
                    try:
                        cust = app.shop.login_customer(
                            form.get("identifier") or form.get("email"),
                            form.get("password"))
                    except ShopError:
                        attempts.append(now)
                        app.customer_login_attempts[ip] = attempts
                        raise
                    app.customer_login_attempts.pop(ip, None)
                    token, csrf = app.create_customer_session(cust["id"])
                    if api:
                        return self.send_json(200, {
                            "ok": True, "token": token, "csrf": csrf,
                            "customer": {"id": cust["id"],
                                         "email": cust["email"],
                                         "username": cust["username"]}})
                    return self.redirect(
                        "/customer/account",
                        {"Set-Cookie": self.cookie_header(
                            "sales_customer", token)})
                if path == "/customer/forgot":
                    sent = app.shop.request_reset(form.get("email"))
                    if sent:
                        return self.forgot_page(
                            None, "اگر این جیمیل حساب داشته باشد، کد بازیابی "
                                  "فرستاده شد.")
                    return self.forgot_page(
                        None, error="ارسال ایمیل در فروشگاه تنظیم نشده؛ "
                                    "با پشتیبانی تماس بگیر.")
                if path == "/customer/reset":
                    app.shop.reset_password(form.get("email"),
                                            form.get("code"),
                                            form.get("password"))
                    return self.customer_login_page(
                        None, message="رمز تازه ثبت شد؛ وارد شو.")
            except ShopError as e:
                if api:
                    raise
                if path == "/register":
                    return self.register_page(None, str(e))
                if path == "/customer/login":
                    return self.customer_login_page(None, str(e))
                return self.forgot_page(None, error=str(e))

        def customer_post(self, path, form, customer):
            api = path.startswith("/api/")
            try:
                if path in ("/customer/delete-account",
                            "/api/customer/delete-account",
                            "/customer/logout-all",
                            "/api/customer/logout-all",
                            "/customer/change-password",
                            "/api/customer/change-password",
                            "/customer/export",
                            "/api/customer/export"):
                    return self.customer_privacy_post(
                        path, form, customer)
                if path in ("/customer/reseller/bulk",
                            "/api/customer/reseller/bulk"):
                    result = app.shop.reseller_bulk_buy(
                        customer["id"], int(form.get("plan_id") or 0),
                        form.get("count"),
                        discount_code=form.get("discount_code", ""))
                    if result["order"]["status"] == "approved":
                        app.worker.drain_once()
                        app.worker.sync_once()
                        result["order"] = app.shop.order(
                            result["order"]["id"])
                    if api:
                        return self.send_json(201, {
                            "ok": True,
                            "order": self.public_order(result["order"]),
                            "accounts": result["accounts"],
                            "wallet": app.shop.wallet_info(customer["id"])})
                    return self.reseller_page(
                        customer,
                        f"خرید گروهی {result['count']} حساب در فاکتور "
                        f"{result['order']['code']} ثبت شد ✓ فهرست "
                        "یوزرنیم/رمز پایین همین صفحه است.")
                if path in ("/customer/reseller/link",
                            "/api/customer/reseller/link"):
                    result = app.shop.link_customer_to_reseller(
                        customer["id"],
                        form.get("customer") or form.get("customer_id"),
                        actor=str(customer["id"]))
                    if api:
                        return self.send_json(201, {"ok": True, **result})
                    return self.reseller_page(
                        customer, "مشتری لینک شد ✓" if result["link"]
                        ["status"] == "active" else
                        "درخواست لینک برای مشتری فرستاده شد؛ منتظر "
                        "تأیید اوست.")
                if path in ("/customer/reseller/pay",
                            "/api/customer/reseller/pay"):
                    result = app.shop.reseller_pay_for_linked(
                        customer["id"],
                        int(form.get("customer_id") or 0),
                        int(form.get("plan_id") or 0),
                        kind=form.get("kind") or "renewal",
                        renewal_mode=form.get("renewal_mode"),
                        discount_code=form.get("discount_code", ""))
                    order = result["order"]
                    if order["status"] == "approved":
                        app.worker.drain_once()
                        app.worker.sync_once()
                        order = app.shop.order(order["id"])
                    if api:
                        return self.send_json(201, {
                            "ok": True, "order": self.public_order(order),
                            "wallet": app.shop.wallet_info(customer["id"])})
                    return self.reseller_page(
                        customer,
                        f"پرداخت برای مشتری در فاکتور {order['code']} "
                        "از موجودی‌ات انجام شد ✓")
                if path in ("/customer/reseller/unlink",
                            "/api/customer/reseller/unlink"):
                    result = app.shop.unlink_customer_from_reseller(
                        int(form.get("customer_id") or 0),
                        actor=str(customer["id"]))
                    if api:
                        return self.send_json(200, {"ok": True, **result})
                    return self.reseller_page(
                        customer, "لینک قطع شد؛ اشتراک مشتری قطع نشد.")
                if path in ("/customer/reseller/unlink-self",
                            "/api/customer/reseller/unlink-self"):
                    result = app.shop.unlink_customer_from_reseller(
                        customer["id"], actor=str(customer["id"]),
                        by_customer=True)
                    if api:
                        return self.send_json(200, {"ok": True, **result})
                    return self.account_page(
                        customer, "لینک نماینده قطع شد؛ اشتراکت دست "
                                  "نخورده می‌ماند.")
                if path in ("/customer/reseller/link-decide",
                            "/api/customer/reseller/link-decide"):
                    result = app.shop.decide_reseller_link(
                        customer["id"],
                        form.get("approve") in ("1", "true", True))
                    if api:
                        return self.send_json(200, {"ok": True, **result})
                    return self.account_page(
                        customer, "لینک نماینده تأیید شد ✓"
                        if result["status"] == "active"
                        else "درخواست لینک رد شد.")
                if path in ("/customer/invite/regenerate",
                            "/api/customer/invite/regenerate"):
                    result = app.shop.regenerate_invite_code(customer["id"])
                    if api:
                        return self.send_json(200, {"ok": True, **result,
                            "invite": app.shop.invite_info(customer["id"])})
                    return self.customer_invite_page(
                        customer,
                        "کد دعوت تازه ساخته شد؛ لینک قبلی دیگر کار نمی‌کند.")
                if path in ("/customer/trial", "/api/customer/trial"):
                    # app/bot send device + attestation signals as JSON;
                    # the web form sends a browser fingerprint. The claim
                    # itself (once-per-phone, ledger, exception) is one
                    # transaction in Shop.claim_trial.
                    result = app.shop.claim_trial(
                        customer["id"], form, ip=self.client_address[0])
                    if result["granted"] and not result["already_active"]:
                        app.worker.drain_once()
                        app.worker.sync_once()
                        result["trial_status"] = app.shop.trial_status(
                            customer["id"])
                        sub = app.shop.current_subscription(customer["id"])
                        result["subscription"] = \
                            self.public_subscription(sub)
                    if api:
                        code = 201 if result["granted"] and not \
                            result["already_active"] else \
                            200 if result["granted"] else 409
                        return self.send_json(code, {"ok": result["granted"],
                                                     **result})
                    if result["granted"]:
                        return self.trial_page(customer,
                                               message=result["message"])
                    return self.trial_page(customer,
                                           error=result["message"])
                if path == "/api/miniapp/trial":
                    s = app.store.get_settings()
                    if not s["miniapp_trial_enabled"]:
                        raise ShopError("تست در مینی‌اپ خاموش است.", 403)
                    link = app.bot.link_for_customer(customer["id"])
                    device_id = str(form.get("device_id") or "")[:200] \
                        or app.bot._miniapp_device(link)
                    tg_id = link["telegram_user_id"] if link else ""
                    result = app.shop.claim_trial(customer["id"], {
                        "channel": "bot",
                        "device_id": device_id or f"tg:{tg_id}",
                        "device_id_kind": "miniapp_device" if device_id
                        else "telegram_account",
                        "fingerprint": f"tg:{tg_id}",
                        "platform": "telegram-miniapp"},
                        ip=self.client_address[0])
                    if result["granted"]:
                        app.worker.drain_once()
                        app.worker.sync_once()
                    code = 201 if result["granted"] and not \
                        result["already_active"] else \
                        200 if result["granted"] else 409
                    return self.send_json(code, {"ok": result["granted"],
                                                 **result})
                if path == "/api/miniapp/ticket":
                    link = app.bot.link_for_customer(customer["id"])
                    ticket = app.shop.create_ticket(
                        customer["id"], form.get("message", ""),
                        channel="miniapp",
                        telegram_user_id=link["telegram_user_id"]
                        if link else None)
                    return self.send_json(201, {"ok": True,
                                                "ticket": ticket})
                if path == "/api/miniapp/app-password":
                    s = app.store.get_settings()
                    result = app.shop.app_password(
                        customer["id"],
                        rotate=form.get("rotate") in ("1", "true", True))
                    if result["rotated"]:
                        app.worker.drain_once()
                    return self.send_json(200, {
                        "ok": True, **result,
                        "reveal_seconds":
                            int(s["app_password_reveal_seconds"])})
                if path in ("/customer/orders", "/api/customer/orders"):
                    channel = self.headers.get("X-Sales-Channel", "web")
                    if channel not in ("web", "bot", "miniapp", "app"):
                        channel = "web"
                    order = app.shop.create_order(
                        customer["id"], int(form.get("plan_id") or 0),
                        form.get("kind") or "purchase",
                        form.get("renewal_mode"),
                        discount_code=form.get("discount_code", ""),
                        wallet_use_toman=form.get("wallet_use_toman"),
                        source_channel=channel)
                    if order["status"] == "approved":
                        # wallet covered it: activate right now
                        app.worker.drain_once()
                        app.worker.sync_once()
                        order = app.shop.order(order["id"])
                    if api:
                        return self.send_json(201, {
                            "ok": True, "order": self.public_order(order),
                            "wallet": app.shop.wallet_info(customer["id"])})
                    return self.redirect(f"/customer/order/{order['id']}")
                if path in ("/customer/wallet/charge",
                            "/api/customer/wallet/charge"):
                    amount = form.get("amount_custom") \
                        or form.get("amount_toman")
                    order = app.shop.create_wallet_charge(
                        customer["id"], amount)
                    if api:
                        return self.send_json(201, {
                            "ok": True, "order": self.public_order(order)})
                    return self.redirect(f"/customer/order/{order['id']}")
                match = re.fullmatch(
                    r"/(api/)?customer/orders?/(\d+)/(receipt|cancel)", path)
                if match:
                    order_id, action = int(match.group(2)), match.group(3)
                    if action == "cancel":
                        existing = app.shop.order(order_id)
                        if not existing or customer["id"] not in (
                                existing["customer_id"],
                                existing.get("payer_customer_id")):
                            raise ShopError("سفارش پیدا نشد.", 404)
                        app.shop.cancel_order(
                            order_id, existing["customer_id"])
                        if api:
                            return self.send_json(200, {"ok": True})
                        return self.redirect("/customer/account")
                    data = form.get("receipt")
                    if isinstance(data, str):  # base64 JSON (app clients)
                        data = base64.b64decode(data)
                    existing = app.shop.order(order_id)
                    if not existing or customer["id"] not in (
                            existing["customer_id"],
                            existing.get("payer_customer_id")):
                        raise ShopError("سفارش پیدا نشد.", 404)
                    order = app.shop.attach_receipt(
                        order_id, existing["customer_id"], data or b"")
                    if api:
                        return self.send_json(200, {
                            "ok": True, "order": self.public_order(order)})
                    return self.customer_order_page(
                        customer, order_id,
                        "رسید رسید ✓ در انتظار تأیید فروشگاه است.")
                if path in ("/customer/verify", "/api/customer/verify"):
                    app.shop.verify_email(customer["id"], form.get("code"))
                    if api:
                        return self.send_json(200, {"ok": True})
                    return self.redirect("/customer/account")
                return self.send_json(404, {"error": "not found"})
            except ShopError as e:
                if api:
                    raise
                match = re.search(r"/customer/order/(\d+)", path)
                if match:
                    return self.customer_order_page(
                        customer, int(match.group(1)), error=str(e))
                if "/wallet" in path:
                    return self.customer_wallet_page(customer, error=str(e))
                if "/trial" in path:
                    return self.trial_page(customer, error=str(e))
                if "/invite" in path:
                    return self.customer_invite_page(customer, error=str(e))
                if "/reseller" in path:
                    if "unlink-self" in path or "link-decide" in path:
                        return self.account_page(customer, error=str(e))
                    return self.reseller_page(customer, error=str(e))
                return self.shop_page(customer, error=str(e))

        def customer_api_get(self, path, customer):
            if path in ("/api/customer/me", "/api/customer/status"):
                sub = app.shop.current_subscription(customer["id"])
                with app.store.conn() as c:
                    notices = [dict(r) for r in c.execute(
                        "SELECT id,kind,title,body,created_at,read_at"
                        " FROM notices WHERE customer_id=?"
                        " ORDER BY id DESC LIMIT 20", (customer["id"],))]
                return self.send_json(200, {
                    "customer": {"id": customer["id"],
                                 "email": customer["email"],
                                 "username": customer["username"],
                                 "email_verified":
                                     bool(customer["email_verified"])},
                    "subscription": self.public_subscription(sub),
                    "wallet": app.shop.wallet_info(customer["id"]),
                    "trial": app.shop.trial_status(customer["id"]),
                    "reseller": (self.public_reseller(
                        app.shop.reseller_info(customer["id"]))
                        if app.shop.reseller_for(customer["id"]) else None),
                    "reseller_link":
                        app.shop.reseller_link_of_customer(customer["id"]),
                    "invite": app.shop.invite_info(customer["id"]),
                    "notices": notices})
            if path == "/api/customer/invite":
                host = self.headers.get("Host", "")
                scheme = "https" if isinstance(self.request,
                                               ssl.SSLSocket) else "http"
                info = app.shop.invite_info(customer["id"])
                if host:
                    info["invite_link"] = \
                        f"{scheme}://{host}{info['invite_link_path']}"
                return self.send_json(200, {"invite": info})
            if path == "/api/customer/reseller":
                info = app.shop.reseller_info(customer["id"])
                return self.send_json(200, {
                    "reseller": self.public_reseller(info) if info else None,
                    "reseller_link":
                        app.shop.reseller_link_of_customer(customer["id"])})
            if path == "/api/customer/trial":
                sub = app.shop.current_subscription(customer["id"])
                return self.send_json(200, {
                    "trial": app.shop.trial_status(customer["id"]),
                    "subscription": self.public_subscription(sub)})
            if path == "/api/customer/wallet":
                return self.send_json(200, {
                    "wallet": app.shop.wallet_info(customer["id"]),
                    "ledger": app.shop.ledger_entries(customer["id"],
                                                      limit=100),
                    "verify": app.shop.verify_wallet(customer["id"])})
            app.shop.expire_orders()
            with app.store.conn() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT * FROM orders WHERE customer_id=?"
                    " OR payer_customer_id=?"
                    " ORDER BY id DESC LIMIT 100",
                    (customer["id"], customer["id"]))]
            return self.send_json(200, {"orders": [self.public_order(r)
                                                   for r in rows]})

        # ------------------------------------------- section 7: bot UI
        def bot_page(self, operator, message="", error=""):
            status = app.bot.public_status()
            s = app.store.get_settings()
            csrf = operator["csrf"]
            counters = status["counters"]
            is_owner = self.operator_role(operator) == "owner"
            if status["installed"]:
                state = ('<span class=ok>● روشن</span>' if status["running"]
                         else '<span class=warn>● خاموش</span>'
                         if status["status"] == "stopped"
                         else '<span class=bad>● خطا</span>')
                head = f"""<table>
                <tr><td>وضعیت</td><td>{state}</td></tr>
                <tr><td>ربات</td><td>{esc(status['bot_name'])}
                  <span dir=ltr>@{esc(status['bot_username'])}</span>
                  {'<a class="btn ghost" target=_blank href="'
                   + esc(status['open_url'])
                   + '">باز کردن در تلگرام ↗</a>'
                   if status['open_url'] else ''}</td></tr>
                <tr><td>آیدی ادمین</td><td dir=ltr>{esc(status['admin_telegram_id'])}</td></tr>
                <tr><td>آخرین دریافت پیام</td><td>{fmt_ts(status['last_poll_at'])}</td></tr>
                <tr><td>آخرین خطا</td><td class=bad>{esc(status['last_error'] or '—')}</td></tr>
                </table>
                <div class=rowbtns>
                <form method=post action=/bot/start><input type=hidden name=_csrf value={csrf}><button>▶ شروع</button></form>
                <form method=post action=/bot/stop><input type=hidden name=_csrf value={csrf}><button class=ghost>⏸ توقف</button></form>
                <form method=post action=/bot/restart><input type=hidden name=_csrf value={csrf}><button class=ghost>🔄 ری‌استارت</button></form>
                </div>
                <form method=post action=/bot/delete>
                <input type=hidden name=_csrf value={csrf}>
                <label><input type=checkbox name=purge_links value=1>
                اتصال مشتری‌ها به ربات هم پاک شود (خاموش=با نصب دوباره همان ربات، حساب‌ها وصل می‌مانند)</label>
                <label><input type=checkbox name=confirm value=1 required>
                حذف ربات را تأیید می‌کنم (توکن پاک می‌شود؛ مشتری و سفارش‌ها سر جایشان‌اند)</label>
                <button class=ghost>🗑 حذف ربات</button></form>"""
            else:
                head = """<p>ربات هنوز نصب نشده. در تلگرام از
                <span dir=ltr>@BotFather</span> یک ربات بساز، توکنش را
                این‌جا وارد کن و آیدی عددی خودت را هم بده؛ نصب یک‌کلیکه
                است و توکن رمزنگاری‌شده ذخیره می‌شود و هرگز در لاگ
                نمی‌آید.</p>"""
            miniapp_url = app.bot._miniapp_url(self.headers.get("Host", ""))
            alerts_rows = "".join(
                f"<tr><td>{esc(a['kind'])}</td><td>{esc(a['status'])}</td>"
                f"<td>{esc((a['text'] or '')[:110])}</td>"
                f"<td>{fmt_ts(a['created_at'])}</td></tr>"
                for a in status["recent_alerts"])
            tickets = app.shop.tickets(limit=30)
            ticket_rows = ""
            for t in tickets:
                ticket_rows += f"""<tr><td>#{t['id']}</td>
                <td>{esc(t.get('username') or '—')}<br>
                <span class=muted>{esc(t['channel'])} — {fmt_ts(t['created_at'])}</span></td>
                <td>{esc(t['message'][:220])}
                {'<br><span class=ok>پاسخ: ' + esc(t['operator_reply'][:220]) + '</span>'
                 if t.get('operator_reply') else ''}</td>
                <td>{esc(t['status'])}</td>
                <td><form method=post action=/bot/ticket-reply>
                <input type=hidden name=_csrf value={csrf}>
                <input type=hidden name=ticket_id value={t['id']}>
                <input name=reply placeholder="پاسخ به مشتری">
                <label><input type=checkbox name=close value=1> بستن تیکت</label>
                <button class=ghost>ارسال پاسخ</button></form></td></tr>"""
            body = f"""<div class=card><h2>🤖 ربات تلگرام و مینی‌اپ</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            {head}
            <div class=grid>
            <div class=card><div class=big>{counters['linked_customers']}</div>مشتری وصل به ربات</div>
            <div class=card><div class=big>{counters['bot_trials']}</div>تست رایگان از ربات<br><span class=muted>کل تلاش‌ها: {counters['bot_trial_attempts']}</span></div>
            <div class=card><div class=big>{counters['bot_orders']} / {counters['miniapp_orders']}</div>سفارش ربات / مینی‌اپ<br><span class=muted>رسید از ربات: {counters['bot_receipts']}</span></div>
            <div class=card><div class=big>{counters['open_tickets']}</div>تیکت باز پشتیبانی</div>
            <div class=card><div class=big>{counters['alerts_sent']} / {counters['alerts_pending']} / {counters['alerts_failed']}</div>هشدار ارسال‌شده / در صف / ناموفق</div>
            </div>
            <p class=muted>مینی‌اپ روی همین دامنه پنل فروش است:
            <span dir=ltr>{esc(miniapp_url)}</span> — مشتری با همان حساب
            فروشگاه وارد می‌شود (امضای تلگرام بررسی می‌شود). همه رفتارهای
            ربات و هشدارها در <a href="/settings">تنظیمات فروش</a>
            (گروه‌های ربات تلگرام، مینی‌اپ، هشدار اپراتور) قابل تنظیم‌اند.</p>
            </div>
            <div class=card><h3>{'نصب دوباره / تعویض ربات' if status['installed'] else 'نصب یک‌کلیکه ربات'}</h3>
            <form method=post action=/bot/install>
            <input type=hidden name=_csrf value={csrf}>
            <label>توکن ربات (از BotFather)</label>
            <input name=bot_token type=password required autocomplete=new-password dir=ltr>
            <label>آیدی عددی ادمین تلگرام</label>
            <input name=admin_telegram_id required inputmode=numeric dir=ltr
              value="{esc(status['admin_telegram_id'] or '')}">
            <button>نصب و روشن‌کردن ربات</button></form>
            <p class=muted>توکن اول در تلگرام بررسی می‌شود؛ توکن اشتباه
            ذخیره نمی‌شود. بعد از نصب، خودت ربات را در تلگرام استارت کن
            تا هشدارها به تو برسد.</p></div>
            <div class=card><h3>کانال اجباری و پشتیبانی</h3>
            <form method=post action=/bot/channel>
            <input type=hidden name=_csrf value={csrf}>
            <label>کانال اجباری (مثلاً @mychannel؛ خالی=ندارد)</label>
            <input name=forced_channel dir=ltr value="{esc(s['forced_channel'])}">
            <label>یوزرنیم پشتیبانی (مثلاً @support)</label>
            <input name=support_username dir=ltr value="{esc(s['support_username'])}">
            <label><input type=checkbox name=bot_require_channel_join value=1
              {'checked' if s['bot_require_channel_join'] else ''}>
              عضویت کانال برای استفاده از ربات اجباری باشد (ربات باید ادمین کانال باشد)</label>
            <button>ذخیره کانال و پشتیبانی</button></form></div>
            <div class=card><h3>🔔 هشدار اپراتور (جدا از ربات مشتری)</h3>
            <p class=muted>سفارش و رسید تازه، قطع پنل اصلی، خطای صف فرمان
            و خلاصه روزانه. مقصد فعلی: چت
            <span dir=ltr>{esc(status['alert_chat_id'] or '—')}</span>
            {'با ربات هشدار جدا' if status['alert_bot_separate'] else 'با همان ربات فروش'}.
            هر هشدار را در تنظیمات فروش می‌توانی خاموش/روشن کنی.</p>
            <form method=post action=/bot/alerts>
            <input type=hidden name=_csrf value={csrf}>
            <label>توکن ربات هشدار جدا (اختیاری؛ خالی=بدون تغییر، رمزنگاری‌شده)</label>
            <input name=alert_token type=password autocomplete=new-password dir=ltr>
            <label>آیدی چت هشدار (خالی=آیدی ادمین)</label>
            <input name=alert_chat_id inputmode=numeric dir=ltr
              value="{esc(status['alert_chat_id'] or '')}">
            <button>ذخیره هشدار</button></form>
            <div class=rowbtns>
            <form method=post action=/bot/test-alert>
            <input type=hidden name=_csrf value={csrf}>
            <button class=ghost>ارسال هشدار آزمایشی</button></form>
            <form method=post action=/bot/alert-token-clear>
            <input type=hidden name=_csrf value={csrf}>
            <button class=ghost>حذف ربات هشدار جدا</button></form>
            </div>
            <div class=scroll><table><tr><th>نوع</th><th>وضعیت</th>
            <th>متن</th><th>زمان</th></tr>{alerts_rows}</table></div></div>
            <div class=card><h3>بکاپ و بازیابی تنظیمات ربات</h3>
            <form method=post action=/bot/backup>
            <input type=hidden name=_csrf value={csrf}>
            <label>رمز بکاپ (اختیاری؛ با رمز، توکن هم رمزنگاری‌شده داخل بکاپ می‌رود)</label>
            <input name=passphrase type=password autocomplete=new-password>
            <button class=ghost>دانلود بکاپ ربات</button></form>
            <form method=post action=/bot/restore enctype="multipart/form-data">
            <input type=hidden name=_csrf value={csrf}>
            <label>فایل بکاپ ربات</label>
            <input type=file name=backup_file accept="application/json">
            <label>یا متن بکاپ را بچسبان</label>
            <textarea name=backup_text rows=3 dir=ltr></textarea>
            <label>رمز بکاپ (اگر بکاپ رمز دارد)</label>
            <input name=passphrase type=password autocomplete=new-password>
            <button>بازیابی ربات</button></form></div>
            <div class=card><h3>🆘 تیکت‌های پشتیبانی</h3>
            <div class=scroll><table><tr><th>#</th><th>مشتری</th>
            <th>پیام</th><th>وضعیت</th><th>پاسخ</th></tr>
            {ticket_rows or '<tr><td colspan=5>تیکتی نیست.</td></tr>'}
            </table></div></div>"""
            if not is_owner:
                # support: counters + tickets only. Strip every
                # owner form (install/channel/alerts/backup/delete)
                # and the admin telegram id from the rendered page;
                # the central role gate already blocks the POSTs.
                body = re.sub(
                    r'<form method=post action=/bot/(?:install|channel|'
                    r'alerts|test-alert|alert-token-clear|backup|restore|'
                    r'start|stop|restart|delete)>.*?</form>', '',
                    body, flags=re.S)
                body = re.sub(r'<tr><td>آیدی ادمین</td>.*?</tr>', '',
                              body, flags=re.S)
                body = body.replace(
                    'همه رفتارهای\n            ربات و هشدارها در '
                    '<a href="/settings">تنظیمات فروش</a>\n            '
                    '(گروه‌های ربات تلگرام، مینی‌اپ، هشدار اپراتور) '
                    'قابل تنظیم‌اند.',
                    'نصب و تنظیم ربات فقط با مالک است.')
            self.page("ربات تلگرام", body, operator, "/bot")

        def bot_submit(self, operator, form, path):
            api = path.startswith("/api/")
            action = path.rstrip("/").rsplit("/", 1)[-1]
            try:
                if action == "install":
                    result = app.bot.install(
                        form.get("bot_token"),
                        form.get("admin_telegram_id"),
                        operator=operator["username"])
                    message = (f"ربات {result['bot_name']} "
                               f"(@{result['bot_username']}) نصب و روشن شد ✓ "
                               "حالا در تلگرام استارتش کن.")
                elif action == "start":
                    result = app.bot.set_running(
                        True, operator=operator["username"])
                    message = "ربات روشن شد ✓"
                elif action == "stop":
                    result = app.bot.set_running(
                        False, operator=operator["username"])
                    message = "ربات خاموش شد؛ مشتری و سفارش‌ها سر جایشان‌اند."
                elif action == "restart":
                    result = app.bot.restart(operator=operator["username"])
                    message = "ربات ری‌استارت شد ✓"
                elif action == "delete":
                    if form.get("confirm") not in ("1", "true", True):
                        raise ShopError("برای حذف ربات، تأیید حذف را بزن.")
                    result = app.bot.delete(
                        operator=operator["username"],
                        purge_links=form.get("purge_links")
                        in ("1", "true", True))
                    message = "ربات حذف شد و توکن پاک شد."
                elif action == "channel":
                    cleaned = app.store.set_settings({
                        "forced_channel": form.get("forced_channel", ""),
                        "support_username": form.get("support_username", ""),
                        "bot_require_channel_join":
                            form.get("bot_require_channel_join")
                            in ("1", "true", True)})
                    app.store.audit(operator["username"], "bot.channel",
                                    ",".join(sorted(cleaned)))
                    result, message = app.bot.public_status(), \
                        "کانال اجباری و پشتیبانی ذخیره شد ✓"
                elif action == "alerts":
                    result = app.bot.set_alert_config(
                        form.get("alert_token"), form.get("alert_chat_id"),
                        operator=operator["username"])
                    message = "تنظیمات هشدار اپراتور ذخیره شد ✓"
                elif action == "alert-token-clear":
                    result = app.bot.clear_alert_token(
                        operator=operator["username"])
                    message = "ربات هشدار جدا حذف شد؛ هشدارها با ربات فروش می‌روند."
                elif action == "test-alert":
                    result = app.bot.test_alert(
                        operator=operator["username"])
                    message = "هشدار آزمایشی ارسال شد ✓ تلگرامت را چک کن."
                elif action == "backup":
                    data = app.bot.export_config(form.get("passphrase", ""))
                    app.store.audit(operator["username"], "bot.backup")
                    return self.send_body(
                        200, json.dumps(data, ensure_ascii=False,
                                        indent=2).encode(),
                        "application/json; charset=utf-8",
                        {"Content-Disposition":
                         "attachment; filename=sales-bot-backup.json"})
                elif action == "restore":
                    raw = form.get("backup_file") or form.get("backup_text")
                    if isinstance(raw, bytes):
                        raw = raw.decode(errors="replace")
                    try:
                        data = json.loads(raw or "")
                    except Exception:
                        raise ShopError("فایل بکاپ خوانا نیست.")
                    result = app.bot.import_config(
                        data, passphrase=form.get("passphrase", ""),
                        operator=operator["username"])
                    message = ("بکاپ ربات بازیابی شد ✓"
                               if result["installed"] else
                               "تنظیمات ربات بازیابی شد؛ برای روشن‌شدن، "
                               "توکن ربات را دوباره وارد کن.")
                elif action == "ticket-reply":
                    ticket = app.shop.reply_ticket(
                        int(form.get("ticket_id") or 0),
                        operator["username"], form.get("reply", ""),
                        close=form.get("close") in ("1", "true", True))
                    result, message = {"ticket": ticket}, \
                        f"پاسخ تیکت #{ticket['id']} ارسال شد ✓"
                else:
                    return self.send_json(404, {"error": "not found"})
            except ShopError as e:
                if api:
                    raise
                return self.bot_page(operator, error=str(e))
            if api:
                return self.send_json(200, {"ok": True, "result": result,
                                            "message": message})
            return self.bot_page(operator, message=message)

        # ------------------------------------------- section 7: mini-app
        def miniapp_page(self):
            s = app.store.get_settings()
            shop_name = s["shop_name"] or "فروشگاه"
            if not s["miniapp_enabled"]:
                body = ("<!doctype html><html lang=fa dir=rtl>"
                        "<meta charset=utf-8><body style='font-family:"
                        "Tahoma;background:#081228;color:#e8eefc;padding:24px'>"
                        "<h2>مینی‌اپ خاموش است</h2><p>مینی‌اپ در تنظیمات "
                        "فروشگاه غیرفعال شده است.</p></body></html>")
                return self.send_body(
                    200, body.encode(),
                    extra={"X-Frame-Options": "",
                           "Content-Security-Policy":
                           "frame-ancestors https://web.telegram.org "
                           "https://*.telegram.org"})
            body = MINIAPP_HTML.replace("__SHOP_NAME__", esc(shop_name))
            return self.send_body(
                200, body.encode(),
                extra={"X-Frame-Options": "",
                       "Content-Security-Policy":
                       "frame-ancestors https://web.telegram.org "
                       "https://*.telegram.org"})

        def miniapp_auth(self, path, form):
            """initData-validated mini-app auth on the SAME customer
            account: linked Telegram -> session; otherwise register /
            login here links it. Device id binds the trial to the phone."""
            s = app.store.get_settings()
            if not s["miniapp_enabled"]:
                raise ShopError("مینی‌اپ خاموش است.", 403)
            validated = validate_telegram_init_data(
                form.get("init_data") or form.get("initData"),
                app.bot.token(),
                max_age_seconds=int(s["miniapp_initdata_max_age_seconds"]))
            tg_user = validated["user"]
            device_id = str(form.get("device_id") or "")[:200]
            link = app.bot.link_for_telegram(tg_user["id"])
            if path == "/api/miniapp/auth":
                if not link:
                    return self.send_json(200, {
                        "ok": True, "linked": False,
                        "telegram_user": {"id": tg_user["id"],
                                          "first_name":
                                              tg_user.get("first_name") or "",
                                          "username":
                                              tg_user.get("username") or ""}})
                app.bot.remember_miniapp_device(tg_user, tg_user["id"],
                                                device_id)
                cust = app.shop.customer(link["customer_id"])
                if not cust or cust["status"] != "active":
                    raise ShopError("حساب فعال نیست.", 403)
                token, csrf = app.create_customer_session(cust["id"])
                return self.send_json(200, {
                    "ok": True, "linked": True, "token": token,
                    "csrf": csrf,
                    "customer": {"id": cust["id"],
                                 "username": cust["username"],
                                 "email": cust["email"]}})
            if path == "/api/miniapp/register":
                if not s["bot_allow_register"]:
                    raise ShopError("ثبت‌نام در مینی‌اپ خاموش است.", 403)
                cust = app.shop.register(
                    form.get("email"), form.get("password"),
                    form.get("password2"),
                    invite_code=form.get("invite_code") or "",
                    device_id=device_id or f"tg:{tg_user['id']}",
                    fingerprint=f"tg:{tg_user['id']}",
                    ip=self.client_address[0])
                app.bot.link_customer(tg_user, tg_user["id"], cust["id"],
                                      miniapp_device=device_id)
                app.bot._event("miniapp_register", tg_user["id"],
                               cust["id"])
            elif path == "/api/miniapp/login":
                if not s["bot_allow_login_link"]:
                    raise ShopError("ورود در مینی‌اپ خاموش است.", 403)
                cust = app.shop.login_customer(
                    form.get("identifier") or form.get("email"),
                    form.get("password"))
                existing = app.bot.link_for_customer(cust["id"])
                if existing and existing["telegram_user_id"] != tg_user["id"]:
                    raise ShopError("این حساب به یک تلگرام دیگر وصل است.",
                                    409)
                app.bot.link_customer(tg_user, tg_user["id"], cust["id"],
                                      miniapp_device=device_id)
                app.bot._event("miniapp_login", tg_user["id"], cust["id"])
            else:
                return self.send_json(404, {"error": "not found"})
            token, csrf = app.create_customer_session(cust["id"])
            return self.send_json(200, {
                "ok": True, "linked": True, "token": token, "csrf": csrf,
                "customer": {"id": cust["id"],
                             "username": cust["username"],
                             "email": cust["email"]}})

        # --------------------------------- section 9: reports page
        def _report_from_query(self):
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            get = lambda k: (query.get(k) or [""])[0]
            start_ts, end_ts = app.shop.report_range(
                preset=get("preset"), start=get("start"),
                end=get("end"))
            return app.shop.financial_report(start_ts, end_ts), get

        def reports_page(self, operator):
            report, get = self._report_from_query()
            sm, rng = report["summary"], report["range"]
            cur = esc(report["currency"])
            preset = get("preset") or "30d"
            presets = "".join(
                f'<a class="btn ghost" href="/reports?preset={k}">'
                f"{label}</a> "
                for k, label in (("today", "امروز"), ("7d", "۷ روز"),
                                 ("30d", "۳۰ روز"), ("90d", "۹۰ روز"),
                                 ("365d", "یک سال")))
            qs = urllib.parse.urlencode(
                {k: v for k, v in (("preset", get("preset")),
                                   ("start", get("start")),
                                   ("end", get("end"))) if v})

            def cards():
                rows = [
                    ("فروش تأییدشده ناخالص", sm["gross_sales_toman"]),
                    ("بازپرداخت", -sm["refunds_toman"]),
                    ("درآمد خالص", sm["net_revenue_toman"]),
                    ("از کیف پول مشتری‌ها", sm["wallet_used_toman"]),
                    ("کارت/درگاه", sm["card_due_toman"]),
                    ("شارژ کیف پول (پول ورودی، فروش نیست)",
                     sm["wallet_charge_cash_toman"]),
                    ("بدهی کیف پول مشتری‌ها",
                     sm["wallet_liability_toman"]),
                    ("کمیسیون در انتظار",
                     sm["commission_pending_toman"]),
                    ("کمیسیون تسویه‌شده در بازه",
                     sm["commission_settled_toman"]),
                ]
                return "".join(
                    f"<div class=card><div class=big>"
                    f"{fmt_toman(v)}</div>{esc(label)} ({cur})</div>"
                    for label, v in rows)

            def breakdown_table(title, rows, first):
                body_rows = "".join(
                    f"<tr><td>{esc(r['label'])}</td><td>{r['orders']}"
                    f"</td><td>{fmt_toman(r['gross_toman'])}</td>"
                    f"<td>{fmt_toman(r.get('wallet_toman', 0))}</td>"
                    f"<td>{fmt_toman(r.get('card_toman', 0))}</td>"
                    f"<td>{fmt_toman(r.get('refunded_toman', 0))}</td>"
                    f"</tr>" for r in rows)
                return (f"<div class=card><h3>{esc(title)}</h3>"
                        f"<div class=scroll><table><tr><th>{esc(first)}"
                        f"</th><th>سفارش</th><th>فروش</th>"
                        f"<th>از کیف پول</th><th>کارت/درگاه</th>"
                        f"<th>بازپرداخت‌شده</th></tr>{body_rows}"
                        f"</table></div></div>")

            day_rows = "".join(
                f"<tr><td>{esc(r['jalali'])}</td>"
                f"<td dir=ltr>{esc(r['date'])}</td><td>{r['orders']}"
                f"</td><td>{fmt_toman(r['gross_toman'])}</td>"
                f"<td>{fmt_toman(r['refunds_toman'])}</td>"
                f"<td>{fmt_toman(r['net_toman'])}</td></tr>"
                for r in report["by_day"])
            method_rows = "".join(
                f"<tr><td dir=ltr>{esc(r['label'])}</td>"
                f"<td>{r['orders']}</td>"
                f"<td>{fmt_toman(r['gross_toman'])}</td></tr>"
                for r in report["by_payment_method"])
            recon = report["reconciliation"]
            trial = sm["trial"]
            body = f"""<div class=card><h2>📊 گزارش مالی</h2>
            <p class=muted>بازه: {esc(rng['start_jalali'])} تا
            {esc(rng['end_jalali'])} شمسی
            (<span dir=ltr>{esc(rng['start_gregorian'])} تا
            {esc(rng['end_gregorian'])}</span> میلادی،
            {esc(rng['timezone'])}). فروش ناخالص = سفارش تأییدشده
            پس از تخفیف (کارت + سهم کیف پول)؛ شارژ کیف پول پول ورودی
            است و فروش حساب نمی‌شود تا یک تومان دو بار شمرده نشود؛
            خالص = ناخالص منهای بازپرداخت. همه از
            <a href="/settings">تنظیمات فروش</a> قابل تغییر است.</p>
            <p>{presets}</p>
            <form method=get action=/reports>
            <label>از تاریخ (میلادی)</label>
            <input type=date name=start value="{esc(get('start'))}">
            <label>تا تاریخ (میلادی)</label>
            <input type=date name=end value="{esc(get('end'))}">
            <button class=ghost>گزارش این بازه</button></form>
            <p><a class=btn href="/reports/export.xlsx?{qs}">
            دانلود اکسل (.xlsx)</a>
            <a class="btn ghost" href="/reports/export.csv?{qs}">
            دانلود CSV</a></p>
            <div class=grid>{cards()}</div>
            <p>سفارش تأییدشده: {sm['orders_approved']} —
            خریدار یکتا: {sm['unique_buyers']} —
            مشتری تازه: {sm['new_customers']} —
            میانگین سفارش: {fmt_toman(sm['average_order_toman'])}
            {cur} — تخفیف وفاداری:
            {fmt_toman(sm['loyalty_discount_toman'])} — کد تخفیف:
            {fmt_toman(sm['code_discount_toman'])} — تخفیف نماینده:
            {fmt_toman(sm['reseller_discount_toman'])}</p>
            <p>🎁 تست: داده‌شده {trial['granted']} — ردشده
            {trial['rejected']} — تبدیل به خرید
            {trial['cohort_converted']} ({trial['conversion_percent']}٪
            در {trial['window_days']} روز)</p>
            <p class={'ok' if recon['ok'] else 'bad'}>تطبیق دفتر پول:
            {'سالم ✓ جمع دفتر با موجودی‌ها و جمع تفکیک‌ها با فروش '
             'ناخالص می‌خواند' if recon['ok'] else
             'ناسازگار ✗ ' + esc(recon['wallet_problems'][:2])}</p>
            </div>
            <div class=card><h3>فروش روزانه</h3><div class=scroll>
            <table><tr><th>شمسی</th><th>میلادی</th><th>سفارش</th>
            <th>فروش</th><th>بازپرداخت</th><th>خالص</th></tr>
            {day_rows}</table></div></div>
            {breakdown_table('به تفکیک پلن', report['by_plan'], 'پلن')}
            {breakdown_table('به تفکیک نماینده',
                             report['by_reseller'], 'نماینده')}
            <div class=card><h3>به تفکیک روش پرداخت</h3>
            <div class=scroll><table><tr><th>روش</th><th>تراکنش</th>
            <th>مبلغ</th></tr>{method_rows}</table></div></div>
            {breakdown_table('به تفکیک نوع سفارش', report['by_kind'],
                             'نوع')}
            {breakdown_table('به تفکیک کانال', report['by_source_channel'],
                             'کانال')}"""
            self.page("گزارش مالی", body, operator, "/reports")

        def reports_api(self, operator, path):
            report, _get = self._report_from_query()
            stamp = report["range"]["start_gregorian"]
            if path.endswith(".csv"):
                app.store.audit(operator["username"],
                                "report.export_csv",
                                f"{report['range']['start_gregorian']}.."
                                f"{report['range']['end_gregorian']}",
                                ip=self.client_ip())
                return self.send_body(
                    200, app.shop.report_csv(report),
                    "text/csv; charset=utf-8",
                    {"Content-Disposition":
                     f"attachment; filename=sales-report-{stamp}.csv"})
            if path.endswith(".xlsx"):
                app.store.audit(operator["username"],
                                "report.export_xlsx",
                                f"{report['range']['start_gregorian']}.."
                                f"{report['range']['end_gregorian']}",
                                ip=self.client_ip())
                return self.send_body(
                    200, app.shop.report_xlsx(report),
                    "application/vnd.openxmlformats-officedocument."
                    "spreadsheetml.sheet",
                    {"Content-Disposition":
                     f"attachment; filename=sales-report-{stamp}.xlsx"})
            return self.send_json(200, {"report": report})

        # --------------------------------- section 9: backup page
        def backup_page(self, operator, message="", error=""):
            s = app.store.get_settings()
            status = app.shop.backup_schedule_status()
            records = app.shop.list_backups()
            rows = ""
            for r in records:
                download = ""
                if r["path"]:
                    download = (f"<a href='/api/backup/{r['id']}/"
                                f"download'>دانلود</a> ")
                delete = (
                    f"<form method=post action=/backup/{r['id']}/delete>"
                    f"<input type=hidden name=_csrf "
                    f"value={operator['csrf']}>"
                    f"<button class=ghost>حذف</button></form>")
                rows += (
                    f"<tr><td>{r['id']}</td><td dir=ltr>"
                    f"{esc(r['filename'])}</td><td>{esc(r['kind'])}</td>"
                    f"<td>{esc(r['status'])}</td>"
                    f"<td>{fmt_bytes(r['size_bytes'])}</td>"
                    f"<td>{fmt_ts(r['created_at'])}</td>"
                    f"<td>{esc(r['created_by'])}</td>"
                    f"<td>{download}{delete}</td></tr>")
            last = status["last_scheduled"]
            body = f"""<div class=card><h2>💾 بکاپ و بازیابی</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            <p class=muted>بکاپ کامل یعنی دیتابیس فروش + عکس رسیدها +
            پیوست تیکت‌ها + تنظیمات ربات، همه داخل یک فایل
            <b>رمزنگاری‌شده با رمز خودت</b>. بدون رمز بکاپ، بازیابی
            ممکن نیست؛ رمز را جای امن نگه دار. توکن ربات و کلید اتصال
            فقط داخل همین فایل رمزنگاری‌شده سفر می‌کنند.</p>
            <h3>بکاپ همین حالا (دانلود یک‌کلیکه)</h3>
            <form method=post action=/backup/create>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>رمز بکاپ (حداقل {s['backup_min_passphrase_length']}
            حرف)</label>
            <input name=passphrase type=password required
              autocomplete=new-password>
            <label>تکرار رمز بکاپ</label>
            <input name=passphrase2 type=password required
              autocomplete=new-password>
            <button>ساخت و دانلود بکاپ کامل</button></form>
            <h3>بکاپ خودکار روزانه</h3>
            <p>وضعیت: {'روشن' if status['enabled'] else 'خاموش'} —
            ساعت {esc(status['time'])} — رمز زمان‌بندی:
            {'تنظیم شده ✓' if status['passphrase_set'] else
             '<span class=bad>تنظیم نشده؛ پایین تنظیمش کن وگرنه بکاپ '
             'روزانه ساخته نمی‌شود</span>'} —
            نگه‌داری: {status['retention_count']} بکاپ /
            {status['retention_days']} روز
            {'— آخرین: ' + esc(last['filename']) + ' (' +
             fmt_ts(last['created_at']) + ')' if last else ''}</p>
            <form method=post action=/backup/schedule-passphrase>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>رمز بکاپ روزانه (رمزنگاری‌شده نگه داشته می‌شود و
            دیگر نشان داده نمی‌شود)</label>
            <input name=passphrase type=password required
              autocomplete=new-password>
            <button class=ghost>تنظیم رمز بکاپ روزانه</button></form>
            <form method=post action=/backup/run-scheduled>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <button class=ghost>اجرای بکاپ روزانه همین حالا
            (آزمایش)</button></form>
            <h3>بازیابی از فایل بکاپ</h3>
            <p class=warn>بازیابی، فروشگاه فعلی را با محتوای بکاپ
            جایگزین می‌کند (قبلش از وضعیت فعلی بکاپ گرفته می‌شود و
            همه نشست‌ها باطل می‌شوند). رمز اشتباه یا فایل خراب هیچ
            چیزی را تغییر نمی‌دهد. مشتری‌های پنل اصلی دست نمی‌خورند.</p>
            <form method=post enctype=multipart/form-data
              action=/backup/restore>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>فایل بکاپ (.salesbk)</label>
            <input name=backup_file type=file required>
            <label>رمز همان بکاپ</label>
            <input name=passphrase type=password required
              autocomplete=current-password>
            <label><input type=checkbox name=confirm value=1 required>
            می‌دانم فروشگاه فعلی با این بکاپ جایگزین می‌شود</label>
            <button>بازیابی</button></form></div>
            <div class=card><h3>بکاپ‌های ثبت‌شده</h3>
            <div class=scroll><table><tr><th>#</th><th>فایل</th>
            <th>نوع</th><th>وضعیت</th><th>حجم</th><th>زمان</th>
            <th>سازنده</th><th></th></tr>{rows}</table></div>
            {'<p class=muted>هنوز بکاپی ثبت نشده.</p>' if not records
             else ''}</div>"""
            self.page("بکاپ و بازیابی", body, operator, "/backup")

        def backup_api_list(self, operator):
            return self.send_json(200, {
                "schedule": app.shop.backup_schedule_status(),
                "backups": [{k: v for k, v in r.items()
                             if k != "path"}
                            for r in app.shop.list_backups()]})

        def backup_download(self, operator, record_id):
            record, data = app.shop.backup_record_file(record_id)
            app.store.audit(operator["username"], "backup.download",
                            record["filename"], ip=self.client_ip())
            return self.send_body(
                200, data, "application/octet-stream",
                {"Content-Disposition":
                 f"attachment; filename={record['filename']}"})

        def backup_submit(self, operator, form, path):
            api = path.startswith("/api/")
            actor = operator["username"]
            match = re.fullmatch(r"/(api/)?backup/(\d+)/delete", path)
            if match:
                result = app.shop.delete_backup_record(
                    int(match.group(2)), actor=actor)
                if api:
                    return self.send_json(200, {"ok": True, **result})
                return self.backup_page(operator, "بکاپ حذف شد.")
            if path.endswith("/backup/create"):
                passphrase = form.get("passphrase") or ""
                if form.get("passphrase2") is not None and \
                        passphrase != form.get("passphrase2"):
                    raise ShopError("تکرار رمز بکاپ با رمز یکی نیست.")
                made = app.shop.create_backup(
                    passphrase, kind="manual", actor=actor,
                    store_file=bool(form.get("store")))
                if api and form.get("store"):
                    return self.send_json(200, {
                        "ok": True,
                        **{k: v for k, v in made.items()
                           if k != "data"}})
                return self.send_body(
                    200, made["data"], "application/octet-stream",
                    {"Content-Disposition":
                     f"attachment; filename={made['filename']}"})
            if path.endswith("/backup/schedule-passphrase"):
                result = app.shop.set_backup_schedule_passphrase(
                    form.get("passphrase") or "", actor=actor)
                if api:
                    return self.send_json(200, result)
                return self.backup_page(
                    operator, "رمز بکاپ روزانه تنظیم شد ✓")
            if path.endswith("/backup/run-scheduled"):
                # force today's scheduled backup now (proof/operator
                # test): clear today's done-mark, run the tick with a
                # clock at/after the configured time
                tz = app.shop._report_tz()
                local = _dt.datetime.now(tz)
                day_key = f"backup-scheduled:{local.strftime('%Y-%m-%d')}"
                with app.store.lock, app.store.conn() as c:
                    c.execute("DELETE FROM bot_state WHERE key=?",
                              (day_key,))
                s = app.store.get_settings()
                try:
                    hh, mm = (int(x) for x in str(
                        s["backup_schedule_time"]).split(":"))
                except Exception:
                    hh, mm = 3, 30
                when = local.replace(hour=hh, minute=mm, second=0)
                if when > local:
                    when = local
                result = app.shop.scheduled_backup_tick(
                    int(when.timestamp()))
                if api:
                    return self.send_json(200, {"ok": bool(
                        result and result.get("ok")), "result": result})
                if result and result.get("ok"):
                    return self.backup_page(
                        operator, f"بکاپ روزانه ساخته شد: "
                                  f"{result['filename']} ✓")
                return self.backup_page(
                    operator, error="بکاپ روزانه ساخته نشد: "
                    + esc((result or {}).get("error", "نامشخص")))
            if path.endswith("/backup/restore"):
                data = form.get("backup_file")
                if not isinstance(data, (bytes, bytearray)) or not data:
                    raise ShopError("فایل بکاپ را انتخاب کن.")
                if form.get("confirm") not in ("1", "true", True):
                    raise ShopError(
                        "برای بازیابی، تأیید جایگزینی فروشگاه لازم است.")
                result = app.shop.restore_backup_in_place(
                    bytes(data), form.get("passphrase") or "",
                    actor=actor)
                manifest = result["manifest"]
                message = (
                    f"بازیابی انجام شد ✓ بکاپ {fmt_ts(manifest.get('created_at'))}"
                    f" — مشتری‌ها: {manifest.get('counts', {}).get('customers')}"
                    f" — سفارش‌ها: {manifest.get('counts', {}).get('orders')}"
                    + (f" — بکاپ قبل از بازیابی: "
                       f"{result['pre_restore_backup']}"
                       if result.get("pre_restore_backup") else "")
                    + " — همه نشست‌ها باطل شدند؛ دوباره وارد شو.")
                if api:
                    return self.send_json(200, {"ok": True,
                                                "message_fa": message,
                                                "manifest": manifest})
                return self.page(
                    "بازیابی انجام شد",
                    f"<div class=card><h2>بازیابی انجام شد ✓</h2>"
                    f"<p class=ok>{esc(message)}</p>"
                    f"<p><a class=btn href=/login>ورود دوباره</a></p>"
                    f"</div>", operator, "/backup")
            return self.send_json(404, {"error": "not found"})

        # --------------------------------- section 9: operators page
        def operators_page(self, operator, message="", error="",
                           secret_once=""):
            role = operator.get("role") or "owner"
            rows = ""
            for op in app.list_operators():
                actions = ""
                if role == "owner" and op["id"] != operator["id"]:
                    actions = f"""
                    <form method=post action=/operators/{op['id']}/update>
                    <input type=hidden name=_csrf value={operator['csrf']}>
                    <select name=role>
                    {''.join(f"<option value={r} {'selected' if op['role']==r else ''}>{esc(App.ROLE_FA[r])}</option>" for r in App.OPERATOR_ROLES)}
                    </select>
                    <label><input type=checkbox name=disabled value=1
                      {'checked' if op['disabled'] else ''}> غیرفعال</label>
                    <input name=password type=password
                      placeholder="رمز تازه (خالی=بدون تغییر)">
                    <label><input type=checkbox name=reset_totp value=1>
                    ساخت کلید دومرحله‌ای تازه</label>
                    <button class=ghost>ذخیره</button></form>
                    <form method=post
                      action=/operators/{op['id']}/revoke-sessions>
                    <input type=hidden name=_csrf value={operator['csrf']}>
                    <button class=ghost>ابطال نشست‌ها</button></form>
                    <form method=post action=/operators/{op['id']}/delete>
                    <input type=hidden name=_csrf value={operator['csrf']}>
                    <button class=ghost>حذف اپراتور</button></form>"""
                rows += (
                    f"<tr><td dir=ltr>{esc(op['username'])}</td>"
                    f"<td>{esc(op['role_fa'])}</td>"
                    f"<td>{'فعال' if op['totp_enabled'] else '—'}</td>"
                    f"<td>{'غیرفعال' if op['disabled'] else 'فعال'}</td>"
                    f"<td>{op['sessions']}</td>"
                    f"<td>{fmt_ts(op['last_login_at'])}</td>"
                    f"<td>{actions}</td></tr>")
            create = ""
            if role == "owner":
                create = f"""<div class=card><h3>ساخت اپراتور تازه</h3>
                <p class=muted>مالک همه‌چیز؛ پشتیبانی بدون دسترسی به
                پول؛ حسابدار فقط خواندن مالی. ورود دومرحله‌ای مالک
                همیشه اجباری است.</p>
                <form method=post action=/operators>
                <input type=hidden name=_csrf value={operator['csrf']}>
                <label>نام کاربری</label><input name=username required>
                <label>رمز</label>
                <input name=password type=password required>
                <label>نقش</label><select name=role>
                {''.join(f"<option value={r}>{esc(App.ROLE_FA[r])}</option>" for r in App.OPERATOR_ROLES)}
                </select>
                <button>ساخت اپراتور</button></form></div>"""
            body = f"""<div class=card><h2>👥 اپراتورها و نقش‌ها</h2>
            {'<p class=ok>' + esc(message) + '</p>' if message else ''}
            {'<p class=bad>' + esc(error) + '</p>' if error else ''}
            {('<p class=warn>کلید دومرحله‌ای (فقط همین یک‌بار نشان '
              'داده می‌شود؛ به خود اپراتور بده): <b dir=ltr>'
              + esc(secret_once) + '</b></p>') if secret_once else ''}
            <p>تو: <b dir=ltr>{esc(operator['username'])}</b> —
            {esc(App.ROLE_FA.get(role, role))}</p>
            <div class=scroll><table><tr><th>نام کاربری</th><th>نقش</th>
            <th>دومرحله‌ای</th><th>وضعیت</th><th>نشست فعال</th>
            <th>آخرین ورود</th><th></th></tr>{rows}</table></div></div>
            {create}
            <div class=card><h3>حساب خودم</h3>
            <form method=post action=/operators/self/password>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <label>رمز فعلی</label>
            <input name=current_password type=password required>
            <label>رمز تازه</label>
            <input name=password type=password required>
            <button class=ghost>تغییر رمز (نشست‌های دیگر باطل می‌شوند)
            </button></form>
            <form method=post action=/operators/self/revoke-others>
            <input type=hidden name=_csrf value={operator['csrf']}>
            <button class=ghost>ابطال نشست‌های دیگر خودم</button>
            </form></div>"""
            self.page("اپراتورها و نقش‌ها", body, operator, "/operators")

        def operators_submit(self, operator, form, path):
            api = path.startswith("/api/")
            actor = operator["username"]
            if path.endswith("/operators/self/password"):
                row = app._operator_row(operator["id"])
                if not check_password(form.get("current_password") or "",
                                      row["password_hash"]):
                    raise ShopError("رمز فعلی درست نیست.", 401)
                s = app.store.get_settings()
                if len(form.get("password") or "") < int(
                        s["operator_password_min_length"]):
                    raise ShopError("رمز تازه کوتاه است.")
                with app.store.lock, app.store.conn() as c:
                    c.execute("UPDATE operators SET password_hash=?"
                              " WHERE id=?",
                              (hash_password(form["password"]),
                               operator["id"]))
                app.revoke_operator_sessions(
                    operator["id"], actor,
                    keep_token_hash=operator.get("_token_hash", ""))
                app.store.audit(actor, "operator.password_change",
                                ip=self.client_ip())
                if api:
                    return self.send_json(200, {"ok": True})
                return self.operators_page(
                    operator, "رمز عوض شد و نشست‌های دیگر باطل شدند ✓")
            if path.endswith("/operators/self/revoke-others"):
                result = app.revoke_operator_sessions(
                    operator["id"], actor,
                    keep_token_hash=operator.get("_token_hash", ""))
                if api:
                    return self.send_json(200, {"ok": True, **result})
                return self.operators_page(
                    operator, f"{result['revoked']} نشست دیگر باطل شد.")
            if path in ("/operators", "/api/operators"):
                result = app.create_operator(
                    form.get("username"), form.get("password"),
                    form.get("role"), actor)
                if api:
                    return self.send_json(201, {"ok": True,
                                                "operator": result})
                return self.operators_page(
                    operator, f"اپراتور {result['username']} ساخته شد ✓",
                    secret_once=result.get("totp_secret_once", ""))
            match = re.fullmatch(
                r"/(api/)?operators/(\d+)/(update|delete|"
                r"revoke-sessions)", path)
            if match:
                target_id, action = int(match.group(2)), match.group(3)
                if action == "delete":
                    result = app.delete_operator(
                        target_id, actor, actor_id=operator["id"])
                elif action == "revoke-sessions":
                    result = app.revoke_operator_sessions(
                        target_id, actor)
                else:
                    result = app.update_operator(
                        target_id, actor, role=form.get("role"),
                        disabled=form.get("disabled") in
                        ("1", "true", True)
                        if "disabled" in form else None,
                        password=form.get("password") or None,
                        reset_totp=form.get("reset_totp") in
                        ("1", "true", True))
                if api:
                    return self.send_json(200, {"ok": True, **result})
                return self.operators_page(
                    operator, "انجام شد ✓",
                    secret_once=result.get("totp_secret_once", ""))
            return self.send_json(404, {"error": "not found"})

        # --------------------------------- section 9: audit page
        def _audit_rows(self, limit=200):
            query = urllib.parse.parse_qs(
                urllib.parse.urlparse(self.path).query)
            get = lambda k: (query.get(k) or [""])[0]
            clauses, args = [], []
            if get("actor"):
                clauses.append("actor LIKE ?")
                args.append(f"%{get('actor')}%")
            if get("action"):
                clauses.append("action LIKE ?")
                args.append(f"%{get('action')}%")
            where = (" WHERE " + " AND ".join(clauses)) if clauses \
                else ""
            with app.store.conn() as c:
                rows = [dict(r) for r in c.execute(
                    f"SELECT * FROM audit{where} ORDER BY id DESC"
                    f" LIMIT ?", (*args, limit))]
            return rows, get

        def audit_page(self, operator):
            rows, get = self._audit_rows()
            body_rows = "".join(
                f"<tr><td>{r['id']}</td><td>{fmt_ts(r['created_at'])}"
                f"<br><span class=muted>{esc(jalali(r['created_at']))}"
                f"</span></td><td dir=ltr>{esc(r['actor'])}</td>"
                f"<td dir=ltr>{esc(r['action'])}</td>"
                f"<td>{esc(r['detail'])}</td></tr>" for r in rows)
            body = f"""<div class=card><h2>🧾 لاگ ممیزی</h2>
            <p class=muted>همه اعمال اپراتور و سیستم این‌جا ثبت
            می‌شود؛ رمز و توکن هرگز داخل لاگ نمی‌آید.</p>
            <form method=get action=/audit>
            <label>انجام‌دهنده</label>
            <input name=actor value="{esc(get('actor'))}">
            <label>عمل</label>
            <input name=action value="{esc(get('action'))}">
            <button class=ghost>فیلتر</button>
            <a class="btn ghost" href="/audit/export.csv?actor={esc(get('actor'))}&action={esc(get('action'))}">
            دانلود CSV</a></form>
            <div class=scroll><table><tr><th>#</th><th>زمان</th>
            <th>انجام‌دهنده</th><th>عمل</th><th>جزئیات</th></tr>
            {body_rows}</table></div></div>"""
            self.page("لاگ ممیزی", body, operator, "/audit")

        def audit_api(self, operator, path):
            rows, _get = self._audit_rows(limit=1000)
            if path.endswith(".csv"):
                buf = io.StringIO()
                writer = csv.writer(buf)
                writer.writerow(["id", "created_at", "jalali",
                                 "actor", "action", "detail"])
                for r in rows:
                    writer.writerow([r["id"], r["created_at"],
                                     jalali(r["created_at"]),
                                     r["actor"], r["action"],
                                     r["detail"]])
                return self.send_body(
                    200, b"\xef\xbb\xbf" + buf.getvalue().encode(),
                    "text/csv; charset=utf-8",
                    {"Content-Disposition":
                     "attachment; filename=sales-audit.csv"})
            return self.send_json(200, {"audit": rows})

        def customer_export_download(self, operator, customer_id):
            data = app.shop.customer_data_export(customer_id)
            app.store.audit(operator["username"],
                            "customer.data_export",
                            f"customer={customer_id}",
                            ip=self.client_ip())
            return self.send_body(
                200, json.dumps(data, ensure_ascii=False,
                                indent=1).encode(),
                "application/json; charset=utf-8",
                {"Content-Disposition":
                 f"attachment; filename=customer-{customer_id}-"
                 f"export.json"})

        def customer_delete_submit(self, operator, form, path):
            customer_id = int(re.search(r"/customers/(\d+)/", path)
                              .group(1))
            result = app.shop.delete_customer_account(
                customer_id, actor=operator["username"],
                reason=form.get("reason", ""),
                force=form.get("force") in ("1", "true", True))
            if path.startswith("/api/"):
                return self.send_json(200, {"ok": True, **result})
            return self.customers_page(operator)


        def api_status(self):
            conn = app.store.connection() or {}
            self.send_json(200, {"version": VERSION,
                                 "paired": bool(conn.get("main_panel_url")),
                                 "main_panel_url": conn.get("main_panel_url"),
                                 "last_sync_at": conn.get("last_sync_at"),
                                 "last_sync_ok": bool(conn.get("last_sync_ok")),
                                 "last_error": conn.get("last_error")})

        def api_connection(self):
            conn = app.store.connection() or {}
            self.send_json(200, {
                "main_panel_url": conn.get("main_panel_url"),
                "fingerprint": conn.get("fingerprint"),
                "paired_at": conn.get("paired_at"),
                "last_sync_at": conn.get("last_sync_at"),
                "last_sync_ok": bool(conn.get("last_sync_ok")),
                "last_error": conn.get("last_error"),
                "services": json.loads(conn.get("services_json") or "[]")})

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sales panel")
    parser.add_argument("--config", default=os.environ.get("SALES_CONFIG", ""))
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--bind", default="")
    parser.add_argument("--data-dir", default="")
    parser.add_argument(
        "--restore-backup", default="",
        help="restore an encrypted .salesbk into --data-dir and exit; "
             "passphrase from SALES_BACKUP_PASSPHRASE env (never argv)")
    args = parser.parse_args(argv)
    if args.restore_backup:
        passphrase = os.environ.get("SALES_BACKUP_PASSPHRASE", "")
        if not passphrase:
            parser.error("SALES_BACKUP_PASSPHRASE env is required")
        target = Path(args.data_dir or
                      str(Path(__file__).parent / "data"))
        # a throwaway store only to reuse validation; target untouched
        # until the backup decrypts + verifies clean
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            shop = Shop(Store(Path(tmp)), Worker(Store(Path(tmp))))
            result = shop.restore_backup_to_dir(
                Path(args.restore_backup).read_bytes(), passphrase,
                target)
        print(json.dumps({"restored": True,
                          "target_dir": str(target),
                          "manifest": result["manifest"]},
                         ensure_ascii=False))
        return
    config = {"port": 8643, "bind": "0.0.0.0",
              "data_dir": str(Path(__file__).parent / "data")}
    if args.config and Path(args.config).exists():
        config.update(json.loads(Path(args.config).read_text()))
    if args.port:
        config["port"] = args.port
    if args.bind:
        config["bind"] = args.bind
    if args.data_dir:
        config["data_dir"] = args.data_dir
    app = App(config)
    server = SalesHTTPServer((config["bind"], int(config["port"])),
                             make_handler(app))
    if config.get("tls_cert") and config.get("tls_key"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(config["tls_cert"], config["tls_key"])
        server.ssl_context = ctx
    app.worker.start()
    print(f"sales-panel {VERSION} listening on {config['bind']}:{config['port']}",
          flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
