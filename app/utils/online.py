"""The ONE online-presence window (Rebecca-parity item 6).

Presence evidence (the multi-core collect snapshot + ``online_at``
touches) is refreshed by the collect pass every
``review_interval_seconds`` (30 s by default). A 90 s window kept a
disconnected user "online" for up to a minute and a half after the
snapshot had already dropped them — the count visibly lagged reality
(Rebecca's window is ~20 s). 30 s matches the collect cadence: a user
who disconnects right after a collect decays within one cycle, and a
user who stays connected is re-touched by the next collect before the
window lapses. Every online surface (dashboard totals, users list,
presence dots, portal/app profile, legacy system count) reads this
constant so the numbers can never disagree with each other.
"""

ONLINE_WINDOW_SECONDS = 30
