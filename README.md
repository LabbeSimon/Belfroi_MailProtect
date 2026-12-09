# Belfroi Mail Protect

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Telemetry: none](https://img.shields.io/badge/telemetry-none-brightgreen.svg)](#privacy)
[![Python 3 stdlib](https://img.shields.io/badge/python-3%20stdlib%20only-informational.svg)](THIRD_PARTY.md)
[![PHP 8](https://img.shields.io/badge/php-8%2B-777bb4.svg)](THIRD_PARTY.md)

Belfroi Mail Protect (BMP) is a challenge-response anti-spam layer for self-hosted mail servers running
**Postfix + Dovecot (Pigeonhole) + rspamd**. Mail from people you already correspond with goes straight to
the inbox. Mail from unknown senders is held in a `Quarantaine` folder, and the sender is asked once to
confirm they are a human. Nothing is ever deleted.

It is developed by Simon Labbé for [Sapense](https://sapense.fr) as part of the **Belfroi** security suite, and runs in production on our own mail servers.

## Features

- **Challenge for unknown senders.** An unknown but *authenticated* sender (SPF, DKIM or DMARC pass) gets a
  short message, sent from the protected address itself, with a link to a confirmation page (browser
  proof-of-work, never validated by a plain GET, so link scanners cannot solve it). Once confirmed, the
  sender is allowed and every held message from them is moved to the inbox.
- **Quarantine, not deletion.** Held mail is filed into a `Quarantaine` IMAP folder, visible in any mail
  client, and listed on the dashboard with *Deliver*, *Allow* and *Block* buttons.
- **Spam held by Protect.** Messages rspamd flags as spam (`X-Spam: Yes`) are held with the reason *spam*,
  unless they come from an allowed correspondent that also passes authentication.
- **Transactional robots pass.** Automated mail (no-reply addresses, `List-Id`, `Auto-Submitted`,
  `Precedence: bulk`…) never receives a challenge. If its subject looks transactional (code, order,
  invoice, delivery, appointment…, configurable regex), it is delivered; other automated mail
  (newsletters) is held.
- **"Why is this in my inbox" banner.** Every delivered message from a protected mailbox gets a small
  banner at the top, in the spirit of Outlook's safety tips: *known correspondent*, *trusted domain*,
  *internal message*, *automated message from a sender you don't know yet, check before clicking*,
  *sender not authenticated*… Plain-text mail gets a clean HTML version. Signed or encrypted mail
  (S/MIME, PGP) is left byte-for-byte intact. French and English.
- **Learns your correspondents.** Every address you write to (the `Sent` folder) becomes allowed. On first
  run, senders already filed in your existing folders are imported too.
- **Trusted domains.** Domains of your own organization pass directly (still subject to DMARC: a message
  failing DMARC for a trusted domain is held as *spoof*).
- **Internal mail.** Mail submitted through your own MTA (authenticated submission `ESMTPSA`, localhost,
  local `sendmail`) is recognized from the topmost `Received` headers, which outside senders cannot forge.
- **Safe preview of held mail.** Tap a held message to read it before deciding: plain text first, then an
  optional formatted version rebuilt from an allow-list and shown in a script-less sandboxed iframe. No
  remote image or tracking pixel is ever loaded, links are disarmed (real domain highlighted, deceptive
  links flagged, confirmation before opening), attachments are described and flagged but never served,
  and SPF / DKIM / DMARC, rspamd and BMP reasons are shown. Opening a preview neither releases the message
  nor marks it as read.
- **Daily digest.** Once a day, the mailbox owner gets a summary of what was held in the last 24 h (spam is
  only counted, not listed).
- **Observation mode.** Everything is delivered and the dashboard shows what *would* have been held. The
  service also falls back to observation automatically while the public challenge page is unreachable.
- **rspamd integration.** Known correspondents and allowed domains are exported to rspamd maps, and lower
  the spam score only when DMARC passes. Extra rules catch brand impersonation in display names and
  French-language scams sent from foreign domains.

## How delivery works

```
 Internet ──► Postfix ──milter──► rspamd (X-Spamd-Result, X-Spam)
                │
                ▼ LMTP
             Dovecot ── sieve_before:  spam-to-folder.sieve   (unprotected mailboxes: spam → Junk)
                     └─ sieve_before2: belfroi-protect.sieve    (protected mailboxes only)
                                         │
                                         ▼  execute :pipe
                                     bmp-check ──► verdict|reason|auth|seen|domain
                                         │            (writes messages / challenges to SQLite)
                     ┌───────────────────┴──────────────────┐
                     ▼                                      ▼
            "quarantine…" → fileinto Quarantaine     "allow|…" → filter bmp-banner → INBOX
                                                                 (X-Spam: Yes → Junk)

 belfroi-mailprotect (root service, every few seconds)
   ├─ checks https://<public_host>/health        (unreachable → observation mode)
   ├─ sends pending challenges (rate-limited)    ← sender solves it on /c/<token>
   ├─ runs dashboard jobs (deliver / allow / block) with doveadm move
   ├─ learns correspondents from Sent           → bmp-rspamd-export → rspamd maps
   └─ sends the daily digest

 Web dashboard (PHP)  ── sign-in with Rayor Connect ── reads SQLite, queues jobs
```

Decision order in `bmp-check`, for a protected mailbox:

| Condition | Verdict | Reason |
|---|---|---|
| Empty envelope sender (bounce) | allow | `bounce` |
| Sender or domain blocked | quarantine | `blocked` |
| rspamd says spam, unless allowed **and** authenticated | quarantine | `spam` |
| Allowed sender/domain, trusted domain, or own address | allow (quarantine `spoof` if DMARC fails) | `known` |
| Automated sender, transactional subject | allow | `automated` |
| Automated sender, other subject | quarantine (no challenge) | `automated` |
| DMARC fails | quarantine (no challenge) | `spoof` |
| Anything else | quarantine (challenge if authenticated) | `unknown` |

**Golden rule:** any error (unreadable config, missing database, crash) means the message is delivered
untouched. A message delivered by mistake is better than a message lost.

## Sign-in with Rayor Connect

The dashboard has no local accounts and no passwords: sign-in always goes through
[Rayor Connect](https://connect.rayor.fr), a free single sign-on service hosted in France. This is a
deliberate part of the project, not an option:

- your instance never stores a password, so there is nothing to leak or reset;
- there is no client secret to manage: the client ID is simply your instance's public domain, and Rayor
  Connect only redirects back to that domain over HTTPS;
- only the account's e-mail address is used (scopes `openid profile email`); it is matched against the
  `owners` list in your configuration to decide which mailboxes it may manage;
- Rayor Connect is how the project is sustained: every BMP instance brings users to it.

Create a free account on Rayor Connect with the address you list in `owners`, and that is all.

## Requirements

- Postfix, delivering to Dovecot over **LMTP** (Dovecot adds its own `Received` header, which the internal
  mail detection relies on).
- Dovecot 2.3 with **Pigeonhole** and the **extprograms** plugin (`vnd.dovecot.execute`,
  `vnd.dovecot.filter`).
- rspamd as a Postfix milter, with `extended_spam_headers = true`.
- Python 3 (standard library only).
- PHP 8 with the SQLite3 extension, behind any web server with HTTPS.
- The protected domains must be DKIM-signed by this server and allowed by their SPF record: challenges
  are sent *from* the protected address.

Step-by-step instructions: [docs/install.md](docs/install.md). All settings:
[docs/configuration.md](docs/configuration.md).

## Known risk of challenge-response systems

Challenge-response anti-spam has a well-known flaw: spam usually carries a forged sender, so naive systems
send challenges to innocent third parties (backscatter), which hurts the server's reputation. BMP limits
this as follows:

- a challenge is sent **only if the sender is authenticated** (DMARC or DKIM pass, or SPF pass with an
  aligned envelope sender); unauthenticated or spoofed mail is held silently;
- **at most one challenge per sender and per mailbox every 7 days** (`challenge_dedup_days`), and a global
  hourly cap (`challenges_per_hour`);
- **never to automated senders** (no-reply, mailing lists, `Auto-Submitted`…) nor to bounces;
- challenges carry `Auto-Submitted: auto-replied` and `X-Auto-Response-Suppress: All` to avoid loops.

It remains a trade-off: a legitimate first-time sender has to click once, and an authenticated spammer
on a compromised account can still receive one challenge. Keep the observation mode on for a few days
before enabling protection, and check the dashboard.

## Privacy

No telemetry, no analytics, no external calls except the ones you would expect: sending challenges and
digests through your own MTA, the health check of your own public page, and the Rayor Connect sign-in.
The database keeps sender, subject, Message-ID and verdict, plus a two-line excerpt of each held message for
the quarantine list. When you open a preview, its sanitized content is stored for a few hours, then deleted.
The preview service has no network access.

## Repository layout

```
delivery/   bmp-check (verdict) and bmp-banner (banner filter), run by Dovecot
service/    belfroi-mailprotect background service, bmp-preview (safe preview) and the SQLite schema
web/        PHP dashboard and challenge page
sieve/      Dovecot snippet and example generated sieve scripts
rspamd/     rspamd rules, multimap/composites/settings, brand maps, correspondents export
tools/      bmp-gen-sieve (sieve scripts from the config), bmp-init-db
systemd/    unit files for the services and the rspamd export timer
docs/       installation and configuration
rust/       Rust ports (see below)
tests/      unittest suite, runs without any mail server
```

Run the tests with `python3 -m unittest discover -s tests`.

## Rust rewrite (in progress)

BMP is being ported to Rust progressively, one component at a time, with the help of an AI assistant.
The Python implementations remain in the repository and supported: each Rust port reads the same
configuration and database, and is validated by the same test suite as the Python code it replaces.

Ported so far:

- `bmp-check` and `bmp-banner`: the `bmp` binary in `rust/` (`bmp check`, `bmp banner`). Installed under
  the names `bmp-check` and `bmp-banner`, it is a drop-in replacement for the scripts (see
  [docs/install.md](docs/install.md)). It takes about 3 ms per message instead of about 50 ms.

Build it with `cargo build --release` in `rust/` (Rust 1.80 or later and a C compiler, SQLite is bundled),
then run the suite against it with `BMP_IMPL=rust python3 -m unittest discover -s tests`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Copyright 2026 Simon Labbé.
Third-party software is required but not redistributed, see [THIRD_PARTY.md](THIRD_PARTY.md).
