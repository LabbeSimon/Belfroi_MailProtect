# Configuration

Every component reads the same file: `/etc/belfroi-mail-protect/config.json` (override with the
`BMP_CONFIG` environment variable). It contains no secret, but it must be readable by:

- the Dovecot delivery user (`bmp-check`, `bmp-banner`),
- the web server user (PHP dashboard), and allowed by `open_basedir` if you use it,
- root (`belfroi-mailprotect`, `bmp-rspamd-export`, `bmp-gen-sieve`).

`0644 root:root` is fine. JSON has no comments, so every key is described below. Start from
[`config.example.json`](../config.example.json).

```jsonc
{
  // Public domain of the dashboard and challenge pages, without scheme.
  // Also the Rayor Connect client_id: sign-in redirects to https://<public_host>/login.
  "public_host": "protect.example.org",

  // Name shown in the banner ("Example ecosystem (example.org)", "internal message from the Example
  // server") and in the page footer. Empty = neutral wording.
  "organization": "Example",

  // SQLite database shared by all components (see docs/install.md for permissions).
  "database": "/var/lib/belfroi-mail-protect/bmp.db",

  // Maildir of a mailbox, as in Dovecot's mail_location (%d = domain, %n = local part, %u = full
  // address). Only bmp-preview uses it, to read held messages from the quarantine folder
  // (Maildir++ layout: <maildir>/.<quarantine folder>/{cur,new}).
  "maildir": "/var/vmail/%d/%n",

  // The only list of protected mailboxes (Dovecot usernames, lower case).
  // After editing it, run tools/bmp-gen-sieve then sievec. The service picks it up by itself.
  "protected_mailboxes": ["contact@example.org", "alice@example.org"],

  // Rayor Connect account e-mail -> mailboxes this account may manage on the dashboard.
  "owners": {
    "alice@example.org": ["contact@example.org", "alice@example.org"]
  },

  // Domains that are trusted for every protected mailbox (your own organization).
  // A subdomain is NOT included automatically: list it explicitly.
  // DMARC still applies: a trusted domain failing DMARC is held as "spoof".
  "trusted_domains": ["example.org", "example.net"],

  // Host names your Postfix writes in its Received headers ("by <host> (Postfix)").
  // Used to recognize internal mail: ESMTPSA submission, localhost, local sendmail ("from userid").
  "mta_hostnames": ["mail.example.org"],

  // Sender of the daily digests and of the access-request notifications.
  // Challenges are sent from the protected mailbox itself.
  "from_address": "no-reply@example.org",

  // Hour (server local time, 0-23) after which the daily digest is sent.
  "digest_hour": 9,

  // One pending challenge per sender and mailbox within this window (days).
  "challenge_dedup_days": 7,
  // Validity of a challenge link (days); pending challenges older than this expire.
  "challenge_valid_days": 14,
  // Global cap on challenges sent per hour, all mailboxes together.
  "challenges_per_hour": 20,

  // Add the "why is this in my inbox" banner to delivered mail (applied by bmp-gen-sieve).
  "banner": true,
  // Banner language: "fr" (default) or "en".
  "banner_language": "fr",

  // Python regular expression (case-insensitive) matched against the subject of automated mail.
  // Match = delivered without challenge, no match = held. Empty = built-in French/English list
  // (code, verification, password, order, invoice, payment, delivery, appointment, ticket…).
  "transactional_regex": "",

  // IMAP folder names. "quarantine" is created on first use.
  "folders": {
    "quarantine": "Quarantaine",
    "junk": "Junk",
    "sent": "Sent",
    "trash": "Trash"
  },

  // Time zone used to display dates on the dashboard.
  "timezone": "Europe/Paris",

  // Product landing page with an access-request form on "/". false = "/" redirects to the dashboard.
  "landing_page": false,
  // Landing page only: mailbox whose 30-day aggregate counters are shown publicly ("" = hidden).
  "public_stats_mailbox": "",
  // Landing page only: where access requests are e-mailed ("" = stored in the database only).
  "leads_to": "",
  // "Protect your mailbox too" link in challenge e-mails and on the challenge page.
  // "" = no promotional block (or "/?ref=defi" on your own landing page if landing_page is true).
  "promo_url": "",

  "log_file": "/var/log/belfroi-mailprotect.log",
  "sendmail": "/usr/sbin/sendmail",
  // Where bmp-gen-sieve writes the scripts (must match sieve_before / sieve_before2 in Dovecot).
  "sieve_dir": "/usr/lib/dovecot/sieve",
  // Where bmp-rspamd-export writes correspondants.map and domaines-importants.map.
  "rspamd_maps_dir": "/etc/rspamd/local.d/maps"
}
```

## Runtime settings (database)

A few values change at runtime and live in the `settings` table rather than in the file:

| Key | Meaning |
|---|---|
| `mode` | `protect` or `observe`, switched from the dashboard (*Settings* tab). Applies to all mailboxes of the instance. `bmp-init-db` starts in `observe`. |
| `https_ok` | `1` when `https://<public_host>/health` answered during the last minute. Protection is only effective when `mode = protect` **and** `https_ok = 1`. |
| `learned_at:<mailbox>` | Last correspondents import (absent = full import of all folders on next run). |
| `digest_at:<mailbox>` | Date of the last digest. |

Older installations kept the list of protected mailboxes in a `protected` setting: it is no longer read.
