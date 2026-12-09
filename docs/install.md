# Installation

This guide assumes a working Postfix + Dovecot + rspamd server on Debian or Ubuntu, delivering mail to
Dovecot over LMTP, with rspamd plugged into Postfix as a milter. Paths are the Debian defaults; adapt them
if yours differ. All commands run as root from a clone of this repository.

## 1. Packages

```sh
apt install dovecot-sieve dovecot-lmtpd python3 php-fpm php-sqlite3 sqlite3
```

Check that Dovecot is 2.3 with Pigeonhole and that the `sieve_extprograms` plugin is available:

```sh
dovecot --version
ls /usr/lib/dovecot/modules/sieve/ | grep extprograms
```

## 2. Configuration file

```sh
install -d -m 755 /etc/belfroi-mail-protect
install -m 644 config.example.json /etc/belfroi-mail-protect/config.json
editor /etc/belfroi-mail-protect/config.json
```

Set at least `public_host`, `protected_mailboxes`, `owners`, `trusted_domains`, `mta_hostnames` (the value
of `postconf -h myhostname`, plus any other host name your Postfix uses) and `from_address`. Every key is
described in [configuration.md](configuration.md).

## 3. Database

The database is written by three users: the web server (dashboard, challenge page), the Dovecot delivery
user (`bmp-check`) and root (the service). Give the directory to the web user and to the group of the
delivery user, with the setgid bit so new files (WAL journal) keep the group:

```sh
install -d -m 2770 -o www-data -g mail /var/lib/belfroi-mail-protect
python3 tools/bmp-init-db --config /etc/belfroi-mail-protect/config.json
chown www-data:mail /var/lib/belfroi-mail-protect/bmp.db
chmod 660 /var/lib/belfroi-mail-protect/bmp.db
```

Replace `mail` with the primary group of the user Dovecot delivers as (`mail_uid` / `mail_gid`, often
`vmail`). A new database starts in **observation** mode.

## 4. Delivery scripts and sieve

```sh
install -m 755 delivery/bmp-check delivery/bmp-banner /usr/lib/dovecot/sieve/
python3 tools/bmp-gen-sieve --config /etc/belfroi-mail-protect/config.json
sievec /usr/lib/dovecot/sieve/belfroi-protect.sieve
sievec /usr/lib/dovecot/sieve/spam-to-folder.sieve
```

Optionally, use the Rust build of the two delivery helpers instead of the Python scripts: same arguments,
output, configuration and database, about 3 ms per message instead of about 50 ms. It needs Rust 1.80 or
later and a C compiler (SQLite is bundled). The binary picks its role from the name it is called by:

```sh
(cd rust && cargo build --release --locked)
install -m 755 rust/target/release/bmp /usr/lib/dovecot/sieve/bmp-check
install -m 755 rust/target/release/bmp /usr/lib/dovecot/sieve/bmp-banner
```

To go back, install the Python scripts again with the first command above.

Then add the Dovecot settings from [`sieve/95-belfroi-mail-protect.conf`](../sieve/95-belfroi-mail-protect.conf)
to `/etc/dovecot/conf.d/` (merge them with `90-sieve.conf` and `90-sieve-extprograms.conf` if you already
set `sieve_plugins`, `sieve_global_extensions`, `sieve_before`…), and reload:

```sh
doveconf -n | grep -E 'sieve_(before|plugins|global_extensions|execute|filter)'
doveadm reload
```

Notes:

- `spam-to-folder.sieve` files spam into `Junk` for mailboxes that are **not** protected. If you already
  have such a rule, remove it: for protected mailboxes, spam must reach `bmp-check` first.
- Keep `lmtp_add_received_header = yes` (the default): internal mail detection only trusts the two
  topmost `Received` headers, which must be Dovecot's and your Postfix's.
- If you run a content filter that re-injects mail through `127.0.0.1` (amavis style), every message would
  look internal. BMP expects rspamd as a milter.
- Every time you change `protected_mailboxes`, run `bmp-gen-sieve` and `sievec` again.

## 5. rspamd

```sh
install -d /etc/rspamd/local.d/maps
install -m 644 rspamd/maps/marques-usurpees.map rspamd/maps/marques-domaines.map /etc/rspamd/local.d/maps/
for m in correspondants domaines-importants phish_domains; do
  [ -e /etc/rspamd/local.d/maps/$m.map ] || install -m 644 /dev/null /etc/rspamd/local.d/maps/$m.map
done
```

Merge the files of `rspamd/local.d/` into `/etc/rspamd/local.d/` (append to your existing
`multimap.conf`, `composites.conf`, `settings.conf` instead of overwriting them), and copy
`rspamd/rspamd.local.lua` to `/etc/rspamd/rspamd.local.lua` (or append it). `milter_headers.conf` must
contain `extended_spam_headers = true;`: `bmp-check` reads the `X-Spamd-Result` header.

```sh
rspamadm configtest && systemctl reload rspamd
install -m 755 rspamd/bmp-rspamd-export /usr/local/sbin/
install -m 644 systemd/bmp-rspamd-export.service systemd/bmp-rspamd-export.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now bmp-rspamd-export.timer
```

The rules in `rspamd.local.lua` target French-speaking mailboxes (French text sent from a domain of a
non-French-speaking country, cheap TLDs, `Display_Name_With_Underscores`). Drop them if that does not fit
your users.

## 6. Background service

```sh
install -m 755 service/belfroi-mailprotect /usr/local/sbin/
install -m 644 systemd/belfroi-mailprotect.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now belfroi-mailprotect
tail -f /var/log/belfroi-mailprotect.log
```

On first start it imports, for each protected mailbox, every address found in `Sent` and in the other
folders (except Junk, Trash and the quarantine) as allowed correspondents. This can take a few minutes on
large mailboxes.

Challenges are sent **from the protected address**: its domain must be DKIM-signed by this server and its
SPF record must allow it, otherwise they will fail DMARC at the recipient.

### Preview service

`bmp-preview` builds the safe preview shown when you open a held message on the dashboard, and the
two-line excerpt of each message in the quarantine list. It runs as the Dovecot delivery user, reads the
message file directly from the quarantine folder (no IMAP access: flags are never touched, the message is
neither released nor marked as read) and has no network access at all.

```sh
install -m 755 service/bmp-preview /usr/local/sbin/
install -m 644 systemd/bmp-preview.service /etc/systemd/system/
editor /etc/systemd/system/bmp-preview.service   # User/Group = mail_uid/mail_gid, ReadWritePaths = database dir
systemctl daemon-reload && systemctl enable --now bmp-preview
journalctl -u bmp-preview -f
```

Set `maildir` in the configuration to match Dovecot's `mail_location` (Maildir++ layout only). To check a
message by hand: `bmp-preview --file message.eml` prints the preview as JSON.

What the preview does:

- plain text first; the formatted version is rebuilt server-side from an allow-list of tags, attributes
  and CSS properties (no script, form, frame, object, `<style>` block or `url()`), then shown in an
  iframe with an empty `sandbox` attribute, served with `Content-Security-Policy: sandbox;
  default-src 'none'; img-src data:` — even opened alone, it cannot run code or load anything;
- no remote image or resource is ever loaded, not even through a server-side proxy: fetching it would
  still tell the sender the address is live. Only images embedded in the message (`cid:`) are shown;
- links are disarmed: hovering or tapping one shows its real target, the real domain is highlighted, and
  deceptive links are flagged (text showing another domain, punycode, IP address, `user@host` trick,
  URL shorteners). Opening one requires a confirmation and uses `noopener,noreferrer`;
- attachments are described (name, type, size) and never served; dangerous ones are flagged: executables
  and scripts, double extensions, right-to-left override in the name, content not matching the
  extension, HTML/SVG pages, Office macros, password-protected archives, dangerous files inside archives,
  PDF with JavaScript;
- headers that matter: display name and real address, Return-Path, Reply-To, SPF / DKIM / DMARC and the
  rspamd score with its main symbols, and the reason BMP held the message;
- the full preview is deleted from the database after a few hours; only the excerpt is kept while the
  message is held.

## 7. Web dashboard

Copy `web/` (including `.htaccess`) to a document root served over HTTPS at `public_host`:

```sh
install -d /srv/belfroi-mail-protect
cp -r web/. /srv/belfroi-mail-protect/
```

If you use `open_basedir` (for instance through `.user.ini`, see `web/.user.ini.example`), it must
include the web root, the database directory and `/etc/belfroi-mail-protect/`.

Routes: `/c/<token>` → `c.php`, `/health` → `health.php`, `/app`, `/login`, `/logout`, `/apercu` →
`<name>.php`. `lib.php` and `lib-apercu.php` must not be served. With Apache, the provided `.htaccess` does it (`AllowOverride All`). With
nginx:

```nginx
server {
    listen 443 ssl;
    server_name protect.example.org;
    root /srv/belfroi-mail-protect;
    index index.php;

    location ~ ^/(lib(-apercu)?\.php|\.ht|\.user\.ini) { return 404; }
    location ~ \.(sql|db|bak|log)$ { return 404; }
    rewrite ^/c/([A-Za-z0-9_-]{16,64})/?$ /c.php?t=$1 last;
    rewrite ^/health/?$ /health.php last;
    rewrite ^/(app|login|logout|apercu)/?$ /$1.php last;

    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
    }
}
```

Check that `https://protect.example.org/health` answers `bmp-ok`: until it does, the service keeps every
mailbox in observation mode.

## 8. Sign in and enable protection

1. Create a free [Rayor Connect](https://connect.rayor.fr) account with an address listed in `owners`.
2. Open `https://protect.example.org/app` and sign in.
3. Leave the observation mode on for a few days and check the *Activity* tab: what would have been held,
   and why.
4. Switch to *Protection* in the *Settings* tab.

## Updating

Reinstall the changed files, then `systemctl restart belfroi-mailprotect bmp-preview`. Run `tools/bmp-init-db`
again after an update: it adds the new tables (such as `previews`) without touching existing data. If `protected_mailboxes` or the
folder names changed, run `bmp-gen-sieve` and `sievec` again. Configuration changes are picked up by the
service and by every delivery without a restart.

## Uninstalling

Remove `sieve_before2` (and the protected list in `spam-to-folder.sieve`) from Dovecot first, then stop the
service. Held messages stay in the `Quarantaine` folder of each mailbox.
