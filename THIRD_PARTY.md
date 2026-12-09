# Third-party software

This repository redistributes **no third-party code**: no vendored library, no bundled font, no
JavaScript or CSS framework, no binary. The Python scripts use only the Python standard library, the PHP
site uses only PHP's bundled extensions, and the challenge page uses the browser's built-in Web Crypto API.

The brand lists in `rspamd/maps/` are plain lists of brand names and their official domains, written for
this project.

## Required software (installed separately)

| Software | Role | License |
|---|---|---|
| [Postfix](https://www.postfix.org/) | MTA, sends challenges and digests | IBM Public License 1.0 or Eclipse Public License 2.0 |
| [Dovecot](https://www.dovecot.org/) 2.3 | IMAP, LMTP delivery, `doveadm` | MIT and LGPL-2.1 |
| [Pigeonhole](https://pigeonhole.dovecot.org/) (Sieve for Dovecot) with the extprograms plugin | Runs `bmp-check` and `bmp-banner` during delivery | LGPL-2.1 |
| [rspamd](https://rspamd.com/) | Spam scoring, SPF/DKIM/DMARC results | Apache-2.0 |
| [Python](https://www.python.org/) 3 | `bmp-check`, `bmp-banner`, service, tools | PSF License |
| [PHP](https://www.php.net/) 8 with SQLite3 | Dashboard and challenge page | PHP License 3.01 |
| [SQLite](https://sqlite.org/) | Shared database | Public domain |
| A web server with HTTPS (Apache httpd, nginx…) | Serves the dashboard | Apache-2.0 / BSD-2-Clause |

## External service

| Service | Role |
|---|---|
| [Rayor Connect](https://connect.rayor.fr) | Sign-in to the dashboard (required). Free, hosted in France. Only the account's e-mail address is used. |

Badges in the README are served by [shields.io](https://shields.io/) when the README is viewed online;
nothing in the software itself contacts it.
