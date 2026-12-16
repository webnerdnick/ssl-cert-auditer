# cert_audit.py

Finds and audits SSL/TLS certificates on the Linux host it runs on. You can browse the results in an interactive terminal UI (curses), or print them as a text or JSON report.

It needs only Python 3.8+. It uses the `cryptography` package if it's installed (`python3-cryptography` on most distros). Otherwise it falls back to the `openssl` command, which gives less detail: no key matching and no PKCS#12 inspection.

```sh
./cert_audit.py                      # user-limited interactive browser, full scan
sudo ./cert_audit.py                 # interactive browser, full scan
./cert_audit.py --report             # text report (also used when stdout isn't a TTY)
./cert_audit.py --json > audit.json  # machine-readable
./cert_audit.py /etc/nginx /opt/app  # scan only specific paths
./cert_audit.py --target example.com:443 --no-probe
```

Run it as root for a complete audit. Otherwise private-key directories and other users' sockets are hidden.

## What it finds

- **Files**: PEM/DER certificates and chains, private keys, CSRs, CRLs, PKCS#7, PKCS#12 (tries an empty password and common defaults such as `changeit`), and Java JKS keystores. It reads certificates from JKS files without a password. It searches `/etc /usr/local /usr/share/ca-certificates /opt /srv /var /home /root` by default.
- **Config references**: it reads service configs (nginx, apache, haproxy, postfix, dovecot, certbot renewal files, and others) for paths to certificates or keys. It scans the files they point to and reports any that are missing.
- **Live TLS**: it connects to every locally listening TCP port and records the certificate served, the TLS version and cipher, whether the system trust store validates it, and the process that owns the port.

## Checks

| Severity | Condition |
|---|---|
| CRIT | expired; expires within `--crit-days` (7); private key world-readable or world-writable |
| WARN | expires within `--warn-days` (30); not yet valid; RSA < 2048 bits, DSA, or EC < 224 bits; MD5/SHA-1 signature; self-signed server certificate; obsolete TLS version negotiated; config points to a missing file; PKCS#12 with a private key that opens with no password or a default one; CA bundle containing expired roots; stale CRL |
| INFO | no SAN; validity period over 398 days; key with no matching certificate; endpoint not trusted by the system store; unreadable file |

Certificates are de-duplicated by SHA-256 fingerprint, and every location is listed. CA certificates that exist only in the system trust store or in large CA bundles (10 or more certificates) are hidden by default. Press `t` or use `--show-trust-store` to show them. Each bundle also appears as its own `BUNDL` item, so outdated vendored `cacert.pem` files still get flagged.

By default the scan skips test and fixture directories, `site-packages`, `node_modules`, `.git`, and Docker storage. Use `--include-tests`, `--no-default-excludes`, or `--exclude PATH` to change this.

## Filtering

Press `/` in the TUI, or pass `--filter EXPR` with `--report`/`--json` (it also sets the TUI's starting filter). Terms are case-insensitive and are ANDed together:

| Term | Meaning |
|---|---|
| `word` | must contain *word* (in name, subject, issuer, SANs, locations or fingerprint) |
| `-word` or `!word` | exclude items containing *word* |
| `"two words"` / `-"two words"` | match or exclude an exact phrase |
| `path:/etc/nginx` | at least one location contains the text |
| `-path:esp-idf` | hide items whose **every** location matches an excluded path. A cert that also exists somewhere else stays visible, and that other location is the one shown |
| `name:` `subject:` `issuer:` `san:` | limit a term to one field, e.g. `-issuer:"Let's Encrypt"` |
| `type:key` `sev:crit` | match the start of the type/severity column, e.g. `-type:ca` |

Example: `/-path:esp-idf -path:linuxbrew -type:ca "example.com"`. In the TUI, pressing Enter on an empty prompt keeps the current filter, and entering `-` clears it.

Filtering only changes what is displayed. To stop scanning a path altogether, use `--exclude PATH`.

## TUI keys

`↑/↓` move · `Enter` details · `/` filter · `s` sort · `t` trust-store certs · `i` issues only · `1-5` type filter · `?` help · `q` quit.
In the detail view: `n/p` next/previous · `o` full `openssl x509 -text` output · `e` PEM · `r` replace certificate.

## Replacing a certificate

In the TUI, open a certificate and press `r`. You can also use the CLI:

```sh
sudo ./cert_audit.py --replace /etc/nginx/ssl/site.crt --new-cert new-fullchain.pem --new-key new.key --dry-run
sudo ./cert_audit.py --replace 3d050bcc --new-cert renewed.pem --yes --reload   # select by SHA-256/SHA-1 prefix
```

The tool replaces **every copy** of the selected certificate that the scan found. Use the checklist in the TUI or `--only PATH` to limit which files change. Before changing anything it shows a plan, with these checks:

- **Blocking**: the new cert is expired or identical to the current one; it doesn't match the private key the service uses (pass `--new-key` when the key pair changes); or the new key doesn't match the new cert.
- **Warnings**: hostnames that the new cert no longer covers; it expires sooner than the current cert; the CA flag changed; it's self-signed; the chain is out of order; the cert is managed by certbot.
- **Info**: whether the new chain validates against the system trust store.

It also preserves each file's layout:

- **Single cert**: becomes the new leaf only.
- **Fullchain** (leaf + intermediates): gets the full new chain, if one was supplied.
- **cert + key combined file** (haproxy style): both blocks are swapped and anything else in the file is left as is.
- **DER file**: stays DER.
- **Key files**: replaced only when you supply a new key.

Copies inside CA bundles or trust stores are not selected by default (`--include-bundles` selects them). Copies inside keystores (PKCS#12/JKS) are listed but never modified.

Writes are atomic (temp file + rename), preserve mode, ownership and SELinux label, and are read back to verify. If any file fails, every file already written is rolled back. Originals are backed up to `/var/backups/cert_audit/<timestamp>/` (or `~/.local/share/cert_audit/backups`, or `--backup-dir`). They go outside the cert directories so that services which load every file in a directory (e.g. haproxy `crt <dir>`) don't pick up the backups.

Afterwards it can reload the affected services, i.e. systemd units found from the config files that reference the cert and from the processes serving it. It runs the service's own config test first (for example `nginx -t` or `apache2ctl configtest`) and doesn't reload if that fails. It then re-connects to each TLS endpoint to confirm the new certificate is being served.

## Exit status (`--report` / `--json`)

`0` no issues · `1` warnings · `2` critical. This makes it suitable for cron or monitoring.

## Tests

```sh
python3 -m unittest -v test_cert_audit
```
