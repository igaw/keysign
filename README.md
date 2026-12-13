# keysign

Sign the keys from a keysigning party and mail each signature to its owner,
encrypted to their key, one mail per user ID. It's a non-interactive
replacement for [caff](https://salsa.debian.org/debian/pgp-tools).

Requirements: Python 3.11+, GnuPG 2.2+, and an MTA (msmtp, or any `sendmail`
compatible program). Optionally a clone of the
[kernel.org pgpkeys](https://git.kernel.org/pub/scm/docs/kernel/pgpkeys.git)
repo, set with `pgpkeys` in the config. No Python packages beyond the standard
library.

## Install

```sh
pipx install git+https://github.com/<user>/keysign
```

or from a checkout with `make install` (uses pipx) or `pip install .`. Without
installing, run it from the checkout with `PYTHONPATH=src python3 -m keysign`.

## Setup

```sh
mkdir -p ~/.config/keysign
cp keysign.toml.example ~/.config/keysign/keysign.toml
$EDITOR ~/.config/keysign/keysign.toml
```

```toml
name  = "Alice Example"
email = "alice@example.org"
keyid = "0123456789ABCDEF0123456789ABCDEF01234567"   # full fingerprint

# The message is piped to stdin and the recipient is appended as the last argument.
sendmail = ["msmtp", "-a", "default", "-f", "alice@example.org", "--"]

pgpkeys    = "~/src/pgpkeys"     # kernel.org pgpkeys clone, optional
keyservers = ["hkps://keyserver.ubuntu.com", "hkps://keys.openpgp.org"]
maildir    = "mail"
```

keysign reads the file given with `-c FILE`, else `./keysign.toml`, else
`$XDG_CONFIG_HOME/keysign/keysign.toml` (`~/.config/keysign/keysign.toml`).
A `keysign.toml` in a party directory overrides the global one.

`pgpkeys` points to a clone of the kernel.org pgpkeys repo (keysign reads
`<pgpkeys>/keys/<keyid>.asc`); without it that key source is skipped, and
`fetch`/`add` warn if the directory doesn't exist. Keep it current with
`git -C ~/src/pgpkeys pull`. Paths in the config may use `~` and
`$VARIABLES`; relative paths are relative to the current directory.

keysign uses the keyring in `$GNUPGHOME` (default `~/.gnupg`), so point it at
the keyring that holds your secret key.

## Workflow

```sh
keysign parse   party.txt -o party.keys
$EDITOR party.keys              # review
keysign fetch   party.keys
keysign sign    party.keys      # -n for a dry run
keysign prepare party.keys
keysign send                    # -n for a dry run
keysign clean   party.keys      # -n for a dry run
keysign status  party.keys      # -v for every UID
```

For keys from paper slips, start with `add` instead of `parse`:

```sh
keysign add slips.keys alice@example.org 'ABCD 1234 ... 9876' 0x1234567890ABCDEF
$EDITOR slips.keys          # compare with the slips, mark '-' -> 'x'
keysign fetch slips.keys    # then continue as above
```

`keysign all LIST` runs fetch, sign and prepare in one go. All steps can
be re-run safely: they skip what is already done.

### parse

Reads a gpgparticipants style list (the printed party list with your `[x]`
marks) and writes a key list with one line per key:

```
x  89ABCDEF01234567  0123456789ABCDEF0123456789ABCDEF01234567  Alice Example <alice@example.org>
-  76543210FEDCBA98  FEDCBA9876543210FED__210FEDCBA9876543210  Bob Example <bob@example.org>
```

- `x`: both "Fingerprint OK" and "ID OK" are ticked. Only these keys get signed.
- `-`: not verified. These keys are fetched but never signed.
- `_` marks nibbles that were masked on the list. Those positions match any
  hex digit when keys are looked up.

To leave a key out, delete its line or comment it out with `#`.

### add

Looks up keys by email address, fingerprint (spaces and `_` for unknown
nibbles allowed) or key ID, and appends them to a key list. The list is
created if it doesn't exist, and keys already in it are skipped. Lookups use
the local keyring, kernel.org pgpkeys, WKD (email only) and the keyservers.

Each added key is printed with its fingerprint in groups of four for
comparison with the slip. New lines get `-`, so nothing is signed until you
change it to `x`. Anyone can upload a key with any email address, so an email
lookup can return keys of strangers; `add` warns when several keys match.

`-x` marks keys as verified right away, but only for queries that are a full
40 digit fingerprint (typed from the slip); other queries are still added as
`-`.

### fetch

Makes sure every listed key is in the keyring. Sources are tried in this order:

1. the local keyring
2. the kernel.org pgpkeys repo (`pgpkeys` setting)
3. WKD for the email address on the list
4. the configured keyservers

A downloaded key is imported only if its fingerprint matches the list.
`--refresh` imports from the sources even when the key is already present.

### sign

Certifies all valid UIDs of each `x` key with `gpg --quick-sign-key`. There are
no prompts, except the passphrase/PIN through gpg-agent. Revoked and expired
keys are skipped, and so are UIDs you have already signed.

### prepare

For each UID you signed, it exports the key with only that UID, encrypts it to
the key, and writes a PGP/MIME mail to `mail/outbox/`. Keys without an
encryption subkey are skipped. A UID that already has a mail in `outbox/` or
`sent/` doesn't get a new one.

### send

Sends every mail in `mail/outbox/` with the configured `sendmail` command and
moves it to `mail/sent/`. Mails that fail stay in the outbox, so the next
`send` retries them.

### clean

Deletes the keys that `fetch` imported (recorded in `mail/imported`) once they
have nothing left to send. A verified key stays as long as it has mails in the
outbox or none sent yet. `--all` also deletes listed keys that were in the
keyring before `fetch`; check with `-n` first. Deleting a key also drops your
signature from your keyring; the recipient has it by mail.

### status

Shows one line per key: whether it is in the keyring, how many of its valid
UIDs you have signed, and how many mails are in the outbox or have been sent.
With `-v` it also lists every UID with its signed and mail state.

```
   keyid             keyring  signed  outbox  sent  name
x  89ABCDEF01234567  yes      2/2     -       2     Alice Example <alice@example.org>
x  0123456789ABCDEF  no       -       -       -     Carol Example <carol@example.org>
```

The signed count comes from your keyring, so a key deleted by `clean` shows
`no` / `-`; the `sent` column still shows its mails.

## Receiving signatures on your own key

The other direction: people signed your key and mailed it back (caff,
keysign, or by hand).

```sh
keysign receive -n ~/Maildir      # dry run: what would be imported
keysign receive ~/Maildir         # maildirs, directories, mbox or .eml files
```

For every mail, keysign finds the copies of your key in it: attached,
inline, or inside an encrypted part. It decrypts those with gpg, which may
ask for your PIN or passphrase. Other keys in a mail are ignored. Each new
signature is checked against the signer's key, which keysign looks up in
your keyring, the kernel.org pgpkeys repo, the WKD of the sender's address
and the keyservers. That key is used only for the check, in a scratch
keyring, and never imported into yours. A signature that doesn't verify is
dropped (`BAD`).

If a signer's key is found nowhere, keysign asks whether to import their
signatures unchecked (`--unverified ask`, the default; without a terminal
it skips them). `--unverified skip` or `--unverified import` decides that
up front.

Mails that are fully processed are remembered in `mail/received` (by
content) and skipped next time, so a new batch can go into the same maildir.
Mails that couldn't be decrypted, or have skipped signatures, come up again;
`--again` processes every mail.

Then publish the updated key, e.g. `gpg --keyserver
hkps://keyserver.ubuntu.com --send-key <fpr>` and, for kernel.org, `gpg -a
--export <fpr> | mail -s <your address> keys@linux.kernel.org`.

## Development

```sh
make dev         # editable install with ruff and mypy (use a venv)
make check       # lint, format-check, typecheck and test
make test        # unit tests only, against src/ (no install needed)
make format      # reformat the code
make build       # build a wheel into dist/
make help        # all targets
```

ruff and mypy are configured in `pyproject.toml`. The lint job in CI runs the
same make targets.

### Tests

The tests run offline in throwaway GnuPG homes with generated keys, a fake
pgpkeys directory, a stubbed network and a fake sendmail. Your keyring is
not touched.

GitHub Actions (`.github/workflows/tests.yml`) installs the package and runs
the tests against it with Python 3.11 to 3.13, plus a lint job with ruff and
mypy, on every push and pull request.

## Files

| Path                         | Purpose                                       |
|------------------------------|-----------------------------------------------|
| `src/keysign/cli.py`         | the tool                                      |
| `src/keysign/__main__.py`    | `python -m keysign`                           |
| `keysign.toml.example`       | example settings                              |
| `tests/test_keysign.py`      | test suite                                    |
| `pyproject.toml`             | packaging, entry point, ruff and mypy config  |
| `Makefile`                   | dev, test, lint, format, build, install       |
| `*.keys`                     | key lists (yours, not tracked by git)         |
| `mail/outbox/`, `mail/sent/` | prepared and sent mails                       |
| `mail/imported`              | keys imported by `fetch`, used by `clean`     |
| `mail/received`              | mails processed by `receive`                  |

## License

MIT, see [LICENSE](LICENSE).
