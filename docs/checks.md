# The checks

vigia reads who each entry of a gopass store is encrypted for, not what the entry says, so it needs no private key. This file lists what each check reports and how vigia matches recipients and allowed files.

| Check | What it reports |
| --- | --- |
| `recipients` | A `*.gpg` file that is not a message encrypted to public keys (plaintext, a passphrase, a key); an entry that is not encrypted for a recipient its nearest `.gpg-id` names (error); an entry that is also encrypted for a key that `.gpg-id` does not name (warning); an entry with no `.gpg-id` above it. For a `*.age` file, see [age stores](#age-stores) |
| `gpg-id` | A `.gpg-id` line that is a short key ID, a user ID or an email, or hex of the wrong length (error); a line that names the same key as an earlier line (warning); a `.gpg-id` with no recipient |
| `age-recipients` | An `.age-recipients` line that is not a recipient age can encrypt to; post-quantum and classic recipients in one list (error); a `github:` line, and a line that repeats an earlier one (warning); an `.age-recipients` with no recipient |
| `keys` | A recipient with no key in `.public-keys/`, or a line that matches more than one key; a recipient key that is revoked, expired or has no valid encryption subkey (error); a recipient key that expires within 30 days (warning); a file in `.public-keys/` that is not a public key |
| `plaintext` | Any file that is not an entry and not on the allow list |
| `secrets` | A line that starts a private key (PEM, OpenSSH, OpenPGP, PKCS #8) or an age identity, in any file; a file in `.public-keys/` with secret key material |

## Recipients and keys

A recipient in `.gpg-id` can be a full fingerprint (40 or 64 hex digits) or a long key ID with `0x` (16 hex digits), which is what gopass 1.17 writes. vigia finds the key of each recipient in the store's `.public-keys/` folder, which gopass fills when `core.exportkeys` is on (the default). An entry names the encryption subkey of each recipient, not the primary key; vigia maps each subkey to its primary key with [ProtonMail's go-crypto](https://github.com/ProtonMail/go-crypto), and reads only the packets in front of the encrypted data.

The `.git` folder is not checked. Errors fail the run; warnings fail it only with `--strict`.

## age stores

A store that gopass encrypts with age has `*.age` entries and an `.age-recipients` file in place of `.gpg-id`. vigia checks both kinds of store, and a store that has both kinds of entry.

An age file hides who it is for: its header has one stanza for each recipient, and a stanza says the kind of the recipient, not the key. So vigia cannot prove that an entry is for the keys that `.age-recipients` names. It checks what the header does say:

- **The file is an age file for recipients.** Plaintext, a cut file and a file encrypted with a passphrase are errors.
- **The entry has a stanza of the right kind for each line of its nearest `.age-recipients`.** `age1…` is `X25519`, `age1pq1…` is `mlkem768x25519`, `age1tag1…` is `p256tagv2`, `age1tagpq1…` is `mlkem768p256tagv2`, `age1se1…` and `age1yubikey1…` are `piv-p256`, and an SSH key is `ssh-ed25519` or `ssh-rsa`. An entry with fewer stanzas of a kind than the list has lines of that kind is an error: a recipient was added and the entry was not encrypted again.
- **The entry has no stanza more than the list has lines** (warning): a recipient was removed and the entry was not encrypted again, or the entry was encrypted by hand for another key. A recipient of a plugin that vigia does not know counts for one stanza of any kind.

A recipient that was replaced by another of the same kind, with the entries left as they were, is the case that vigia cannot see.

vigia reads the header up to its closing line and never the payload. The `keys` check does not apply: an age recipient has no expiry and no revocation, and the store has no `.public-keys/` folder.

## Allowed plaintext files

The allow list has the files a gopass store has by design: `.gpg-id` and `.age-recipients` in any folder, `.public-keys/**`, `config` at the root (gopass's per-store configuration), `.gopass/**` (the `gopass create` templates), `.icons.json` (the folder icons of pasaporte-android), `.gitattributes`, `.gitignore`, `.github/**`, `README`, `README.*`, `LICENSE` and `LICENSE.*`. A symbolic link to a folder is not a file: the entries are checked where the link points.

Add patterns with `--allow` (or the action's `allow` input). A pattern without `/` matches a file name in any folder, such as `*.txt`. A pattern with `/` matches the path from the store root, such as `docs/*.md`, and a leading `/` anchors a bare name to the root, such as `/todo`. A pattern that ends in `/**` matches everything under a folder, such as `docs/**`. `*`, `?` and `[...]` do not match across `/`.
