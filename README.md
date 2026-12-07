# vigia

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

*Vigía* is Spanish for "lookout": the person at the top of the mast who watches for danger. This one watches the Git repository of a [gopass](https://www.gopass.pw/) password store, on every push and once a week.

## Introduction

`vigia` is a GitHub Action and a command-line tool that checks a gopass store checkout. It reads who each entry is encrypted for, not what the entry says, so it needs no private key. It finds the mistakes that a store can carry for months without a sign: an entry that a recipient cannot decrypt, a recipient whose key expired, a file that was committed in plaintext, and a private key in the repository.

It is part of [elpasaporte](https://github.com/elpasaporte), a family of tools that bring one gopass store to every device, such as the Android client [pasaporte-android](https://github.com/elpasaporte/pasaporte-android) and the browser extension [puente](https://github.com/elpasaporte/puente).

## Checks

| Check | What it reports |
| --- | --- |
| `recipients` | A `*.gpg` file that is not a message encrypted to public keys (plaintext, a passphrase, a key); an entry that is not encrypted for a recipient its nearest `.gpg-id` names (error); an entry that is also encrypted for a key that `.gpg-id` does not name (warning); an entry with no `.gpg-id` above it |
| `gpg-id` | A `.gpg-id` line that is a short key ID, a user ID or an email, or hex of the wrong length (error); a line that names the same key as an earlier line (warning); a `.gpg-id` with no recipient |
| `keys` | A recipient with no key in `.public-keys/`, or a line that matches more than one key; a recipient key that is revoked, expired or has no valid encryption subkey (error); a recipient key that expires within 30 days (warning); a file in `.public-keys/` that is not a public key |
| `plaintext` | Any file that is not an entry and not on the allow list |
| `secrets` | A line that starts a private key (PEM, OpenSSH, OpenPGP, PKCS #8) or an age identity, in any file; a file in `.public-keys/` with secret key material |

A recipient in `.gpg-id` can be a full fingerprint (40 or 64 hex digits) or a long key ID with `0x` (16 hex digits), which is what gopass 1.17 writes. vigia finds the key of each recipient in the store's `.public-keys/` folder, which gopass fills when `core.exportkeys` is on (the default). An entry names the encryption subkey of each recipient, not the primary key; vigia maps each subkey to its primary key with [ProtonMail's go-crypto](https://github.com/ProtonMail/go-crypto), and reads only the packets in front of the encrypted data.

The `.git` folder is not checked. Errors fail the run; warnings fail it only with `--strict`.

### Allowed plaintext files

The allow list has the files a gopass store has by design: `.gpg-id` in any folder, `.public-keys/**`, `config` at the root (gopass's per-store configuration), `.gopass/**` (the `gopass create` templates), `.icons.json` (the folder icons of pasaporte-android), `.gitattributes`, `.gitignore`, `.github/**`, `README`, `README.*`, `LICENSE` and `LICENSE.*`. A symbolic link to a folder is not a file: the entries are checked where the link points.

Add patterns with `--allow` (or the action's `allow` input). A pattern without `/` matches a file name in any folder, such as `*.txt`. A pattern with `/` matches the path from the store root, such as `docs/*.md`, and a leading `/` anchors a bare name to the root, such as `/todo`. A pattern that ends in `/**` matches everything under a folder, such as `docs/**`. `*`, `?` and `[...]` do not match across `/`.

## Use it in a store repository

Copy [`examples/store-guard.yaml`](examples/store-guard.yaml) to `.github/workflows/store-guard.yaml` in the private repository of the store:

```yaml
name: store-guard

on:
  push:
  pull_request:
  schedule:
    - cron: "17 6 * * 1"
  workflow_dispatch:

permissions:
  contents: read

jobs:
  vigia:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: elpasaporte/vigia@v1
```

The weekly run is there because a store can go wrong without a commit: a recipient's key expires on a date. vigia warns 30 days before.

Each finding is an annotation on its file, and the job summary has a table of all findings. GitHub shows only 10 error and 10 warning annotations for each step, so the summary is the full list.

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | The store's root folder, relative to the workspace |
| `allow` | empty | More allowed plaintext patterns, one for each line |
| `strict` | `false` | Fail on warnings too |
| `expiry-days` | `30` | Warn when a recipient's key expires within this many days |
| `version` | empty | A release such as `v1.2.3` to download, with its checksum checked |

With no `version`, the action builds vigia from its own source at exactly the ref that the workflow names, with the Go version of `go.mod` from `actions/setup-go`. For the strongest pin, use a full commit SHA in place of `v1`.

### Why the weekly audit of passwords does not run here

[revisor](https://github.com/elpasaporte/revisor) audits the passwords themselves: weak, reused and leaked ones. To do that it must decrypt every entry. The weekly revisor report runs on Parham's Mac, where the private key is in gpg-agent, and not in CI.

The CI has no private key and must never get one. A private key in a repository secret is a copy of the whole store's key outside the devices that hold it, and every workflow, action and dependency that runs in that repository can read it. vigia is the half of the audit that needs no key, so it is the half that runs in CI.

## Use it from the command line

```bash
go install github.com/elpasaporte/vigia/cmd/vigia@latest
vigia --store ~/.local/share/gopass/stores/root
```

The output is one line for each finding, then the totals:

```text
web/example.gpg: error [recipients] not encrypted for 1FE9893F91001B1A06A82D70B01519D3284A4584, which .gpg-id:2 names; re-encrypt it with gopass fsck --decrypt
notes.txt: error [plaintext] a plaintext file in the store; encrypt it with gopass, delete it, or allow it with --allow
vigia: 10 files checked (4 entries), 2 errors, 0 warnings.
```

| Flag | Environment variable | Default |
| --- | --- | --- |
| `--store`, `-s` | `VIGIA_STORE` | `.` |
| `--allow` | `VIGIA_ALLOW` (comma-separated) | none |
| `--expiry-days` | `VIGIA_EXPIRY_DAYS` | `30` |
| `--strict` | `VIGIA_STRICT` | `false` |
| `--format` (`auto`, `text`, `github`) | `VIGIA_FORMAT` | `auto`: `github` when `GITHUB_ACTIONS` is `true` |
| `--summary` | `VIGIA_SUMMARY`, then `GITHUB_STEP_SUMMARY` | none |

The exit code is 0 when the store passes, 1 when it fails a check, and 2 when vigia cannot run.

## Privacy

- **vigia decrypts nothing.** It reads the session key packets of each entry, which hold key IDs only, and stops at the encrypted data.
- **No finding quotes a file.** A finding names a file, a line, a key fingerprint or a key ID. The `secrets` check names the type of key that it found, never the line.
- **The report is as private as the repository.** Annotations and the job summary show entry names to everyone who can read the workflow run. In a private store repository, those are the people who can read the store's file names already.

## Development

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): `cmd/vigia` is the entry point, `internal/domain` holds the checks with no I/O (they read the store through `fs.FS`), `internal/infra` holds OpenPGP (go-crypto) and the output formats, and `internal/cmd` wires them into the command.

```bash
just ci
```

`just ci` runs golangci-lint, the tests with the race detector, the `go.mod` tidy check, a build, `goreleaser check`, actionlint and markdownlint-cli2. The tests make throwaway keys and stores in temporary folders, in gopass's layout, with entries encrypted for one or two recipients. The `action` job of the CI workflow runs `action.yml` on a store that gpg makes in the job.

A tag `vX.Y.Z` releases with GoReleaser (archives for macOS and Linux on amd64 and arm64, and `checksums.txt`) and moves the major tag, such as `v1`, to the release.

## License

[MIT](LICENSE)
