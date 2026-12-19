# CLAUDE.md

Guidance for Claude Code working in this repository.

## What this is

`vigia` is a Go CLI and a composite GitHub Action that checks a gopass store checkout, GnuPG or age, with no private key: entries encrypted for every recipient of their nearest `.gpg-id`, `.gpg-id` lines that pin one exported key, recipient keys that are usable, age entries with a stanza of the right kind for every line of their nearest `.age-recipients`, no plaintext file, no private key. The README has the use; `docs/checks.md` has the checks and `docs/design.md` the privacy model and the reason the password audit (revisor) runs on the Mac and not in CI.

## Commands

```bash
just ci      # golangci-lint, go test -race, go mod tidy -diff, build, goreleaser check, actionlint, markdownlint
just test
just lint
```

## Layout

`cmd/vigia/main.go` calls `internal/cmd`. `internal/domain` (finding, gpgid, agerecipients, agefile, pathrule, secret, guard) does no I/O: `guard` reads the store through `fs.FS` and defines the `OpenPGP` and `Certificate` interfaces that `internal/infra/openpgp` (go-crypto) implements. `internal/infra/report` writes text, workflow annotations and the Markdown summary. `internal/pgptest` and `internal/agetest` make throwaway keys and messages for tests only; `filippo.io/age` is a dependency of the tests, never of the binary.

## Rules that matter

- **Never decrypt, never take a private key.** vigia reads the PKESK packets in front of the encrypted data, or the age header up to its closing line, and stops. The action and the CI get no key and no secret; do not add an input for one.
- **A finding never quotes a file.** Messages name a path, a line, a fingerprint or a key ID. The `secrets` check reports the type of key, never the line.
- **Recipients match the way gpg and pasaporte-android match them** (`gpgid.Line.MatchesHex`, `MatchesUserID`): a fingerprint, or a key ID as the end of the fingerprint of the primary key or of a subkey. gopass 1.17.6 writes `0x` long key IDs into `.gpg-id` and names `.public-keys/` files the same way, so a long key ID is not a finding.
- **An age file says the kind of each recipient, not the key.** The age check counts stanzas by kind against `.age-recipients`; do not write a finding that claims to know which key an age entry is for. `docs/checks.md` ("age stores") has the rules and the one case vigia cannot see.
- **The store is opened with `os.OpenRoot`**, so a symlink cannot read outside it.
- **No test touches a real store or a real key.** Tests make keys with `pgptest` and `agetest` in temp folders. Never run `gopass show` or point vigia at a real store while working here; never commit a key, an entry, a `.gpg-id` or a store's output.
- **The release archive name and `checksums.txt` are an interface**: `action.yml` downloads `vigia_<os>_<arch>.tar.gz` when `version` is set. Change both together.
- **golangci-lint runs with `default: all`.** Suppress one line with `//nolint:<linter> // <reason>`; do not grow the disable list.

## Public-repo hygiene

This repository is public. Never commit a key, a password, a store entry, a real `.gpg-id`, an email address, a token, or output from a real store.
