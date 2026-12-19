# Design

## Privacy

- **vigia decrypts nothing.** It reads the session key packets of each GnuPG entry, which hold key IDs only, and the header of each age entry, which holds the kind of each recipient only, and stops at the encrypted data.
- **No finding quotes a file.** A finding names a file, a line, a key fingerprint or a key ID. The `secrets` check names the type of key that it found, never the line.
- **The report is as private as the repository.** Annotations and the job summary show entry names to everyone who can read the workflow run. In a private store repository, those are the people who can read the store's file names already.

## The action

The weekly run of the example workflow is there because a store can go wrong without a commit: a recipient's key expires on a date. vigia warns 30 days before.

Each finding is an annotation on its file, and the job summary has a table of all findings. GitHub shows only 10 error and 10 warning annotations for each step, so the summary is the full list.

With no `version` input, the action builds vigia from its own source at exactly the ref that the workflow names, with the Go version of `go.mod` from `actions/setup-go`. For the strongest pin, use a full commit SHA in place of `v1`.

## Why the weekly audit of passwords does not run here

[revisor](https://github.com/elpasaporte/revisor) audits the passwords themselves: weak, reused and leaked ones. To do that it must decrypt every entry. The weekly revisor report runs on Parham's Mac, where the private key is in gpg-agent, and not in CI.

The CI has no private key and must never get one. A private key in a repository secret is a copy of the whole store's key outside the devices that hold it, and every workflow, action and dependency that runs in that repository can read it. vigia is the half of the audit that needs no key, so it is the half that runs in CI.

## Development

The layout follows [golang-standards/project-layout](https://github.com/golang-standards/project-layout): `cmd/vigia` is the entry point, `internal/domain` holds the checks with no I/O (they read the store through `fs.FS`), `internal/infra` holds OpenPGP (go-crypto) and the output formats, the age header and `.age-recipients` are read in `internal/domain` with no library (age has no public header parser), and `internal/cmd` wires them into the command.

`just ci` runs golangci-lint, the tests with the race detector, the `go.mod` tidy check, a build, `goreleaser check`, actionlint and markdownlint-cli2. The tests make throwaway keys and stores in temporary folders, in gopass's layout, with entries encrypted for one or two recipients; the age files are made with [filippo.io/age](https://pkg.go.dev/filippo.io/age), which only the tests use. The `action` job of the CI workflow runs `action.yml` on a store that gpg makes in the job, and on one that age makes.

A tag `vX.Y.Z` releases with GoReleaser (archives for macOS and Linux on amd64 and arm64, and `checksums.txt`) and moves the major tag, such as `v1`, to the release.
