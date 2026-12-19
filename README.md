# vigia

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

*Vigía* is Spanish for "lookout": the person at the top of the mast who watches for danger. This one watches the Git repository of a [gopass](https://www.gopass.pw/) password store, on every push and once a week.

`vigia` is a GitHub Action and a command-line tool that checks a gopass store checkout, encrypted with GnuPG or with age. It reads who each entry is encrypted for, not what the entry says, so it needs no private key. It is part of [elpasaporte](https://github.com/elpasaporte), a family of tools that bring one gopass store to every device.

It finds the mistakes that a store can carry for months without a sign:

- `recipients`: an entry that a recipient of its `.gpg-id` or `.age-recipients` cannot decrypt.
- `gpg-id`: a `.gpg-id` line that does not pin one key.
- `age-recipients`: an `.age-recipients` line that age cannot encrypt to.
- `keys`: a recipient key that is missing, revoked, expired or expires soon.
- `plaintext`: a file that is not an entry and not on the allow list.
- `secrets`: a private key in the repository.

[docs/checks.md](docs/checks.md) has every finding and the allow-list patterns. [docs/design.md](docs/design.md) has the privacy model and why the password audit does not run in CI.

## Status

The newest release is [v1.0.0](https://github.com/elpasaporte/vigia/releases/latest). The tag `v1` follows the newest 1.x release. For the strongest pin, use a full commit SHA in place of `v1`.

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

Each finding is an annotation on its file, and the job summary lists all findings.

| Input | Default | What it does |
| --- | --- | --- |
| `path` | `.` | The store's root folder, relative to the workspace |
| `allow` | empty | More allowed plaintext patterns, one for each line |
| `strict` | `false` | Fail on warnings too |
| `expiry-days` | `30` | Warn when a recipient's key expires within this many days |
| `version` | empty | A release such as `v1.2.3` to download, with its checksum checked |

With no `version`, the action builds vigia from its own source at the ref that the workflow names.

## Use it from the command line

```bash
go install github.com/elpasaporte/vigia/cmd/vigia@latest
vigia --store ~/.local/share/gopass/stores/root
```

[docs/cli.md](docs/cli.md) has the output, the flags and the exit codes.

## Development

```bash
just ci
```

`just ci` runs golangci-lint, the tests, a build, `goreleaser check`, actionlint and markdownlint-cli2. [docs/design.md](docs/design.md#development) has the layout and the release.

## License

[MIT](LICENSE)
