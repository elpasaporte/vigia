# vigia

<p align="center">
  <img src=".github/assets/banner.webp" alt="vigia: a panda with a spyglass keeps watch from the top of a mast" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/vigia/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/vigia/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/vigia/releases/latest"><img src="https://img.shields.io/github/v/release/elpasaporte/vigia?style=flat-square&color=0891b2" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Vigía* is Spanish for "lookout": the person at the top of the mast who watches for danger. This one watches the Git repository of your [gopass](https://www.gopass.pw/) password store, on every push and once a week.

- 👀 **Finds quiet mistakes** that a store can carry for months, before you need the password.
- 🔐 **Needs no private key**: it reads who an entry is encrypted for, not what the entry says.
- 🤖 **A GitHub Action, and a command-line tool** for your computer.
- 🧰 **GnuPG and age** stores.

It is part of [El Pasaporte](https://github.com/elpasaporte), a family of tools around one gopass store.

## 🔍 What it finds

| Check | What it reports |
| --- | --- |
| `recipients` | An entry that a recipient of its `.gpg-id` or `.age-recipients` cannot decrypt |
| `gpg-id` | A `.gpg-id` line that does not pin one key |
| `age-recipients` | An `.age-recipients` line that age cannot encrypt to |
| `keys` | A recipient key that is missing, revoked, expired or expires soon |
| `plaintext` | A file that is not an entry and not on the allow list |
| `secrets` | A private key in the repository |

[docs/checks.md](docs/checks.md) has every finding and the allow-list patterns.

## 🚀 Use it in a store repository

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

> [!TIP]
> The tag `v1` follows the newest 1.x release. For the strongest pin, use a full commit SHA in place of `v1`.

## 💻 Use it from the command line

```bash
go install github.com/elpasaporte/vigia/cmd/vigia@latest
vigia --store ~/.local/share/gopass/stores/root
```

```text
web/example.gpg: error [recipients] not encrypted for 1FE9893F91001B1A06A82D70B01519D3284A4584, which .gpg-id:2 names; re-encrypt it with gopass fsck --decrypt
notes.txt: error [plaintext] a plaintext file in the store; encrypt it with gopass, delete it, or allow it with --allow
vigia: 10 files checked (4 entries), 2 errors, 0 warnings.
```

[docs/cli.md](docs/cli.md) has the output, the flags and the exit codes.

## 🛠️ Development

```bash
just ci
```

`just ci` runs golangci-lint, the tests, a build, `goreleaser check`, actionlint and markdownlint-cli2. [docs/design.md](docs/design.md#development) has the layout and the release. It also has the privacy model, and why the password audit does not run in CI.

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
