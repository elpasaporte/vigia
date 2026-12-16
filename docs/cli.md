# The command line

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

The patterns of `--allow` are in [checks.md](checks.md#allowed-plaintext-files).
