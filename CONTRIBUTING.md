# Contributing to XeronMX

XeronMX is written and maintained by a single author and **does not accept outside code contributions**. Pull requests are closed without review, however small.

This is not about the quality of the changes. XeronMX is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE), and commercial use is licensed separately by the author. Code written by someone else stays theirs: every outside change would need a copyright agreement before it could be offered under a commercial licence. Keeping the code single-authored keeps that simple.

## What is welcome

- **Bug reports.** Open an issue with the version or commit, what you did, what you expected and what happened. Logs and the relevant part of your configuration help, with secrets removed.
- **Suggestions.** Open an issue describing the problem you want solved. If it fits the project, it will be implemented by the author.
- **Security reports.** Not through public issues: follow [SECURITY.md](SECURITY.md).

Please do not attach patches or diffs to issues: describe the problem instead.

## Forks

The licence lets you change XeronMX and share your changes for any noncommercial purpose, so you may fork it for your own use. Changes made in a fork are not merged back.

## Building and testing

```bash
make check     # runs gofmt, go vet, and the full test suite with -race
make ui-test   # the admin UI's tests (needs Node and `npm ci` in web/)
```

`make ui-test` also checks that every API error code and event type the Go code emits has a label in the UI.

## Releases

Nothing is tagged by hand. `.github/workflows/release.yml` does it all, from `main` only:

- **Every push to `main`** runs the full CI, then replaces the `edge` pre-release (binaries attached) and pushes the image as `:edge` and `:sha-<commit>`. Commits that only touch Markdown are skipped.
- **A versioned release** is started from the Actions tab: *Release* → *Run workflow*, with the version (for example `1.2.0`). Before that, on `main`:
  1. rename `## [Unreleased]` in `CHANGELOG.md` to `## [1.2.0] - <date>`, open a new empty `## [Unreleased]` above it, and update the link references at the bottom;
  2. set `version` and `appVersion` in `deploy/helm/xeronmx/Chart.yaml` to `1.2.0`.

  The workflow refuses to run if the tag already exists, if the changelog has no section for that version, or if the chart still points at another one. It then tags the exact commit it tested, publishes the release with that changelog section as its notes, and pushes `:1.2.0`, `:1.2` and `:latest`.
- **A pre-release** is the same, with *pre-release* ticked or a version such as `1.2.0-rc.1`. It gets only its own image tag: `:latest` stays on the last stable release. The chart check is skipped.

## Three non-negotiable design principles

These properties define the safety guarantees of XeronMX:

1. **Never become an open relay.** Mail is accepted only for domains explicitly configured and enabled. This enforcement lives in `session.Rcpt` with no bypass: no authenticated exceptions, no wildcards, and no test flags.
2. **When unsure, return 4xx, never 5xx.** A 4xx response instructs the sending server to retain the message and retry later. A 5xx causes an immediate bounce. Any non-permanent failure (such as full storage, I/O errors, or temporary lock) returns 4xx.
3. **Delete a message only after the primary accepts it.** Delivery is at-least-once. A duplicate message is an inconvenience; a lost message is a critical failure.

## Security

Do not report security vulnerabilities through public GitHub issues. Please follow the instructions in [SECURITY.md](SECURITY.md).

## Licence

XeronMX is licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE): free for noncommercial use, with commercial use licensed separately by the author. Releases up to and including 1.0.0 were published under the AGPL-3.0.
