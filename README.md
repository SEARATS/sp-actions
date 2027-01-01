# Sea Power Actions

Shared GitHub Actions for SEARATS builds, release scans and Discord notifications. Use a single action inside an existing pipeline or call a complete workflow. Keep the project's local build and test commands in its own repository.

## Scan a release

Save this as `.github/workflows/virus-scan.yml` and set the repository or organization secret `VT_API_KEY`. A manual run checks a draft without publishing it. A publication event checks the public assets and returns the release to draft on a failed scan.

```yaml
name: Check release
on:
  release:
    types: [published]
  workflow_dispatch:
    inputs:
      tag:
        description: Release tag
        required: true
permissions:
  contents: write
jobs:
  scan:
    uses: SEARATS/sp-actions/.github/workflows/scan-release.yml@v1.1.0
    with:
      tag: ${{ github.event.release.tag_name || inputs.tag }}
      pull-back: ${{ github.event_name == 'release' }}
      rate-limit-fallback: clamav
    secrets:
      vt-key: ${{ secrets.VT_API_KEY }}
```

Use a full commit SHA in production. Resolve the annotated version tag with `git ls-remote https://github.com/SEARATS/sp-actions.git 'refs/tags/v1.1.0^{}'`. Use the first column in place of `v1.1.0`. Enable weekly Dependabot updates for the `github-actions` ecosystem and group `SEARATS/sp-actions*` updates.

**Only scan packages intended for public distribution.** Unknown files can be uploaded to VirusTotal. Never stage credentials, game assemblies or private builds. The scanner checks SHA-256 first, de-duplicates identical files and requires results from at least 30 engines. A major detection or three detections block the release. For ZIPs and VSIX files over 200 MiB with embedded programs, the scanner checks the individual programs in place of submitting the whole archive. Use `inspect-programs: 'true'` on the action to also inspect embedded programs in smaller archives, including renamed Windows binaries. Text notes and checksum files are included in the manifest but skipped by VirusTotal.

The default fallback is `fail`. Opt in to `clamav` on a Linux runner with Docker to check the complete set with updated signatures after five consecutive HTTP 429 responses. Missing credentials, detections and other errors still fail. Only a manual dispatch with `restore: true` can restore a previously published draft after successful verification.

### The saved verdict

The workflow attaches `virus-scan.json` to the release, so nothing else has to ask VirusTotal: a free key allows 500 lookups a day for all repositories together. Other tools accept the verdict only if `files` equals the release's assets without `virus-scan.json` itself.

```json
{
 "schema": 1, "tag": "v1.0.0", "scanner": "virustotal", "checked": "2027-01-01T12:00:00+00:00",
 "files": {"Example.zip": "sha256:..."},
 "programs": [{"name": "Example.zip/Example.dll", "sha256": "...", "flagged": [], "engines": 70}]
}
```

- `scanner` is `clamav` after a rate limit fallback. `flagged` and `engines` are then null for programs without a VirusTotal result.
- With a key, publishing reuses a VirusTotal verdict that a workflow attached in the last 24 hours, for example for the draft. A manual run always scans again.
- Without `vt-key` the workflow asks nobody. It passes only when the maintainer's release tool attached a verdict about exactly these files.
- `allow-empty: true` passes a release without files. `inspect-programs` is on by default in the workflow.

A release tool on a maintainer's PC runs the same script: set `STAGE` to the folder with the final files and read `verdict` from `GITHUB_OUTPUT`.

## Check packages before publication

For a custom pipeline, put final files in a flat directory. Run these steps in a trusted job. Pass the scan step's `digests` output to downstream jobs through job outputs and download the same build artifact there.

```yaml
- id: scan
  uses: SEARATS/sp-actions/virus-scan@v1.1.0
  with:
    directory: release
    tag: ${{ github.ref_name }}
    vt-key: ${{ secrets.VT_API_KEY }}
    rate-limit-fallback: clamav
- id: checked
  uses: SEARATS/sp-actions/verify-release@v1.1.0
  with:
    path: release
    digests: ${{ steps.scan.outputs.digests }}
```

`verify-release` checks one file or the exact directory contents. A file path can contain `{version}` for the tag without its leading v. `publish-release` takes `directory`, `digests` and optionally the scan step's `verdict` in a separate job with contents write permission. It requires a version tag push, creates or resumes a draft, rejects conflicting assets and compares GitHub's hashes again before publication. Keep project-specific release notes, signing and registry publishing in the caller.

## Build a mod

```yaml
name: Build
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    uses: SEARATS/sp-actions/.github/workflows/build-dll-mod.yml@v1.1.0
    with:
      project: src/Example/Example.csproj
      dll: src/Example/bin/Release/net10.0/Example.dll
      package-name: Example
      sdk: 10.0.x
      tests: tests/Example.Tests.csproj
      assets: |
        _info.ini
        images/preview.png
```

Use the paths from your repository. Omit `sdk` for a root `global.json`. Omit `tests` and `assets` if unused. Set `submodules: true` if necessary. The workflow returns the uploaded artifact name in `artifact`. It includes only the selected DLL and explicit workspace assets, with their relative paths preserved. An existing output ZIP is never overwritten.

For tag releases, create a separate caller on `push` with `tags: ['v*']`. Change the workflow path to `release-dll-mod.yml`, grant the calling job `contents: write` and pass `secrets: { vt-key: "${{ secrets.VT_API_KEY }}" }`. Only the final job gets write access. Build and test code never runs in that job. Use protected version tags. A release published with the built-in GitHub token does not automatically trigger a second release workflow.

### Local game references

By default builds run on Ubuntu with public references. To use a pre-provisioned game, supply `channel: stable` or `channel: beta` and optionally `game-hash` with the expected SHA-256 of `Seapower-Scripts.dll`. This mode only runs on protected pushes. Restrict the `seapower-trusted` runner group to approved workflows, use isolated ephemeral runners and set `SP_MANAGED_STABLE` or `SP_MANAGED_BETA` to the appropriate Managed directory. Never run untrusted PR code on a machine with a game installation.

The build passes `GameManaged` and `ManagedDir` to MSBuild, disables the standard deployment switches and checks the assembly hash again after compilation. The package gets a generated `keel.ini` rule for that build. Existing mods with custom deployment targets, manifests or multiple DLLs should use the individual actions alongside their own scripts.

| Action | Typical inputs |
| --- | --- |
| [setup-dotnet](setup-dotnet/action.yml) | `global-json` or `version` |
| [setup-seapower](setup-seapower/action.yml) | `channel`, `expected-game-hash` |
| [build-mod](build-mod/action.yml) | `project`, `configuration`, `managed`, `expected-game-hash` |
| [test-mod](test-mod/action.yml) | `project`, `managed` |
| [package-mod](package-mod/action.yml) | `name`, `dll`, `assets`, `game-hash` |
| [virus-scan](virus-scan/action.yml) | `tag`, `vt-key`, optional `directory` and `attach` |
| [verify-release](verify-release/action.yml) | `path`, `digests` |
| [publish-release](publish-release/action.yml) | `directory`, `digests`, optional `verdict` |
| [discord](discord/action.yml) | `kind`, `webhook`, optional `tag` and `trim-install` |

## Discord

Keep the event filters and webhook secrets in the caller. For opened issues and pull requests, use a dedicated job with `permissions: {}` and no checkout. Never run pull request code in a job that has a webhook secret.

```yaml
- uses: SEARATS/sp-actions/discord@v1.1.0
  with:
    kind: feed
    webhook: ${{ secrets.DISCORD_FEED_WEBHOOK }}
```

Use `kind: release` for published releases with notes or `kind: phase` for selected completed issues. Mentions are disabled. Manual release reposts need a tag and contents read permission.

## Migration and maintenance

Replace `SEARATS/.github/virus-scan` with the pinned action here. Keep the existing tag, token and pull-back settings. For identical release jobs, use the reusable scanner above. Staged scans must omit pull-back and restore. Jobs that only read public assets can use contents read.

Run `python3 -I -m unittest discover -s tests` with Python 3.11 or newer. CI also runs a real container fallback with a simulated rate limit and builds the [fixture](tests/fixture) end to end. For a new version, land changes to actions first, update the shared workflow pins to that tested commit, run CI again and sign a new immutable version tag. Relative action paths in a reusable workflow would resolve against the caller's checkout.
