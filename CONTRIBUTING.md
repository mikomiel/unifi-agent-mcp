# Contributing

Use GitHub Issues to report a reproducible defect or propose a feature. Include the UniFi Network version and MCP client when relevant. Use synthetic inputs in examples, tests, and command output. Follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities through [the private reporting process](SECURITY.md).

Open pull requests against `main`. Use [Conventional Commits](https://www.conventionalcommits.org/) and explain the user-visible behavior and the checks you ran. Follow the public-content checks in [AGENTS.md](AGENTS.md).

The protected branch requires green CI and independent review of the exact pull request head. Merge Guard may merge approved changes only in the allowlisted paths declared in [.github/merge-guard.toml](.github/merge-guard.toml), including the active Go source paths `cmd/**` and `internal/**` along with `README.md`, `CHANGELOG.md`, `docs/**`, and `openspec/**`; `.github/merge-guard.toml` remains the authoritative policy file. A maintainer merges every other change, including workflows, `.github/**`, tests, scripts, dependencies, release manifests, and root policy files. A maintainer also merges every pull request from a fork.

Release Please prepares a release pull request from versioned changes. Merging it is the maintainer's approval of the exact version and source commit, and the only approval of a release. The workflow reads the repository secret `RELEASE_PLEASE_TOKEN`.

After the merge, Release Please creates the version tag and a draft GitHub release. The tag starts [release.yml](.github/workflows/release.yml), which verifies the tag, builds 4 multi-platform static Go wheels (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`) with `scripts/build_wheels.py`, smoke-tests each wheel in a clean virtual environment on Linux and macOS runners, uploads the wheels to PyPI with trusted publishing, and finalizes and attests the same files on the GitHub Release. Publishing makes the release immutable. Do not upload a file or publish a draft by hand.

To continue a failed release, run the failed jobs again or run `gh workflow run release.yml --ref vX.Y.Z`. If the code is wrong, release the next version. The [release actions](https://github.com/mikomiel/merge-guard/blob/main/docs/release-actions.md) describe the checks and their refusals.
