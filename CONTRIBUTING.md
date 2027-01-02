# Contributing

Use GitHub Issues to report a reproducible defect or propose a feature. Include the UniFi Network version and MCP client when relevant. Use synthetic inputs in examples, tests, and command output. Follow the [Code of Conduct](CODE_OF_CONDUCT.md). Report vulnerabilities through [the private reporting process](SECURITY.md).

Open pull requests against `main`. Use [Conventional Commits](https://www.conventionalcommits.org/) and explain the user-visible behavior and the checks you ran. Follow the public-content checks in [AGENTS.md](AGENTS.md).

The protected branch requires green CI and independent review of the exact pull request head. ExactMerge may merge approved changes only in the allowlisted paths declared in [.github/exactmerge.toml](.github/exactmerge.toml). A maintainer merges every other change, including workflows, `.github/**`, approval/policy/firewall/TLS/SSH/runtime/CLI code, write-contract and packaging tests, scripts, dependencies, release manifests, and root policy files. A maintainer also merges every pull request from a fork. After each merge job, `advance` in `exactmerge.yml` updates one approved pull request of this repository that is behind `main`, so that its checks run again. It never merges.

If a pull request receives review feedback or a follow-up question and there is no reply within 48 hours, the maintainer may take over the task to finish it in a fresh pull request (crediting you) and close the stalled pull request.

Release Please prepares a release pull request from versioned changes. Merging it is the maintainer's approval of the exact version and source commit, and the only approval of a release. The workflow reads the repository secret `RELEASE_PLEASE_TOKEN`.

After the merge, Release Please creates the version tag and a draft GitHub release. The tag starts [release.yml](.github/workflows/release.yml), which verifies the tag, builds 6 multi-platform static Go wheels (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, `windows/arm64`) and standalone `.tar.gz`/`.zip` archives with `scripts/build_wheels.py`, smoke-tests both binaries from each wheel in clean virtual environments on Linux, macOS, and Windows runners (and from the Linux `amd64` archive), uploads the wheels to PyPI with trusted publishing, writes a SHA-256 checksum table into the draft release notes, finalizes and attests all wheels and archives on the GitHub Release, and publishes and attests the multi-arch OCI image (`ghcr.io/mikomiel/unifi-agent-mcp`). Publishing makes the release immutable. Do not upload a file or publish a draft by hand.

To continue a failed release, run the failed jobs again or run `gh workflow run release.yml --ref vX.Y.Z`. If the code is wrong, release the next version. The [release actions](https://github.com/mikomiel/exactmerge/blob/main/docs/release-actions.md) describe the checks and their refusals.
