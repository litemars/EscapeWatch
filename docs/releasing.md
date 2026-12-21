# Releasing

EscapeWatch ships as portable, statically linked binaries built reproducibly
with [GoReleaser](https://goreleaser.com/). A release is signed and carries SLSA
build provenance, so consumers can verify both *what* they downloaded and *that
it was built by this repository's workflow*.

## What a release contains

For each tag `vX.Y.Z` the pipeline publishes, to the GitHub release:

- `escapewatch_X.Y.Z_linux_amd64.tar.gz` and `..._linux_arm64.tar.gz` — static
  (CGO-disabled, `-trimpath`, stripped) binaries plus `README.md`, `LICENSE*`,
  and `docs/`.
- `checksums.txt` — SHA-256 of every archive.
- `checksums.txt.sig` and `checksums.txt.pem` — a keyless [cosign](https://docs.sigstore.dev/)
  signature and its certificate over the checksum manifest.
- `*.sbom.json` — a [syft](https://github.com/anchore/syft) SBOM per archive.
- A build-provenance attestation (via `actions/attest-build-provenance`),
  queryable with `gh attestation verify`.

Reproducibility: the build embeds the commit timestamp (`mod_timestamp`), disables
CGO, and uses `-trimpath`, so the same tag and toolchain produce byte-identical
binaries.

## Installing a release

The binary is static, so inside a container you can download and run it directly:

```bash
VERSION=0.4.0
case "$(uname -m)" in
  x86_64)        ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac

curl -fsSL "https://github.com/litemars/EscapeWatch/releases/download/v${VERSION}/escapewatch_${VERSION}_linux_${ARCH}.tar.gz" \
  | tar -xzf - escapewatch
./escapewatch --format json
```

Resolve the newest version automatically with:

```bash
VERSION=$(curl -fsSL https://api.github.com/repos/litemars/EscapeWatch/releases/latest \
  | grep '"tag_name":' | cut -d'"' -f4 | sed 's/^v//')
```

For untrusted environments, verify the signature and checksum first (see
[Verifying a downloaded release](#verifying-a-downloaded-release)) before
executing the binary.

## Cutting a release

Releases are tag-driven. From a clean `main` with tests green:

```bash
git tag v0.4.0
git push origin v0.4.0
```

The tag push triggers [.github/workflows/release.yml](../.github/workflows/release.yml),
which runs `go vet` and `go test` (via the GoReleaser `before` hooks), builds and
signs the artifacts, and creates the GitHub release. The binary's `--version`
reports the tag (injected with `-X main.version`); untagged local builds report
the in-tree `internal/meta.Version`.

No secrets are required: signing uses the workflow's OIDC identity
(`id-token: write`), and the release uses the automatic `GITHUB_TOKEN`.

## Validating locally

GoReleaser is not required for day-to-day work, but you can dry-run it:

```bash
make go-release-check       # validate .goreleaser.yaml (goreleaser check)
make go-release-snapshot    # full local build into dist/ (skips sign+sbom)
make go-crosscompile        # just the two static binaries, no goreleaser
```

## Verifying a downloaded release

Verify the checksum signature (keyless cosign; the identity is the release
workflow):

```bash
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/litemars/EscapeWatch/.github/workflows/release.yml@.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  checksums.txt

# Then confirm the archive matches the (now-trusted) manifest:
sha256sum --check --ignore-missing checksums.txt
```

Verify build provenance for an archive:

```bash
gh attestation verify escapewatch_0.4.0_linux_amd64.tar.gz --repo litemars/EscapeWatch
```
