# Verify a release

GitHub Actions builds each release from the tagged source, signs it and publishes it. You can check that the copy you run is that build.

You need [`gh`](https://cli.github.com) for the files, or [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/) for the image. Releases from `0.4.0` have these signatures.

## The Docker image

```sh
cosign verify docker.io/ttindall/photophore:0.4.0 \
  --certificate-identity https://github.com/Phrourios/photophore/.github/workflows/release.yml@refs/tags/v0.4.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`cosign` prints the claims it checked and exits with 0. It fails when somebody else built the image or changed it.

To run the exact image you verified, use the digest from the [release page](https://github.com/Phrourios/photophore/releases) in place of the tag:

```sh
docker pull docker.io/ttindall/photophore@sha256:<digest>
```

## The quick check and the source archive

Download the file from the release page, then ask GitHub who built it:

```sh
gh release download v0.4.0 --repo Phrourios/photophore --pattern check.py
gh attestation verify check.py --repo Phrourios/photophore
```

The copy at `https://photophore.dev/check.py` is the same file. Compare its checksum with `SHA256SUMS` on the release page:

```sh
sha256sum check.py
```

## What goes into the image

- **Pinned inputs.** The base image has a fixed digest. Python packages install with `--require-hashes`, so a changed package stops the build.
- **A bill of materials.** Each image carries an SBOM and build provenance:

    ```sh
    docker buildx imagetools inspect docker.io/ttindall/photophore:0.4.0 --format '{{ json .SBOM }}'
    ```

- **No secrets.** The image holds no key, database or sensor. It runs as user 10001 with a read-only root in the Compose file.

A second build of the same tag has the same source and the same package versions. Its digest can differ, because file times differ.

## Report a problem

If a check fails, do not run the file. Follow the [security policy](SECURITY.md) and report it privately.
