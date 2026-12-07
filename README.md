# chartaudit

chartaudit renders a Helm chart and tells you, for every image it would actually deploy, whether the image is pinned by digest and whether a signature, attestation or SBOM is published next to it.

What you install from a chart isn't what you reviewed unless the images are pinned and signed. A tag like `latest` can point somewhere else tomorrow, and reading `values.yaml` doesn't tell you which images end up in the cluster once your own values are applied. I wrote this to answer that for the charts I work on.

## Install

```bash
go install github.com/bitflicker64/chartaudit@latest
```

Or from a clone:

```bash
go build -o chartaudit .
```

## Usage

```bash
chartaudit ./path/to/chart
chartaudit ./chart -f prod.yaml --set hubble.enabled=true
chartaudit kepler --repo https://example.com/charts --version 1.2.3
chartaudit oci://registry.example.com/charts/app --version 1.2.3
```

It renders the chart the way `helm template` does, so no cluster is needed. Images come from `containers`, `initContainers` and `ephemeralContainers` in Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs and CronJobs, including install and upgrade hooks. `helm test` hooks are skipped unless you pass `--include-tests`. Charts with dependencies need `helm dependency build` first.

Registry access is anonymous unless you have already run `docker login`.

| Column | Meaning |
|---|---|
| PINNED | `digest`, `NO (tag)`, or `NO (latest)` for `latest` or no tag |
| SIGNATURE | cosign `.sig` tag, sigstore bundle or cosign referrer, Notation signature |
| ATTESTATION | cosign `.att` tag, referrers, or BuildKit attestations inside the image index |
| SBOM | cosign `.sbom` tag, or an SPDX or CycloneDX attestation |

Every column is `yes`, `no` or `unknown`. A lookup that fails (timeout, rate limit, access denied) is `unknown`, never `no`.

`buildkit-unsigned` means `docker buildx` attached provenance to the image index. It describes how the image was built, but nothing signs it, so it doesn't count as a signature.

### Output formats

```bash
chartaudit ./chart --format json
chartaudit ./chart --format markdown
```

### Pinning

`--pin` prints each image with its current digest, ready to paste into your values:

```bash
chartaudit ./chart --pin
```

### CI

```bash
chartaudit ./chart --fail-on unpinned,unsigned
```

Exit codes: `0` passed, `1` a `--fail-on` rule matched, `2` bad usage or the chart did not render. An `unknown` signature fails `unsigned`, so a registry outage can't turn into a green build.

## Example output

Real runs from 17 December 2026. Tags move, so your results may differ.

### Apache HugeGraph

The chart in [apache/hugegraph](https://github.com/apache/hugegraph/tree/master/helm/hugegraph) at commit `1f489d2`, with `-f values-rag.yaml --set hubble.enabled=true --set vermeer.enabled=true` (digest shortened here):

```text
IMAGE                          PINNED       SIGNATURE  ATTESTATION              SBOM
hugegraph/hubble:latest        NO (latest)  no         yes (buildkit-unsigned)  no
hugegraph/pd:latest            NO (latest)  no         yes (buildkit-unsigned)  no
hugegraph/rag@sha256:4eec...   digest       no         yes (buildkit-unsigned)  no
hugegraph/server:latest        NO (latest)  no         yes (buildkit-unsigned)  no
hugegraph/store:latest         NO (latest)  no         yes (buildkit-unsigned)  no
hugegraph/vermeer:latest       NO (latest)  no         yes (buildkit-unsigned)  no

6 images: 1 pinned by digest, 0 with a signature, 6 with an attestation
```

I wrote the first version of this chart, so this is my own homework. Five of six images follow `latest`, and none has a signature or an SBOM.

`--pin` on the default install:

```text
hugegraph/hubble:latest@sha256:1d0b0d60c70b34045aab851f5f21b2d3374f12a14e2c30ca790fb29bd08a0d4f
hugegraph/pd:latest@sha256:d1dd8f405ea2bfcc9d02c96457be4f0b1be73709c30c45e4fe616eac6503c2ee
hugegraph/server:latest@sha256:93f0884cac1fc8a8167f8cea3e863fa67c0c1bf0654cd557cee8c68f06ec9d8b
hugegraph/store:latest@sha256:3aae635a11453f8e9aef82024fa6d05c9b1baab9661e8081c3ac7b0d9bcb03c5
```

### Kepler

The chart in [sustainable-computing-io/kepler](https://github.com/sustainable-computing-io/kepler/tree/main/manifests/helm/kepler) at commit `bd8f3fb8`, first with defaults, then with `--set image.tag=v0.13.0`:

```text
IMAGE                                            PINNED       SIGNATURE  ATTESTATION              SBOM
quay.io/sustainable_computing_io/kepler:latest   NO (latest)  no         yes (buildkit-unsigned)  no
quay.io/sustainable_computing_io/kepler:v0.13.0  NO (tag)     no         yes (buildkit-unsigned)  no
```

The default install follows `latest`. The `v0.13.0` release has BuildKit provenance but no signature.

## GitHub Action

```yaml
- uses: actions/checkout@v7
- uses: bitflicker64/chartaudit@main
  with:
    chart: charts/my-app
    values: |
      charts/my-app/values-prod.yaml
    fail-on: unpinned
```

The report is added to the job summary. The action builds chartaudit from source and sets up Go to do it. Other inputs: `set` and `args`, one entry per line.

## Limitations

- Presence only. chartaudit does not verify any signature or check who signed. A `yes` means something is published, not that you should trust it.
- Images passed through environment variables, command arguments or custom resources (operators) are not found.
- `lookup` returns nothing during rendering, the same as `helm template`.
- Signatures are looked up for the digest the tag points to. A signature attached only to a per-platform manifest is missed.
- BuildKit attestations are read from the first platform only.
- Attestations kept outside the registry, such as in GitHub's attestation API, are not checked.

## Roadmap

- Keyless sigstore verification against an expected identity and issuer
- SLSA provenance checks (builder and source repository)
- OSV lookup for known vulnerabilities

## Related tools

- [frizbee](https://github.com/stacklok/frizbee) from Stacklok pins container images and GitHub Actions to digests in your files.
- [Trivy](https://github.com/aquasecurity/trivy) scans images and charts for vulnerabilities and misconfigurations.
- [cosign](https://github.com/sigstore/cosign) signs and verifies images. Use it when you need to check who signed.

chartaudit works at the chart level: the images left after your values are applied, with pinning and signature and provenance presence in one report.

## License

Apache-2.0
