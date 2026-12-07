# chartaudit

Point it at a Helm chart and it tells you which images would actually get deployed, whether they're pinned by digest, and whether anything is signed.

I built it because reading a chart doesn't really tell you what you're installing. Images come from templates and whatever values you pass in, and a tag like `latest` can be a different image tomorrow. I wanted one command that shows me the final list and what's published next to each image.

## Install

```bash
go install github.com/bitflicker64/chartaudit@latest
```

Or clone it and build.

```bash
go build -o chartaudit .
```

## Usage

```bash
chartaudit ./path/to/chart
chartaudit ./chart -f prod.yaml --set hubble.enabled=true
chartaudit podinfo --repo https://stefanprodan.github.io/podinfo
chartaudit oci://ghcr.io/stefanprodan/charts/podinfo
```

It renders the chart like `helm template` does, so you don't need a cluster. If the chart has dependencies, run `helm dependency build` first.

It reads `containers`, `initContainers` and `ephemeralContainers` from anything that runs pods, including install and upgrade hooks. I skip `helm test` hooks because a normal install never runs them. Pass `--include-tests` if you want them.

You don't need to log in anywhere. If you've already done `docker login`, it uses that.

### What the columns mean

| Column | What it checks |
|---|---|
| PINNED | `digest`, `NO (tag)`, or `NO (latest)` for `latest` or no tag at all |
| SIGNATURE | cosign `.sig` tag, sigstore bundle, cosign referrer or Notation signature |
| ATTESTATION | cosign `.att` tag, referrers, or BuildKit provenance inside the image index |
| SBOM | cosign `.sbom` tag, or an SPDX or CycloneDX attestation |

The last three say `yes`, `no` or `unknown`. If a lookup fails because of a timeout, rate limit or access error, you get `unknown`. I didn't want a flaky registry to look like a real answer.

If you see `buildkit-unsigned`, `docker buildx` attached some provenance to the image. That's nice to have, but nobody signed it, so I don't count it as a signature.

### Output formats

```bash
chartaudit ./chart --format json
chartaudit ./chart --format markdown
```

### Pinning

`--pin` prints every image with its current digest so you can paste it into your values.

```bash
chartaudit ./chart --pin
```

### CI

```bash
chartaudit ./chart --fail-on unpinned,unsigned
```

It exits `0` when everything passes, `1` when a rule fails and `2` when it couldn't run at all. An `unknown` signature fails the `unsigned` rule, so a registry outage can't give you a green build.

## What I found on real charts

I ran these on 17 December 2026. Tags move, so you might get something different.

### Apache HugeGraph

This is the [distributed chart](https://github.com/apache/hugegraph/tree/master/helm/hugegraph) at commit `1f489d2`, run with `-f values-rag.yaml --set hubble.enabled=true --set vermeer.enabled=true`. I shortened the digest to fit.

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

I wrote the first version of this chart, so this one's on me too. Five of the six images follow `latest`, and none of them has a signature or an SBOM.

Here's `--pin` on the default install.

```text
hugegraph/hubble:latest@sha256:1d0b0d60c70b34045aab851f5f21b2d3374f12a14e2c30ca790fb29bd08a0d4f
hugegraph/pd:latest@sha256:d1dd8f405ea2bfcc9d02c96457be4f0b1be73709c30c45e4fe616eac6503c2ee
hugegraph/server:latest@sha256:93f0884cac1fc8a8167f8cea3e863fa67c0c1bf0654cd557cee8c68f06ec9d8b
hugegraph/store:latest@sha256:3aae635a11453f8e9aef82024fa6d05c9b1baab9661e8081c3ac7b0d9bcb03c5
```

### Kepler

The [Kepler chart](https://github.com/sustainable-computing-io/kepler/tree/main/manifests/helm/kepler). The dev chart defaults to `latest`, which is unsigned. The current release, v0.14.3, is signed.

```text
IMAGE                                            PINNED       SIGNATURE              ATTESTATION              SBOM
quay.io/sustainable_computing_io/kepler:latest   NO (latest)  no                     yes (buildkit-unsigned)  no
quay.io/sustainable_computing_io/kepler:v0.14.3  NO (tag)     yes (sigstore-bundle)  yes (buildkit-unsigned)  no
```

The dev chart ships `latest` by default, so out of the box you get an unsigned image. The released v0.14.3 picked up a sigstore signature in December 2026.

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

The report shows up in the job summary. It builds from source, so it sets up Go on the runner. You can also pass `set` and `args`, one per line.

## What it doesn't do yet

- It doesn't verify anything. A `yes` means something is published. It says nothing about who signed it or whether you should trust it.
- It misses images passed through env vars, command args or custom resources, so operator-managed images won't show up.
- `lookup` returns nothing while rendering, same as `helm template`.
- It checks signatures on the digest the tag points to. If someone only signed the per-platform manifests, it won't see that.
- It reads BuildKit provenance from the first platform only.
- It only looks in the registry, so attestations kept in GitHub's attestation API are missed.

## Next

- Keyless sigstore verification against the identity and issuer you expect
- SLSA provenance checks for builder and source repo
- Looking up known vulnerabilities in OSV

## Other tools you should know

[frizbee](https://github.com/stacklok/frizbee) by Stacklok pins images and GitHub Actions to digests in your files. [Trivy](https://github.com/aquasecurity/trivy) scans for vulnerabilities and misconfigurations. [cosign](https://github.com/sigstore/cosign) is what you want when you need to verify who signed something.

chartaudit sits one level up. It looks at the whole chart after your values are applied and puts pinning, signatures and provenance in one table.

## License

Apache-2.0
