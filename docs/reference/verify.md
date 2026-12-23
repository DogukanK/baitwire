# Verifying a release

Two ways to check that a release is what this repository's source makes:
ask who built it, or build it again. For how to install one, see
[Getting it](../deploy.md#getting-it).

## Who built it

The release workflow signs a build provenance: a record that these bytes
were built by it, from this tag. With the [GitHub CLI](https://cli.github.com/),
for a binary:

```sh
gh attestation verify baitwire_v0.1.2_linux_amd64 --repo DogukanK/baitwire
```

And for the image:

```sh
gh attestation verify oci://ghcr.io/dogukank/baitwire:v0.1.2 --repo DogukanK/baitwire
```

It ends with status 0 when the record is there and fits, and says what is
wrong otherwise.

Releases after v0.1.2 also carry the binaries' record as a file,
`baitwire_VERSION.intoto.jsonl`, one for all of them. With it, the check
does not ask GitHub for the record:

```sh
gh attestation verify baitwire_VERSION_linux_amd64 --repo DogukanK/baitwire \
  --bundle baitwire_VERSION.intoto.jsonl
```

Images after v0.1.2 have two more things beside them in the registry: a
list of what is inside (an SBOM) and the build's own account of its steps.

```sh
docker buildx imagetools inspect ghcr.io/dogukank/baitwire:VERSION --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/dogukank/baitwire:VERSION --format '{{ json .Provenance }}'
```

## Build it again

The binaries are reproducible: the same source, the same Go and the same
flags give the same bytes, on any machine. So you can build one yourself
and compare its SHA-256 with the one in `SHA256SUMS`, and trust neither
GitHub nor us for it.

1. See which Go built the release. Any binary of it says so:

   ```sh
   go version baitwire_v0.1.2_linux_amd64   # go1.27.5
   ```

2. Clone the tag. It must be a clone, with nothing changed in it: Go writes
   the tag and the commit into the binary, and an archive of the source has
   neither.

   ```sh
   git clone --depth 1 --branch v0.1.2 https://github.com/DogukanK/baitwire
   cd baitwire
   ```

3. Build with that Go and the release's own flags. `GOTOOLCHAIN` fetches
   that Go if yours is another:

   ```sh
   GOTOOLCHAIN=go1.27.5 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
     go build -trimpath -ldflags='-s -w' -o ../baitwire-rebuilt ./cmd/baitwire
   ```

4. Compare:

   ```sh
   sha256sum ../baitwire-rebuilt   # on macOS: shasum -a 256
   ```

   For v0.1.2 on linux/amd64 it is
   `35c3fc9c8493a8b0ef57fd35775d70582d9d874240887869024a3871e7c08d5e`, the
   line in that release's `SHA256SUMS`.

`-trimpath` keeps your folder names out of the binary, `CGO_ENABLED=0`
keeps your C compiler out of it, and `-s -w` leaves out the symbol table
and the debug data. For another system, set `GOOS` to `linux` or `darwin`
and `GOARCH` to `amd64` or `arm64`.

If the sum differs, look at `go version -m` of both files: it lists the Go,
the flags and the commit, and shows which one is not the same.

The binary inside the image is another build: it has its version from a
flag, since the image is built without the repository's history. So its sum
is not in `SHA256SUMS`. Check the image by its provenance.
