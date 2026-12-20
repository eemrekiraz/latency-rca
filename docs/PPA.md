# Publishing to an apt repository

Today latency-rca ships as a `.deb` on GitHub Releases plus a one-line
installer:

```sh
curl -fsSL https://raw.githubusercontent.com/eemrekiraz/latency-rca/main/scripts/install.sh | sudo sh
```

To make it `sudo apt install latency-rca` there are two routes.

## Route A: Launchpad PPA (best for Ubuntu)

A PPA builds from a *source* package on Launchpad's servers, so the build must
work offline: vendor the Go modules and commit the generated eBPF object.

1. Create a Launchpad account, upload your GPG key and sign the Ubuntu Code of
   Conduct (https://launchpad.net/~/+editpgpkeys).
2. Create the PPA: https://launchpad.net/~YOURNAME/+activate-ppa, name it
   `latency-rca`.
3. On an Ubuntu machine:
   ```sh
   sudo apt install devscripts debhelper dh-golang golang-go dput
   go mod vendor
   # debian/ directory: control (Build-Depends: debhelper-compat (= 13), golang-go (>= 2:1.22)),
   # rules (dh $@ with override_dh_auto_build running `go build -mod=vendor ./cmd/latency-rca`)
   debuild -S -sa -k<YOURKEYID>
   dput ppa:YOURNAME/latency-rca ../latency-rca_<version>_source.changes
   ```
4. Users then run:
   ```sh
   sudo add-apt-repository ppa:YOURNAME/latency-rca
   sudo apt install latency-rca
   ```

Launchpad builds one package per Ubuntu series (jammy, noble, ...); bump the
version suffix (`0.1.0-1~noble1`) per series.

## Route B: self-hosted apt repo on GitHub Pages

Works for Debian too and reuses the `.deb` that CI already builds.

1. Create a signing key for the repo: `gpg --quick-gen-key "latency-rca apt" default default never`
   and store the private key as the `APT_GPG_KEY` Actions secret.
2. In the release workflow, after building the `.deb`, run `reprepro` (or
   `aptly`) into a `gh-pages` branch with `dists/stable/main/binary-amd64` and
   publish the public key as `key.gpg`.
3. Users then run:
   ```sh
   curl -fsSL https://eemrekiraz.github.io/latency-rca/key.gpg | sudo gpg --dearmor -o /usr/share/keyrings/latency-rca.gpg
   echo "deb [signed-by=/usr/share/keyrings/latency-rca.gpg] https://eemrekiraz.github.io/latency-rca stable main" | sudo tee /etc/apt/sources.list.d/latency-rca.list
   sudo apt update && sudo apt install latency-rca
   ```
