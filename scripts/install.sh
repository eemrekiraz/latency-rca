#!/bin/sh
# One-line install: curl -fsSL https://raw.githubusercontent.com/eemrekiraz/latency-rca/main/scripts/install.sh | sudo sh
set -eu
REPO="eemrekiraz/latency-rca"
arch=$(dpkg --print-architecture 2>/dev/null || uname -m)
case "$arch" in
  amd64|x86_64) arch=amd64 ;;
  *) echo "latency-rca: only amd64 packages are published for now (got $arch)" >&2; exit 1 ;;
esac
[ -r /sys/kernel/btf/vmlinux ] || { echo "latency-rca: kernel has no BTF (/sys/kernel/btf/vmlinux); need Ubuntu 20.10+/Debian 11+ or a BTF-enabled kernel" >&2; exit 1; }
api="https://api.github.com/repos/$REPO/releases/latest"
url=$(curl -fsSL "$api" | grep -o "https://[^\"]*latency-rca_[^\"]*_${arch}\.deb" | head -n1)
[ -n "$url" ] || { echo "latency-rca: no .deb found in the latest release" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
echo "Downloading $url"
curl -fsSL -o "$tmp/latency-rca.deb" "$url"
if command -v apt-get >/dev/null 2>&1; then
  apt-get install -y "$tmp/latency-rca.deb"
else
  dpkg -i "$tmp/latency-rca.deb"
fi
echo "Installed: $(latency-rca --version). Try: sudo latency-rca --port 8080"
