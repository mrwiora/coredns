#!/bin/sh
# Builds what labtest.yaml ships to the VMs: build/qemu-lab/bin.tar.gz.
set -eu
cd "$(dirname "$0")/../.."
out=build/qemu-lab
rm -rf "$out/bin"
mkdir -p "$out/bin"
export CGO_ENABLED=0
go build -trimpath -ldflags '-s -w' -o "$out/bin/coredns" .
go build -trimpath -ldflags '-s -w' -o "$out/bin/sazuctl" ./plugin/sazu/cmd/sazuctl
go build -trimpath -ldflags '-s -w' -o "$out/bin/sazu-watchd" ./plugin/sazu/cmd/sazu_watchd
go build -trimpath -ldflags '-s -w' -o "$out/bin/sazulab" ./tests/qemu-lab/sazulab
tar -C "$out/bin" -czf "$out/bin.tar.gz" .
ls -l "$out/bin.tar.gz"
