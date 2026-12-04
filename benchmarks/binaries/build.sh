#!/bin/sh
# Builds every benchmark artifact deterministically. Runs INSIDE the pinned build container:
#   /src  (read-only)  = benchmarks/binaries
#   /out               = output directory (dev/ and holdout/)
set -eu
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"   # 2026-01-01T00:00:00Z
export LC_ALL=C TZ=UTC
umask 022
CFLAGS_COMMON="-ffile-prefix-map=/src=. -fno-ident -Wall"
LDFLAGS_COMMON="-Wl,--build-id=sha1"
S=/src/src; D=/out/dev; H=/out/holdout
mkdir -p "$D" "$H"

cc_x86() { gcc $CFLAGS_COMMON "$@" $LDFLAGS_COMMON; }

# ---------------------------------------------------------------- dev
cc_x86 -O2 -o "$D/vault-dyn" "$S/dev/vault_dyn.c" -lcrypto
cc_x86 -O2 -o "$D/sodium-dyn" "$S/dev/sodium_dyn.c" -lsodium
cc_x86 -O2 -static -o "$D/hasher-static" "$S/dev/hasher.c" "$S/dev/sha256.c" "$S/dev/md5.c"
strip --strip-all "$D/hasher-static"
cc_x86 -O2 -o "$D/hello-dyn" "$S/dev/hello.c"   # control: no crypto
cc_x86 -Os -static -o "$D/cipher-static" "$S/dev/cipher.c" "$S/dev/aes.c" "$S/dev/chacha.c"

# dev firmware: 512-byte vendor header + squashfs rootfs (with a copy of vault-dyn)
R=$(mktemp -d); cp -a /src/fw/dev/rootfs/. "$R/"; mkdir -p "$R/usr/bin"; cp "$D/vault-dyn" "$R/usr/bin/vault"
find "$R" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
mksquashfs "$R" /tmp/rootfs.sqsh -noappend -all-root -no-xattrs -comp gzip \
  -processors 1 -quiet  # timestamps come from SOURCE_DATE_EPOCH
{ printf 'ACMEFW01router-r2\n'; head -c 494 /dev/zero; cat /tmp/rootfs.sqsh; } > "$D/router-fw.bin"
rm -rf "$R" /tmp/rootfs.sqsh

# ---------------------------------------------------------------- holdout
cc_x86 -O0 -o "$H/gateway-dyn" "$S/holdout/gateway_dyn.c" -lssl -lcrypto
cc_x86 -O2 -o "$H/uplink-dyn" "$S/holdout/mbed_dyn.c" -lmbedcrypto
strip --strip-all "$H/uplink-dyn"
aarch64-linux-gnu-gcc $CFLAGS_COMMON -O2 -static -o "$H/signer-static-arm64" \
  "$S/holdout/pq.c" "$S/holdout/sha512.c" "$S/holdout/keccak.c" $LDFLAGS_COMMON
aarch64-linux-gnu-strip --strip-all "$H/signer-static-arm64"
cc_x86 -O2 -static -o "$H/counter-static" "$S/holdout/counter.c"   # control: no crypto
strip --strip-all "$H/counter-static"
cc_x86 -O0 -static -o "$H/legacy-static" "$S/holdout/legacy.c" "$S/holdout/sha1_imm.c" "$S/holdout/des_tables.c"

# holdout firmware: gzip'd cpio initramfs (with a copy of uplink-dyn)
R=$(mktemp -d); cp -a /src/fw/holdout/rootfs/. "$R/"; mkdir -p "$R/usr/bin"; cp "$H/uplink-dyn" "$R/usr/bin/uplink"
find "$R" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
( cd "$R" && find . -mindepth 1 | sort | cpio -o -H newc --reproducible --owner=0:0 --quiet ) | gzip -n -9 > "$H/cam-fw.img"
rm -rf "$R"

( cd /out && find . -type f | sort | xargs sha256sum )
