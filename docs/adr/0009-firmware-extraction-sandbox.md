# ADR-0009: Firmware extraction in a sandbox, with hard limits

- Status: accepted
- Date: 2026-12-04

## Context

Firmware images (squashfs, cpio, uImage, nested gzip/xz/tar, vendor containers) must be
unpacked before the binary, cert and config detectors can see inside. Unpacking is the most
dangerous thing JANUS does. Firmware is attacker-controllable input, and extractors are large
C codebases. Classic attacks include:

- decompression bombs (KiB → TiB);
- inode bombs (millions of empty files);
- nesting bombs;
- path traversal (`../../etc/cron.d/x`, absolute paths, symlinks or hardlinks pointing out
  of the work dir);
- device nodes;
- extractor exploits.

The defensive-only rule and "never break anything" apply to the scanning host first.

## Options

1. Run `unblob` or `binwalk -e` on the host. Rejected: one extractor bug compromises the host,
   and limits can only be applied after the damage.
2. Python-native extraction for a few formats (`tarfile`, `zipfile`, `gzip`). Safe-ish, but it
   misses squashfs, UBI, JFFS2, vendor carving and so on, which is the reason unblob exists.
3. `unblob` **only inside a locked-down container**, with kernel-enforced caps, streaming the
   result to the host as a tar that the host re-validates with its own limits. This is
   defence in depth: either layer alone stops each listed attack.

## Decision

Option 3. Extraction is **opt-in** (`janus scan --extract-firmware`). Without it, the
`firmware` detector only scans raw bytes for constants and banners (ADR-0008) and records that
it did not unpack the image.

### Container (layer 1, kernel-enforced)

- Image: `ghcr.io/onekey-sec/unblob@sha256:b1c02f12550cec15516f1e5acc8dcb0a1422462f576a431ae83269c41fb02b53`
  (unblob 26.11.26). Pinned by digest, always run with `--platform linux/amd64`, emulated on
  Apple Silicon.
- Flags:
  - isolation: `--network none`, `--read-only`, `--cap-drop ALL`,
    `--security-opt no-new-privileges`, `--user 1000:1000`;
  - resources: `--pids-limit 256`, `--memory 1g`, `--cpus 2`;
  - lifecycle: `--rm`, and a unique `--name` so the host can `docker kill` it.
- Input: the image is bind-mounted **read-only** as one file. Nothing else from the host is
  mounted.
- Output: written to `--tmpfs /work:size=<max_total_bytes>,nr_inodes=<max_files>`. Disk use
  and file count are capped by the kernel, and the container sees `ENOSPC` instead of
  filling the host. `/tmp` is a small tmpfs as well.
- `unblob -d <max_depth>` caps the recursion depth.
- The container ends with `tar -C /work/out -cf - .` to **stdout**. No host path is ever
  written by the container.
- **Detecting cap hits.** When unblob hits ENOSPC it logs the error but still exits 0. This
  was found by the Docker integration tests: a gzip bomb produced silently truncated output.
  The container script therefore checks three things after unblob:
  - "No space left on device" in unblob's log;
  - free tmpfs blocks below a small margin;
  - free tmpfs inodes below a small margin.
  If any holds, the script exits with **75**, and the host turns that into
  `ExtractionLimitExceeded`. Partial output is discarded, not presented as complete.

### Host (layer 2, `janus.detectors.firmware.safe_extract`)

The tar stream is read member by member (`tarfile` streaming mode, `r|`) into a fresh
`tempfile.mkdtemp()` work dir:

| Limit | Default | Enforced how |
|---|---:|---|
| total extracted bytes | 512 MiB | running sum of member sizes, *and* counting bytes as they are actually written |
| files | 20,000 | member count |
| single file | 128 MiB | member size and bytes written |
| path depth | 32 components | relative path parts |
| unblob recursion | 8 | `unblob -d` |
| wall-clock | 300 s | `subprocess` timeout, then `docker kill` |

Members are refused, not "sanitised", when any of these hold:

- an absolute path, a `..` component, or a NUL byte in the name;
- a resolved destination outside the work dir;
- a symlink, hardlink, device, FIFO or other non-regular, non-directory member.

These are recorded as skipped. Crossing a size, count, depth or time limit aborts the whole
extraction: the container is killed, the partial work dir is deleted, and the scan records a
`ScanError("firmware extraction limit exceeded: …")`. Partial results are never presented as
complete.

The limits are a frozen dataclass (`ExtractionLimits`) that the CLI can only **lower**, never
raise above the defaults.

### Scanning the extracted tree

The binary, certs, config, deps and source detectors run over the extracted files. Findings
are attributed to the image with a jar-URL-style path:

- `Location.path = "<image path>!/<path inside the image>"`. The inner path is relative to
  the extraction root, with unblob's carve directories kept.
- `line` is the line in the inner file.
- The detector is `firmware`, and `properties.inner_detector` keeps the inner detector's name.

This keeps finding IDs distinct per inner file. The benchmark matches on the image path plus
a suffix of the inner path, so labels do not depend on unblob's carve-directory names.
Extracted files are never executed. The work dir is removed when the scan of that image ends.

## Consequences

- **Docker becomes a runtime requirement, but only for `--extract-firmware`.** Without
  Docker, JANUS still scans raw firmware bytes and says that extraction was skipped.
- **Emulation cost.** On Apple Silicon the amd64 image runs under emulation, so extraction is
  slower; correctness is unchanged.
- **Testing.** Every host limit has a unit test with crafted tar streams (bomb, inode flood,
  depth, oversized member, traversal, symlink, hardlink, device), and none of them needs
  Docker. Container-level behaviour (gzip bomb hitting the tmpfs cap, real squashfs
  extraction) is covered by integration tests that run only when `JANUS_DOCKER_TESTS=1`.
