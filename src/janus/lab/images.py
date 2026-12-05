"""Per-platform OpenSSL 3.5.9 images (ADR-0015). Native only: emulated runs are refused."""

import platform as _platform

INDEX_DIGEST = "sha256:b5d60ce9b9a318fa4efda9b0cd2111fa1e536342072885e8e2ce37c40f653ed9"
_REPO = "alpine/openssl@sha256:"
IMAGES = {  # per-platform manifests of INDEX_DIGEST (OpenSSL 3.5.9)
    "linux/arm64": _REPO + "2d53620f4d0fa19feef21e3695a44d063e6aa8f33f51c861d3eafa19aaa8215a",
    "linux/amd64": _REPO + "b88b166efaaeab6b7652cc85dbfcaf4882de16ac77a920f64561aefea6ea9d73",
}
UNAME = {"linux/arm64": "aarch64", "linux/amd64": "x86_64"}
_MACHINE = {
    "arm64": "linux/arm64",
    "aarch64": "linux/arm64",
    "x86_64": "linux/amd64",
    "amd64": "linux/amd64",
}


class EmulationError(RuntimeError):
    """The container would not run natively on this host (timings and tests refused)."""


def native_platform(machine: str | None = None) -> str:
    m = (machine or _platform.machine()).lower()
    if m not in _MACHINE:
        raise EmulationError(f"no pinned native OpenSSL image for host architecture {m!r}")
    return _MACHINE[m]


def image_for(platform: str) -> str:
    return IMAGES[platform]
