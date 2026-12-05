"""`make screenshots` (ADR-0018): README screenshots of JANUS's own HTML report.

Scans the dev corpus, renders the HTML report with a fixed --as-of, and captures it with
headless Chromium in docs/screenshots/Dockerfile (digest-pinned Debian, snapshot apt), run
offline and read-only. The PNGs illustrate the report; README numbers come from make metrics.
"""

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "img"
TAG = "janus-screenshots:local"
AS_OF = "2026-12-05"
SHOTS = {  # file -> (page, window); headless --screenshot ignores #fragment scrolling,
    # so a section is shown through a throwaway wrapper page with an iframe (temp dir only)
    "report-summary.png": ("report.html", "1440,1180"),
    "report-deadlines.png": ("deadlines.html", "1440,900"),
}
WRAPPER = (
    '<!doctype html><meta charset="utf-8"><body style="margin:0">'
    '<iframe src="report.html#deadlines" style="border:0;width:1440px;height:900px"></iframe>'
)


def _run(argv: list[str]) -> None:
    subprocess.run(argv, check=True, timeout=1800)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    _run(["docker", "build", "-q", "-t", TAG, str(ROOT / "docs" / "screenshots")])
    with tempfile.TemporaryDirectory(prefix="janus-shots-") as tmp:
        work = Path(tmp)
        work.chmod(0o777)  # chromium runs as nobody (65534) and writes the PNGs here
        scan_json, html = work / "scan.json", work / "report.html"
        _run([sys.executable, "-m", "janus.cli", "scan", str(ROOT / "benchmarks" / "corpus"),
              "-f", "none", "-o", str(scan_json)])  # fmt: skip
        _run([sys.executable, "-m", "janus.cli", "report", str(scan_json), "-f", "html",
              "--as-of", AS_OF, "-o", str(html)])  # fmt: skip
        (work / "deadlines.html").write_text(WRAPPER, encoding="utf-8")
        for page in ("report.html", "deadlines.html"):
            (work / page).chmod(0o644)
        for name, (page, window) in SHOTS.items():
            _run(["docker", "run", "--rm", "--network", "none", "--read-only",
                  "--tmpfs", "/tmp:rw,size=256m", "-v", f"{work}:/w", TAG,  # noqa: S108
                  f"--window-size={window}", "--virtual-time-budget=3000",
                  f"--screenshot=/w/{name}", f"file:///w/{page}"])  # fmt: skip
            shutil.copyfile(work / name, OUT / name)
            print(f"wrote docs/img/{name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
