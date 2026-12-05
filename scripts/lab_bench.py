"""`make lab-bench` (ADR-0016): build the harness for the native platform, run the fixed plan,
write lab/results.json and the README block. The only place the lab reads clock/hardware."""

import json
import platform
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from janus.lab.bench import PLAN, RESULTS_SCHEMA_VERSION, measurement, readme_block, validate
from janus.lab.images import UNAME, image_for, native_platform

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "lab" / "results.json"
README = ROOT / "README.md"
START, END = "<!-- lab:start -->", "<!-- lab:end -->"
TAG = "janus-lab-bench:local"


def _run(argv: list[str]) -> str:
    return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=3600).stdout


def cpu_model() -> str:
    if sys.platform == "darwin":
        return _run(["sysctl", "-n", "machdep.cpu.brand_string"]).strip()
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.lower().startswith(("model name", "hardware")):
            return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def main() -> int:
    plat = native_platform()
    image = image_for(plat)
    print(f"building harness for {plat} from {image}", file=sys.stderr)
    _run(["docker", "build", "--platform", plat, "--build-arg", f"BASE={image}", "-q",
          "-t", TAG, str(ROOT / "lab" / "bench")])  # fmt: skip
    base = ["docker", "run", "--rm", "--platform", plat, "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]  # fmt: skip
    container_arch = _run([*base, "--entrypoint", "uname", TAG, "-m"]).strip()
    kernel = _run([*base, "--entrypoint", "uname", TAG, "-r"]).strip()
    if container_arch != UNAME[plat]:
        print(f"refusing: container is {container_arch}, host needs {UNAME[plat]}", file=sys.stderr)
        return 1
    rows = []
    for case in PLAN:
        label = f"{case.algorithm:18} {case.operation:7}"
        print(f"  {label} warm-up {case.warmup:4} N {case.iterations}", file=sys.stderr)
        raw = _run(
            [*base, TAG, case.algorithm, case.operation, str(case.warmup), str(case.iterations)]
        )
        rows.append(measurement(case, json.loads(raw)))
    host_arch = {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64", "amd64": "x86_64"}
    results = {
        "schema_version": RESULTS_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).date().isoformat(),
        "image": image,
        "platform": plat,
        "hardware": {
            "cpu_model": cpu_model(),
            "arch": host_arch.get(platform.machine().lower(), platform.machine()),
            "os": f"{platform.system()} {platform.release()}",
            "container_arch": container_arch,
            "container_kernel": kernel,
        },
        "measurements": rows,
    }
    validate(results)
    OUT.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    text = README.read_text(encoding="utf-8")
    if START in text and END in text:
        before, rest = text.split(START, 1)
        _, after = rest.split(END, 1)
        README.write_text(
            f"{before}{START}\n{readme_block(results)}\n{END}{after}", encoding="utf-8"
        )
    print(readme_block(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
