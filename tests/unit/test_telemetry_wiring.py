"""The telemetry extra must be installed wherever the code that needs it is built or tested.

Each assertion here guards something that went wrong, or nearly did, when telemetry was added:
the image and the pipeline controls must agree on the `otel` extra; if they drift, the code ships
untested and the 40% coverage ratchet is missed by hundredths of a point (the control installs only
`--group dev`, so telemetry.py counts as uncovered). Standard library only.
"""
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXTRA_PACKAGES = {
    "opentelemetry-sdk", "opentelemetry-exporter-otlp-proto-http", "opentelemetry-instrumentation-fastapi",
    "opentelemetry-instrumentation-httpx", "opentelemetry-instrumentation-sqlite3", "opentelemetry-instrumentation-system-metrics",
}


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_the_extra_declares_exactly_the_packages_the_telemetry_code_imports():
    declared = {re.split(r"[<>=!~ ]", d, 1)[0] for d in _pyproject()["project"]["optional-dependencies"]["otel"]}
    assert declared == EXTRA_PACKAGES


def test_the_extra_is_not_a_default_dependency():
    """Telemetry is opt-in: a default install must not need it (OBS-PV-4)."""
    default = {re.split(r"[<>=!~ ]", d, 1)[0] for d in _pyproject()["project"]["dependencies"]}
    assert not (default & {p for p in EXTRA_PACKAGES if "instrumentation" in p or "exporter" in p})


def test_the_lockfile_resolves_the_extra():
    lock = (ROOT / "uv.lock").read_text()
    for pkg in EXTRA_PACKAGES:
        assert f'name = "{pkg}"' in lock, f"{pkg} is not in uv.lock: run `uv lock`"


def test_every_dependency_install_in_the_image_includes_the_extra():
    syncs = re.findall(r"uv sync [^\n]*", (ROOT / "Dockerfile").read_text())
    assert len(syncs) >= 2, "the image installs dependencies in two steps (deps, then the project)"
    for line in syncs:
        assert "--extra otel" in line, f"the image would ship without the telemetry packages: {line!r}"


def test_the_pipeline_controls_that_test_the_code_install_the_same_extra():
    """control-unit-tests, control-coverage and control-functional all `uv sync` before running tests/unit."""
    for name in ("control-unit-tests", "control-coverage", "control-functional"):
        text = (ROOT / ".github" / "workflows" / f"{name}.yml").read_text()
        syncs = re.findall(r"uv sync [^\n|&]*", text)
        assert syncs, f"{name} no longer runs uv sync"
        assert all("--extra otel" in s for s in syncs), f"{name} does not install the otel extra: telemetry.py would be untested there"


def test_the_repository_manifests_do_not_switch_telemetry_on_by_themselves():
    """Enabling telemetry in an environment is a deployment decision (it needs a Collector to send to)."""
    for path in (ROOT / "deploy").rglob("*.y*ml"):
        assert not re.search(r"ALIENBANK_OTEL_ENABLED\s*[:=]\s*[\"']?true", path.read_text(), re.I), f"{path.relative_to(ROOT)} enables telemetry"
