"""The sandbox test process must use the pinned checkout, not a cached wheel."""
from pathlib import Path
import os
import runpy
import subprocess
import sys


def test_pinned_checkout_precedes_wheel_only_in_pytest(tmp_path):
    options = runpy.run_path(str(Path(__file__).with_name("container-entrypoint.py")))["_pytest_source_options"]
    assert options(None) == []
    checkout = tmp_path / "agent checkout"
    installed = tmp_path / "installed"
    for root, origin in ((checkout, "checkout"), (installed, "installed")):
        package = root / "astrid"
        package.mkdir(parents=True)
        (package / "__init__.py").write_text(f"ORIGIN = {origin!r}\n", encoding="utf-8")
    workspace = tmp_path / "runtime"
    tests = workspace / "tests"
    tests.mkdir(parents=True)
    (tests / "test_origin.py").write_text(
        "import astrid\nimport subprocess\nimport sys\n"
        "def test_origin():\n"
        "    assert astrid.ORIGIN == 'checkout'\n"
        "    child = subprocess.check_output([sys.executable, '-c', "
        "'import astrid; print(astrid.ORIGIN)'], text=True)\n"
        "    assert child.strip() == 'installed'\n",
        encoding="utf-8",
    )
    env = dict(os.environ, PYTHONPATH=str(installed), PYTEST_DISABLE_PLUGIN_AUTOLOAD="1")
    env.pop("PYTEST_ADDOPTS", None)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", *options(str(checkout)), "tests/test_origin.py"],
        cwd=workspace, env=env, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
