"""Checkout selection must not split the Agent exception class graph (#2273)."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def test_checkout_selection_restores_whole_namespace(tmp_path):
    # Model the sandbox's non-editable installation plus the pinned checkout,
    # using identical source in both roots and the real fixture across tests.
    installed, checkout = tmp_path / "installed", tmp_path / "checkout"
    sources = {
        "astrid/core/execution/generic_host.py": "",
        "astrid/core/timeline/authoring_bundle.py": "class AuthoringBundleError(ValueError): pass\n",
        "astrid/sdk/timeline/validation.py": (
            "from astrid.core.timeline.authoring_bundle import AuthoringBundleError\n"
            "class FinalCandidateError(AuthoringBundleError): pass\n"
            "def validate(): raise FinalCandidateError('must reference an existing track')\n"
        ),
        "astrid/sdk/timeline/commit.py": (
            "from astrid.core.timeline.authoring_bundle import AuthoringBundleError\n"
            "def commit():\n"
            "    from astrid.sdk.timeline.validation import validate\n"
            "    try: validate()\n"
            "    except AuthoringBundleError: return 'invalid_document'\n"
            "    except Exception: return 'outcome_unavailable'\n"
        ),
    }
    for root in (installed, checkout):
        for name, content in sources.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
            for parent in path.parents:
                if parent == root:
                    break
                (parent / "__init__.py").touch()

    probe = tmp_path / "test_selection.py"
    probe.write_text('''\
import importlib
import os
from pathlib import Path
import sys
from tests.astrid_checkout import astrid_importable

BUNDLE = "astrid.core.timeline.authoring_bundle"
COMMIT = "astrid.sdk.timeline.commit"
VALIDATION = "astrid.sdk.timeline.validation"
installed = importlib.import_module(BUNDLE)
assert Path(installed.__file__).is_relative_to(Path(os.environ["TEST_INSTALLED"]))

def namespace():
    return {n: m for n, m in sys.modules.items() if n == "astrid" or n.startswith("astrid.")}

original = namespace()

def test_prime(astrid_importable):
    commit = importlib.import_module(COMMIT)
    bundle = importlib.import_module(BUNDLE)
    assert Path(commit.__file__).is_relative_to(astrid_importable)
    assert commit.AuthoringBundleError is bundle.AuthoringBundleError
    assert bundle.AuthoringBundleError is not installed.AuthoringBundleError
    assert VALIDATION not in sys.modules

def test_reenter(astrid_importable):
    commit = importlib.import_module(COMMIT)
    assert commit.commit() == "invalid_document"
    validator = importlib.import_module(VALIDATION)
    assert issubclass(validator.FinalCandidateError, commit.AuthoringBundleError)
    assert all(Path(m.__file__).is_relative_to(astrid_importable) for m in namespace().values())

def test_restored():
    assert namespace() == original
''', encoding="utf-8")
    env = os.environ.copy()
    env.update(
        ASTRID_CHECKOUT=str(checkout), TEST_INSTALLED=str(installed),
        PYTHONPATH=os.pathsep.join((str(installed), str(Path(__file__).resolve().parents[1]))),
    )
    env.pop("PYTEST_ADDOPTS", None)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", str(probe)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stdout + result.stderr
