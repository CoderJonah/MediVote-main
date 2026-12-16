"""Cross-language tests: the Python node against the JavaScript under ``web/``.

Also holds the one helper the vector tests share: loading the vector generator,
which lives in ``tools/`` (not a package) and so is imported from its path.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
GENERATOR = ROOT / "tools" / "gen_vectors.py"
_MODULE_NAME = "medivote_tools_gen_vectors"


def load_generator() -> ModuleType:
    """Import ``tools/gen_vectors.py`` once and return the module."""
    cached = sys.modules.get(_MODULE_NAME)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, GENERATOR)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {GENERATOR}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[_MODULE_NAME] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[_MODULE_NAME]
        raise
    return module
