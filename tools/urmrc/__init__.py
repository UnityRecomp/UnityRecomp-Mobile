"""URM recompiler: unified static x86-64 (Win64 PE) -> C++ -> AArch64 pipeline.

Modules
  pe       PE image model: sections, relocations, imports, exports, .pdata/unwind, TLS.
  lift     Function decoding (recursive traversal), CFG, flag liveness and C++ emission.
  pipeline Whole-image analysis, coverage, incremental/parallel translation, TU split.
  exports  il2cpp_* export wrappers (AAPCS64 -> Win64) from the official API header.
  difftest Differential tests: original x86-64 bytes on Windows vs translated C++.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_deps = str(ROOT / "deps" / "python")
if _deps not in sys.path:
    sys.path.insert(0, _deps)
