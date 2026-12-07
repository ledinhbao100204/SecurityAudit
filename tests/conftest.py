import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))
# Kiểm thử luôn dùng tập con ATT&CK đóng gói, không phụ thuộc file ~/.config/secaudit/attack.json trên máy
os.environ["SECAUDIT_ATTACK_DB"] = "subset"


@pytest.fixture(scope="session")
def root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def lab_samples(tmp_path_factory) -> Path:
    import make_lab_samples
    d = tmp_path_factory.mktemp("samples")
    make_lab_samples.main(str(d))
    return d


@pytest.fixture(scope="session")
def lab_samples_no_win(lab_samples, tmp_path_factory) -> Path:
    """Như lab_samples nhưng không có output của ws-01: mô phỏng máy không có dữ liệu tầng 1
    (thu thập Windows thất bại) để kiểm thử nhánh agent chỉ dựa vào nguồn ngoài."""
    import shutil
    d = tmp_path_factory.mktemp("samples_no_win")
    for f in lab_samples.iterdir():
        if not f.name.startswith("ws-01."):
            shutil.copy(f, d / f.name)
    return d
