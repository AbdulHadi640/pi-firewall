"""Guard the Docker build against the missing-torch regression.

requirements.txt deliberately omits torch (installed separately from the
CPU wheel index), but detection/classifier.py imports it at module load,
so the Dockerfile must install it explicitly or the container crashes
on startup before /v1/health can answer.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_dockerfile_installs_cpu_torch():
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "pip install" in dockerfile and "torch" in dockerfile
    assert "https://download.pytorch.org/whl/cpu" in dockerfile


def test_torch_really_is_a_runtime_import():
    # If this ever stops being true, the Dockerfile line can go.
    classifier = (ROOT / "detection" / "classifier.py").read_text()
    assert "import torch" in classifier
    requirements = (ROOT / "requirements.txt").read_text()
    assert not any(
        line.strip().startswith("torch")
        for line in requirements.splitlines()
        if not line.strip().startswith("#")
    )
