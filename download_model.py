"""Download model from Hugging Face Hub at startup if MODEL_HF_REPO is set.
Local run with models/distilbert-final already present does nothing."""
import os
from pathlib import Path
repo = os.environ.get("MODEL_HF_REPO")
target = Path("models/distilbert-final")
if repo and not (target / "model.safetensors").exists():
    from huggingface_hub import snapshot_download
    target.mkdir(parents=True, exist_ok=True)
    snapshot_download(repo_id=repo, local_dir=str(target),
                      token=os.environ.get("HF_TOKEN") or None)
    print(f"Model downloaded from {repo} to {target}")
else:
    print("Model present locally or MODEL_HF_REPO not set; skipping download")
