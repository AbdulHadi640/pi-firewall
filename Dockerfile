# Prompt Injection Firewall — Docker image
#
# Build (needs Docker; not available in the dev VM used for this project,
# so the image was not built here — build it on a machine with Docker):
#   docker build -t pi-firewall .
#   docker run -p 8000:8000 pi-firewall
#
# The web UI is then at http://localhost:8000, API docs at /docs,
# health at /v1/health. Or: docker compose up --build
# The model (~256 MB) is copied into the image; no GROQ_API_KEY is needed
# for the firewall checks, only for the real-LLM chat endpoint.
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
# torch is NOT in requirements.txt (it is installed separately from the
# CPU wheel index, see the note there), but detection/classifier.py imports
# it at module load — without this line the container crashes on startup
# with ModuleNotFoundError before /v1/health can answer. Install the CPU
# build first so pip does not pull the much larger CUDA build instead.
RUN pip install --no-cache-dir torch \
      --index-url https://download.pytorch.org/whl/cpu \
 && pip install --no-cache-dir -r requirements.txt

COPY api.py canaray.py demo_llm.py hadi_adapter.py llm_connector.py onnx_predict.py pipeline.py \
     product.py supabase_sync.py download_model.py request_log.py config.yaml ./
COPY web/ web/
COPY detection/ detection/
COPY firewall/ firewall/
# Model is NOT required in the image: set MODEL_HF_REPO and it downloads at startup.
# For a fully offline local image, uncomment the next line if models/ exists locally.
# COPY models/ models/

EXPOSE 8000
CMD ["sh", "-c", "python download_model.py && uvicorn api:app --host 0.0.0.0 --port ${PORT:-8000}"]
