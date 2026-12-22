# Running Exposure (stage 3)

Build and start (from the repository root), one command:

    docker build -t exposure stage-3 && docker run --rm -e PORT=8080 -p 8080:8080 -v exposure-data:/data exposure

- Listens on `0.0.0.0:$PORT` (default 8000). `GET /health` returns 200 when ready.
- State is stored under `$DATA_DIR` (default `/data`, a volume); it survives container restarts, including kill -9.
- No network access is needed at run time; dependencies are installed during `docker build`.
- Resource-limit run used for checks: `docker run --cpus 2 --memory 3g ...`.
