#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'

info()    { echo -e "${CYAN}[cybersentinel]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; exit 1; }

# ── Cleanup on exit ───────────────────────────────────────────────────────────
API_PID=""
DASH_PID=""
cleanup() {
    echo ""
    info "Shutting down..."
    [ -n "$API_PID" ]  && kill "$API_PID"  2>/dev/null && info "API stopped"
    [ -n "$DASH_PID" ] && kill "$DASH_PID" 2>/dev/null && info "Dashboard stopped"
    exit 0
}
trap cleanup SIGINT SIGTERM

# ── 1. Check Python ───────────────────────────────────────────────────────────
PYTHON=$(command -v python3 || command -v python || true)
[ -z "$PYTHON" ] && error "Python 3 not found. Install Python 3.11+."
info "Using Python: $($PYTHON --version)"

# ── 2. Check Ollama ───────────────────────────────────────────────────────────
if ! command -v ollama &>/dev/null; then
    error "Ollama not found. Install from https://ollama.com then run: ollama pull llama3"
fi

if ! curl -sf http://localhost:11434/api/tags >/dev/null 2>&1; then
    warn "Ollama is not running. Starting it in the background..."
    ollama serve &>/tmp/ollama.log &
    sleep 3
    if ! curl -sf http://localhost:11434/api/tags >/dev/null 2>&1; then
        error "Could not start Ollama. Run 'ollama serve' manually and retry."
    fi
    success "Ollama started"
else
    success "Ollama is running"
fi

# ── 3. Check model is pulled ──────────────────────────────────────────────────
MODEL="${OLLAMA_MODEL:-llama3}"
info "Checking model: $MODEL"
if ! ollama list 2>/dev/null | grep -q "^$MODEL"; then
    warn "Model '$MODEL' not found locally. Pulling now (this may take a few minutes)..."
    ollama pull "$MODEL" || error "Failed to pull model '$MODEL'. Try: ollama pull $MODEL"
fi
success "Model '$MODEL' ready"

# ── 4. Install dependencies ───────────────────────────────────────────────────
info "Installing Python dependencies..."
$PYTHON -m pip install -q --break-system-packages -r requirements.txt 2>/dev/null \
    || $PYTHON -m pip install -q -r requirements.txt \
    || warn "pip install had warnings — continuing anyway"
success "Dependencies ready"

# ── 5. Ingest threat intel ────────────────────────────────────────────────────
info "Initialising ChromaDB threat intelligence knowledge base..."
$PYTHON -m rag.ingest
success "Knowledge base ready"

# ── 6. Start FastAPI ──────────────────────────────────────────────────────────
info "Starting FastAPI on http://localhost:8000 ..."
$PYTHON -m uvicorn api.main:app --host 0.0.0.0 --port 8000 --log-level warning &
API_PID=$!
sleep 2

if ! kill -0 "$API_PID" 2>/dev/null; then
    error "FastAPI failed to start. Check logs above."
fi
success "API running (PID $API_PID) → http://localhost:8000/docs"

# ── 7. Start Streamlit ────────────────────────────────────────────────────────
info "Starting Streamlit dashboard on http://localhost:8501 ..."
$PYTHON -m streamlit run dashboard/app.py \
    --server.port 8501 \
    --server.address 0.0.0.0 \
    --server.headless true \
    --browser.gatherUsageStats false &
DASH_PID=$!
sleep 3

if ! kill -0 "$DASH_PID" 2>/dev/null; then
    error "Streamlit failed to start. Check logs above."
fi
success "Dashboard running (PID $DASH_PID) → http://localhost:8501"

# ── 8. Done ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  CyberSentinel is running${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "  Dashboard  →  ${CYAN}http://localhost:8501${NC}"
echo -e "  API docs   →  ${CYAN}http://localhost:8000/docs${NC}"
echo -e "  Model      →  ${CYAN}$MODEL${NC}"
echo -e ""
echo -e "  Press ${YELLOW}Ctrl+C${NC} to stop all services"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"

# Keep alive — wait for both processes
wait "$API_PID" "$DASH_PID"
