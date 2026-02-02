#!/bin/bash
# Start all three services for the OIDC demo
# Usage: ./run_all.sh

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# Activate virtual environment
source venv/bin/activate

echo "Starting Mock PingFederate (port 9000)..."
python mock_ping_federate.py &
PID_PING=$!

echo "Starting Backend Service (port 8000)..."
python backend_service.py &
PID_BACKEND=$!

sleep 2

echo "Starting Streamlit App (port 8501)..."
streamlit run streamlit_app.py --server.port 8501 &
PID_STREAMLIT=$!

echo ""
echo "============================================"
echo "  All services running!"
echo "  Streamlit App:     http://localhost:8501"
echo "  Backend Service:   http://localhost:8000"
echo "  Mock PingFederate: http://localhost:9000"
echo "============================================"
echo "Press Ctrl+C to stop all services."
echo ""

trap "kill $PID_PING $PID_BACKEND $PID_STREAMLIT 2>/dev/null; echo 'All services stopped.'" EXIT

wait
