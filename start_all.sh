#!/bin/bash
# start_all.sh — Launch SOC-in-a-Box (API + Streamlit) and SecurePortal

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "🚀 Starting SOC-in-a-Box Ingestion API (Port 5001)..."
python3 "$ROOT_DIR/soc_api.py" --port 5001 &
API_PID=$!

sleep 2

echo "🛡️ Starting SOC-in-a-Box Streamlit Dashboard (Port 8501)..."
streamlit run "$ROOT_DIR/app.py" --server.port 8501 &
ST_PID=$!

echo "🌐 Starting SecurePortal Target Website (Port 5000)..."
(cd "$ROOT_DIR/secureportal" && python3 app.py) &
SP_PID=$!

echo ""
echo "✅ All 3 services started!"
echo "   - SecurePortal:    http://127.0.0.1:5000"
echo "   - SOC API:         http://127.0.0.1:5001/api/health"
echo "   - SOC Dashboard:   http://localhost:8501"
echo ""
echo "Press Ctrl+C to stop all services."

trap "kill $API_PID $ST_PID $SP_PID 2>/dev/null; exit 0" INT TERM
wait
