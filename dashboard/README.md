# `dashboard/` — API-Sentinel SOC Dashboard (Hinglish Guide)

Ye folder API-Sentinel ka **React + Vite SOC Dashboard** hai jo [masking/server.py](../masking/server.py) ke REST APIs aur WebSocket stream se live security findings, endpoint inventory, aur PII masking stats dikhata hai.

## Dashboard Kya Dikhata Hai
- **Overview**: Active findings, Block Decisions (**Proposed Dry-Run** vs **Kernel XDP Enforced**), discovered API surface, masked PII fields count, OWASP Top 10 distribution, aur `/api/records` ka safe summary (raw `req_body`/`resp_body` kabhi show ya store nahi hota).
- **Live Alerts**: Search + severity/OWASP/verdict filters ke saath alerts table aur **Evidence Drawer** jisme masked payload, `source_module`, `mode`, aur enforcement status dikhta hai.
- **Endpoint Inventory**: `documented`, `shadow`, aur `zombie` endpoints hits aur average latency ke saath.
- **OWASP Top 10**: OWASP API Security Top 10 categories par active detections aur remediation notes.
- **PII Masking & SLA**: Live backend `/api/mask/preview` (ya offline fallback) ke saath PII redaction sandbox aur offline crAPI benchmark table (`< 5 ms` SLA reference).

## Live Connection vs Offline Demo Modes
Dashboard topbar pill clearly alag-alag states dikhata hai taaki demo data kabhi live telemetry jaisa na lage:
1. **Connected (Live API)** / **Connected (API Seed Store)**: Backend `/health`, `/api/findings`, `/api/inventory`, `/api/records`, `/api/stats` aur WebSocket `/ws/findings` live connected hain.
2. **Reconnecting...**: WebSocket drop hone par dashboard automatic exponential backoff (`1s`, `2s`, `4s` ... max `15s`) ke saath dubara connect try karta hai.
3. **Disconnected**: Retries fail hone ya backend sync tootne par last state safe rehti hai; **Sync** button se wapas connect kar sakte ho.
4. **Offline Demo (Seed Data)**: Jab backend server chal na raha ho (ya **Demo Seed** click karne par), static `crAPI` seed dataset dikhta hai — ye live sensor traffic **nahi** hai.

> **Important Note (Windows vs Linux Enforcement):**
> Windows development machine par kernel XDP/eBPF blocking nahi chalti. Dashboard par `block` alerts jab tak `evidence.enforcement_active === true` na ho, sirf **Proposed Block (Dry-Run)** dikhte hain, **Kernel XDP Enforced** nahi.

## Setup & Run Kaise Karein

### 1. Environment Variables (Optional)
Default Vite dev mode (`npm run dev`) `/api`, `/health`, aur `/ws` ko automatically `http://localhost:8000` par proxy karta hai. Custom URL ke liye `dashboard/.env` banayein (template: [dashboard/.env.example](.env.example)):
```env
VITE_API_BASE_URL=http://127.0.0.1:8000
VITE_WS_URL=ws://127.0.0.1:8000/ws/findings
```

### 2. Backend API Server Start Karein (Root Folder Se)
```bash
uvicorn masking.server:app --host 127.0.0.1 --port 8000
```
*(CORS by default `http://localhost:5173` aur `http://127.0.0.1:5173` ko allow karta hai; custom origins ke liye `API_SENTINEL_CORS_ORIGINS` set karein.)*

### 3. Frontend Run & Test Karein
```bash
cd dashboard
npm test          # Node built-in client unit tests (no node_modules needed)
npm install       # Vite + React dependencies install karne ke liye
npm run dev       # Dev server http://localhost:5173 par start karein
npm run build     # Production bundle check
```
