# `masking/` — PII Masking & Telemetry Bridge

Strips sensitive user data and credentials from API-Sentinel `Record` payloads and `Finding` alerts before storage or dashboard rendering.

## Key Files
- `pii.py`: `PIIMasker` and `MaskingConfig` supporting email partial masking (`a***@domain`), Luhn-validated credit card masking (`****-****-****-1234`), SSNs, JWTs (`[REDACTED_JWT]`), Bearer/Basic/Cookie headers, API keys, case-insensitive/nested passwords & secret keys, URL userinfo & sensitive query params, binary/malformed inputs, and bounded recursion/string size limits (`max_depth=12`, `max_items_per_collection=500`, `max_string_length=16384`).
- `server.py`: FastAPI REST & WebSocket service (`uvicorn masking.server:app --port 8000`) exposing `/api/findings`, `/api/ingest/finding`, `/api/ingest/record`, `/api/inventory`, `/api/owasp`, `/api/stats`, `/api/mask/preview`, and `/ws/findings` (with safe fallback redaction in `TelemetryStore` and optional FastAPI import).
- `tests/test_pii_masking.py` & `tests/test_masking_security.py`: Unit, security hardening, and FastAPI route verification tests.
