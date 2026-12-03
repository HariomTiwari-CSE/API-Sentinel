# `ratelimit/` — Rate Limiting & Bot Detection Module

> **Language:** Python 3 (sirf Python standard library; reuses `discovery.normalize` route normalization)  
> **OWASP Coverage:** `API4:2023` (Unrestricted Resource Consumption) aur `API6:2023` (Unrestricted Access to Sensitive Business Flows)

---

## 1. Rate Limiting Kya Hota Hai?

Jab koi attacker ya automated script ek hi API ko seconds mein hazaron baar hit karta hai (jaise coupon codes brute-force karna, login passwords guess karna, ya saare orders scan karna), toh server slow ya down ho sakta hai ya business logic abuse ho sakta hai.

`ratelimit/` module live `Record` traffic ko track karke batata hai ki kaunsa user ya IP normal limit tod raha hai aur kya decision lena chahiye (`alert` ya `block`).

---

## 2. Token Bucket aur Sliding Window (Simple Examples)

### Token Bucket (`TokenBucketLimiter`)
- **Idea:** Har IP / user / endpoint ke paas ek bucket hoti hai jisme max `capacity` tokens hote hain (e.g. `20` tokens), aur har second `refill_rate_per_sec` (e.g. `5 tokens/sec`) wapas bharte hain.
- **Example:** Ek user achanak `20` requests bhej sakta hai (burst allowed), par uske baad har second sirf `5` naye requests hi allow honge. Agar bucket khali ho jaye (`tokens < 1.0`), `RATE_LIMIT` finding emit hota hai.

### Sliding Window (`SlidingWindowLimiter`)
- **Idea:** Pichle exact `window_s` seconds (e.g. `10` seconds) mein kitne requests aaye unka count rakhta hai.
- **Example:** Agar `limit = 15` aur `window_s = 10.0` hai, toh `t=100` par aaya request `t=110.0` par expire ho jata hai. Agar 10s window ke andar `16` requests aa jayein, toh rule trigger hota hai (`per-ip`, `per-user`, `per-endpoint`, ya combined scope par).

---

## 3. Business-Flow Throttling (`BusinessFlowLimiter`)

Sirf raw request count nahi, kuch workflows sensitive hote hain (e.g. coupon validation brute-force ya bar-bar `POST /login` -> `POST /orders` loop chalana).
- `BusinessFlowRule` configurable workflows define karta hai:
  - **Single-step flow burst:** e.g. `POST /workshop/api/shop/coupons/validate` par 30s mein `> 8` hits (`coupon_validation_burst`).
  - **Ordered multi-step workflow:** e.g. `POST /identity/api/auth/login` ke turant baad `POST /workshop/api/shop/orders` sequence 20s mein `>= 3` baar repeat hona (`login_then_order_workflow_abuse`).
- Har finding ke `reason` aur `evidence["flow_rule"]` mein clearly likha hota hai ki kaunsa workflow rule trigger hua.

---

## 4. Bot Detection Signals (`BotDetector`)

`BotDetector` sirf deterministic heuristics use karta hai jo fields actual `Record` mein maujood hain (koi fake user-agent ya ML claim nahi):
1. `high_burst_frequency`: Bahut kam time (e.g. `2s`) mein zyada requests.
2. `rapid_endpoint_enumeration`: Kam time mein bahut saare alag-alag URLs / object IDs hit karna.
3. `repeated_identical_requests`: Bilkul same `(method, path, req_body)` bar-bar bhejna.
4. `excessive_failed_responses`: `400`/`401`/`403`/`404`/`422`/`429` errors ka high count aur high failure ratio.
5. `sub_second_automation_cadence`: Burst ke andar machine-jaisi tez, regular sub-second gaps.

---

## 5. Input aur Output Contract

- **Input:** `RateLimitEngine.process(record)` / `process_stream(records)` — `detector.models.Record` ya compatible `dict` (`ts`, `user`, `method`, `path`, `status`, `req_body`, `src_ip`, etc.). Malformed ya invalid-timestamp records safely drop hote hain (`malformed_dropped_count`).
- **Output (`RateLimitFinding`):**
  - `type`: `"RATE_LIMIT"`
  - `owasp`: `"API4"` ya `"API6"`
  - `user`, `src_ip`, `endpoint`, `severity`, `action` (`"alert"` ya `"block"`), `reason`, `ts`, `evidence`
  - **Deduplication & Bounded Memory:** Same `(type, strategy, rule, scope_key, endpoint)` ke duplicate alerts `dedup_cooldown_s` ke andar suppress hote hain. Saare internal maps `BoundedStateTable` use karte hain jo TTL expiry (`state_ttl_s`) aur LRU key cap (`max_tracked_keys`) enforce karta hai.

---

## 6. Run & Test Commands

Repo root se run karein:
```bash
# Syntax / bytecode compile check
python -m compileall -q ratelimit

# RateLimit unit tests run karein
python -m unittest discover -s ratelimit/tests -v
```

---

## 7. Limitations & Future Sensor Integration

1. **Decision-Only Output (No Inline Blocking Here):** `ratelimit/` module sirf `"alert"` / `"block"` decision (`RateLimitFinding`) emit karta hai — ye khud network packets ya Flask requests drop nahi karta.
2. **Heuristic Signals Only:** `Record` mein `User-Agent` ya TLS fingerprint fields nahi aate, isliye detection sirf timestamps, endpoints, status codes, aur bodies par based deterministic heuristics use karta hai (ML model nahi).
3. **Future Wiring:** Next integration phases mein Python backend orchestrator `RateLimitEngine` decisions ko `masking/server.py` (dashboard alerts) aur Linux eBPF `sensor/` XDP `BLOCKLIST_MAP` se connect karega.
