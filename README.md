# D1 — Tool-Gated AI Agent with Public APIs, Audit Log & Retries (Personal Lab Demo)

**Label:** Reproducible personal lab demonstration (no client data).

## What it proves
- **Code-level `ToolGate`:** every external send is checked against an allow-list and requires human confirmation after untrusted input — prompt injection is blocked in code (`DENY`).
- **Structured JSONL audit log (`audit.jsonl`):** records timestamp, tool, arguments, decision (`ALLOW`/`DENY`/`ERROR`) and latency per call.
- **Fault recovery:** transient HTTP 500/timeout errors retry automatically; persistent failures return a structured error instead of crashing.
- **Live public APIs:** runs with free ECB/Frankfurter FX + Open-Meteo weather APIs (`--live`).

## Run & verify
```bash
python3 agent.py --selftest
python3 agent.py --live
```
