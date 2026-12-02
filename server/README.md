# quirk server

Python 3.14 server for quirk: PIN management, per-download agent patching, the encrypted agent API,
all detection logic, and the moderator panel. See the [project README](../README.md) for setup and
configuration, and [`docs/detections.md`](../docs/detections.md) for the detection catalogue.

```bash
uv sync --python 3.14
uv run --python 3.14 pytest -q
uv run quirk-server serve --public-url http://127.0.0.1:8080 --agent-exe ../target/release/quirk.exe
```

Package layout:

| Module | Purpose |
|---|---|
| `protocol.py` | Byte-compatible Python side of `crates/proto` (X25519 / HKDF / ChaCha20-Poly1305, deflate-JSON). |
| `embed.py` | Finds and patches the agent's embed slot, precomputes binary challenges. |
| `agent_api.py` | Handshake + session state machine and the anti-tampering checks. |
| `plan.py` | Task order and spec builders (signatures are sent per task). |
| `signatures.py` | Memory/DLL signatures, name tokens, allowlists — server-only data. |
| `analysis/` | One analyzer per task; each returns a `StageReport` (findings + tables). |
| `modcheck/` | Mod checker: hash DB, cheat-name matching, mod-result cache, heuristics. |
| `report.py` | Finding levels (`info` / `warning` / `detect`), scoring and verdicts. |
| `web/` | FastAPI routes and the static panel / public page. |
