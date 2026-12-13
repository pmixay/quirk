# quirk

Screenshare (anti-cheat check) tool for Minecraft: Java Edition.

A moderator creates a **PIN** in the control panel and gives it to the player. The player opens the
public page, enters the PIN and downloads `quirk-<PIN>.exe`. The agent collects forensic data on the
player's PC and sends it — encrypted — to the server, which does all the analysis. The moderator watches
the scan live in the panel (partial results stay available even if the agent crashes) and sees every
detection with its justification. The player never sees results.

```
 moderator ──▶ panel: create PIN ─────────────┐
                                               ▼
 player ──▶ public page: enter PIN ──▶ download quirk-A8SJ3X.exe (patched per download)
                                               │
 quirk.exe (Rust, Windows, admin) ◀── tasks ──┤  X25519 + ChaCha20-Poly1305, sequence-bound
            └── raw results ──────────────────▶ server (Python 3.14): analysis, verdict, panel
```

## Repository layout

| Path | What |
|---|---|
| `crates/proto` | Wire protocol shared by agent and server: crypto, messages, PIN format, embed slot. |
| `crates/agent` | The Windows agent (`quirk.exe`). A dumb collector: no signatures, no verdicts. |
| `server/` | Python 3.14 server (FastAPI + SQLite): public download page, moderator panel, encrypted agent API, all detection logic. |
| `server/quirk_server/modcheck/` | Server-side mod checker: Fluddy hash DB, cheat-name list, mod-result cache, heuristics. |
| `server/quirk_server/analysis/` | One analyzer per collected artifact (memory, prefetch, USN journal, BAM, …). |
| `docs/` | Detection catalogue, false-positive analysis, proposals extracted from screenshare manuals. |

## How a check works

1. **PIN** — the moderator creates a PIN (6 characters `0-9A-Z`). It is valid 15 minutes after
   creation, plus 15 more once the scan starts; a scan still running at the deadline is stopped
   (partial results are kept).
   Status: *Not activated → Downloaded → In progress → Finished*, or *Error / Expired / Connection lost / Failed / Revoked*.
   A scan that ran every step ends as **Error** instead of Finished when a critical check did not fully run,
   with a justification (the most serious one among its checks):
   - **Failed**: a collector failed or crashed on the agent, or the server could not prepare the task or analyse
     its result; also a memory scan or JVM probe that could not read any game process.
   - **Partially completed**: the memory scanner or the JVM probe read only some of the game processes.
   - **Unsupported**: the scanner cannot do the check on this PC (e.g. the JVM probe and a 32-bit Java).
   - **Skipped intentionally**: Minecraft was not running, so the memory scan and the JVM probe were skipped.

   The status badge reads e.g. *Error · Partially completed* (red for failed / partial, amber for unsupported /
   skipped), and a banner lists each check with its own justification (the technical reason only for admins).
   Such a scan is never called Clean. What the player's Windows setup decides (a disabled USN journal or event
   log channel, no prefetch folder, an unreachable DNS cache) stays a finding of its check and never makes the
   scan an error; steps with nothing to inspect and failed uploads of unknown mods do not count either. A
   re-analysis that fixes a server-side failure turns the scan back into Finished.
2. **Download** — the public page only offers the file after the server verified the PIN is valid and
   not expired. The server copies the CI-built `quirk.exe`, writes the PIN, a random per-download token,
   its URL and its public key into a reserved slot of the binary, and serves it as `quirk-<PIN>.exe`.
3. **Handshake** — the agent connects with an X25519 handshake against the server key from the slot.
   The server checks PIN, token, the SHA-256 of the agent executable and a challenge over random byte
   ranges of the exact file it served.
4. **Tasks** — the server sends tasks one by one (virtual machine check first, see
   [`docs/vm-detection.md`](docs/vm-detection.md), then system info, processes, Java memory scan with
   server-supplied signatures, mods, prefetch, USN journal, BAM, recycle bin, services, event logs,
   registry traces, UserAssist, game/system files, DLLs, file types, traced-file checks), and last
   uploads the mods nobody could identify by hash for analysis of their bytes on the server (see
   [`docs/mod-upload.md`](docs/mod-upload.md)). The agent returns raw data; each result is stored
   immediately and analysed in the background.
5. **Verdict** — each finding is `info`, `warning` (shown as info with a "!") or `detect`.
   One detect makes the scan **Cheater**; warnings (and infos from several families) make it
   **Suspicious**; otherwise **Clean**. The panel lists findings by level (Detects / Warnings /
   Info) with the per-check data under Details. Next to them, the Overview shows the player's nickname,
   the scan time (live, with the ETA, while it runs), the Minecraft version of each running game (or that none
   runs), the server the game is on (the last "Connecting to" line of its log written since the game started,
   whether it left it or is in a singleplayer world; or the server it was launched straight into), when the Recycle Bin last changed relative to the scan, and the PC's Windows, CPU, RAM and boot time.
   Until the player downloads the scanner, a PIN has "Copy PIN" and "Copy download link" buttons in the list
   and on its page.

See [`docs/detections.md`](docs/detections.md) for every check and its level.

## Server

Requirements: Python 3.14 and [uv](https://docs.astral.sh/uv/).

```bash
cd server
uv sync --python 3.14
```

```bash
uv run quirk-server user add admin --admin
```

```bash
QUIRK_AGENT_EXE=/srv/quirk/quirk.exe uv run quirk-server serve
```

Accounts are admins or moderators. Moderators see and manage only the checks they created (and the mod files they
uploaded or that came from their checks); admins see every check and also manage accounts, the debug view and the JSON
export.

Production layout (the defaults): the site is `https://check.arbuz.lol` (public code page `/`,
moderator panel `/panel`) and everything machine-facing is served under `https://check.arbuz.lol/api`:
agent endpoints `/api/agent/hello`, `/api/agent/msg`, `/api/agent/pubkey`, downloads
`/api/download/<PIN>`, and the panel/public JSON. Forward the whole host to the server without
rewriting paths. The agent's API base defaults to `https://check.arbuz.lol/api`; downloaded copies carry
the API base of the server they came from.

Put the server behind an HTTPS reverse proxy (`QUIRK_TRUST_PROXY=1`; cookies are `Secure` automatically for an https site URL). Agent
traffic is end-to-end encrypted on top of TLS, so a TLS-intercepting proxy or antivirus on the player's
PC can neither read nor alter it.

| Variable | Default | Meaning |
|---|---|---|
| `QUIRK_PUBLIC_URL` | `https://check.arbuz.lol` | Site URL players open (public page, panel). Set `http://127.0.0.1:8080` for local development. |
| `QUIRK_API_URL` | `<public URL>/api` | API base patched into every downloaded agent. |
| `QUIRK_AGENT_EXE` | `./dist/quirk.exe` | Unmodified release `quirk.exe` from CI. |
| `QUIRK_DATA_DIR` | `./data` | SQLite database and the server key (`server_key`, keep it secret and backed up). |
| `QUIRK_HOST` / `QUIRK_PORT` | `0.0.0.0` / `8080` | Listen address. |
| `QUIRK_PIN_TTL_MINUTES` / `QUIRK_SCAN_EXTENSION_MINUTES` | `15` / `15` | PIN lifetime after creation, and the extra time added once the scan starts. |
| `QUIRK_RECENT_WINDOW_MINUTES` | `30` | Recency window: deleting, cleaning or running something from this many minutes before the PIN was created counts as "around the check" (detect). |
| `QUIRK_HEARTBEAT_SECS` / `QUIRK_LOST_AFTER_SECS` | `10` / `90` | Agent heartbeat and when a silent scan becomes *Connection lost*. |
| `QUIRK_MODRINTH` | `1` | Look up unknown mods on Modrinth. |
| `QUIRK_UPLOADS` | `1` | Upload mods no hash lookup identifies, for deep analysis ([mod-upload.md](docs/mod-upload.md)). |
| `QUIRK_UPLOAD_MAX_FILE_MB` / `QUIRK_UPLOAD_MAX_TASK_MB` / `QUIRK_UPLOAD_MAX_SCAN_MB` | `32` / `32` / `256` | Upload caps per jar, per upload task and per scan. |
| `QUIRK_UPLOAD_RETENTION_DAYS` | `30` | Uploaded jars are deleted this many days after their last use (analysis results stay). |
| `QUIRK_MODSCAN_MAX_FILE_MB` | `50` | Panel mod scanner: largest jar a moderator can upload. |
| `QUIRK_TRUST_PROXY` | off | Enable behind an HTTPS reverse proxy. |
| `QUIRK_SECURE_COOKIES` | auto | `Secure` panel cookies: on when the site URL is https; `1`/`0` to force. |
| `QUIRK_REMEMBER_DAYS` / `QUIRK_SESSION_MAX_DAYS` | `30` / `90` | "Keep me signed in": each use of the panel extends the session to 30 days, up to 90 days after signing in. |
| `QUIRK_SESSION_HOURS` | `12` | Sessions without "Keep me signed in": browser-session cookie, expires after 12 idle hours. |
| `QUIRK_ADMIN_USER` / `QUIRK_ADMIN_PASSWORD` | — | Create the first admin on start if no accounts exist. |
| `QUIRK_ALLOW_UNPATCHED_AGENTS` | off | Development only: accept agents not downloaded through the server. |

Other commands: `quirk-server user passwd|del|list`, `quirk-server pubkey`.

## Agent

Built by GitHub Actions on every push (`.github/workflows/build.yml`): the
`quirk-agent-windows-x64` artifact is a zip that contains only `quirk.exe`. Deploy that file as
`QUIRK_AGENT_EXE`; don't run or rename it yourself — the server patches a copy per download.

Local build (Windows, MSVC):

```bash
cargo build --release -p quirk-agent
```

The agent only runs as administrator: the manifest requires elevation, the agent refuses to scan
from a non-elevated token (offering "Restart as administrator"), and the server rejects non-elevated
agents. It shows a small window with progress (and a PIN field when the PIN can't be taken from the
download), never scan results. Launcher secrets in command lines (`--accessToken` …) are redacted
before sending.

## Development

```bash
cargo test --workspace
```

```bash
cd server && uv run --python 3.14 pytest -q
```

The agent also builds on Linux for testing (Windows-only collectors report "unsupported platform"),
which allows a full end-to-end run against a local server.

## Security model

* Signatures, name lists, hash databases and all verdict logic live only on the server; the agent
  receives what one task needs, over the encrypted channel, for the duration of one scan.
* Every message is authenticated (ChaCha20-Poly1305) and bound to the session and a strictly
  increasing sequence number; replays are refused and flagged.
* PINs are single-use; each download carries its own token; the agent binary is verified by hash and
  by a random-range challenge; result order, task kinds, timing plausibility, host/PID consistency
  and the agent's presence in its own process list are checked. Integrity problems appear in the
  panel as findings and count towards the verdict.
* Panel: Argon2id passwords, `HttpOnly`/`SameSite=Strict` session cookies, CSRF tokens, strict CSP,
  rate limits on PIN checks, logins and handshakes.

## Credits

Mod hash database: [Fluddy.Hashes](https://github.com/IvanAcoola/Fluddy.Hashes) (MIT), see
`server/quirk_server/modcheck/data/FLUDDY_LICENSE.txt`.
