# Performance: file-type check (step 15) and the ETA

Owner report: "Step 15 takes too long and its ETA is not correctly calculated."
Step 15 is `file_check` ("Checking file types"): collector
`crates/agent/src/tasks/filecheck.rs` (walker in `crates/agent/src/fswalk.rs`),
spec `_file_check` in `server/quirk_server/plan.py`, analysis
`server/quirk_server/analysis/filecheck.py`. The ETA lives in
`crates/agent/src/progress.rs` (scanner window) and `server/quirk_server/eta.py`
with `web/static/panel.js` (moderator panel).

## What was slow

The old collector walked Downloads, Desktop, Documents and OneDrive\Desktop (depth 5)
and `.minecraft` (depth 3) on one thread and, in walk order:

* fetched the metadata of **every** file before looking at its extension (free on
  Windows, one `stat` per file elsewhere);
* opened and read every file whose extension is in the expected-magic table (11
  extensions), one after another. It never hashed anything, it read only the header;
  the cost is the open itself. On Windows every open goes through the filter drivers:
  Defender scans executables and archives when they are opened (milliseconds for big
  installers and zips), and **OneDrive Files On-Demand placeholders were downloaded**
  because reading a cloud-only file makes the sync client fetch it;
* entered everything, including `node_modules`, `.git`, build output and Python
  virtual environments: tens of thousands of files, many with `.png`, `.exe`, `.dll`;
* stopped at 60,000 files. `.minecraft` was the last root, so a large Documents
  folder could use the whole allowance before the game folder was reached;
* had no time limit, and the analysis ignored `truncated`, so a cut-short walk looked
  complete.

The ETA treated the 16 steps as equal slices (step 15 = 6 % of the bar) and
extrapolated linearly from the overall percent, in both the scanner window and the
panel. With a slow step at the end the window showed a few seconds left for minutes.

## What changed

### Collector (agent)

1. **Two phases.** Phase 1 walks the roots and collects candidates from the directory
   listing alone: extension in the table, size above 0, not a cloud placeholder. No
   file is opened. Phase 2 reads one small header per candidate. The slow part
   therefore has an exact total for the progress bar.
2. **No metadata for files that are not candidates.** The extension comes from the
   name; size and attributes are fetched only for candidates. On Windows
   `DirEntry::metadata` is documented as free (it is served from the
   FindFirstFileExW/FindNextFileW data that `std::fs::read_dir` already fetched; current
   std passes FindExInfoBasic and FIND_FIRST_EX_LARGE_FETCH), so size, times and
   attributes cost no extra call there.
3. **One small read per header.** Exactly `max(prefix length, 8)` bytes into a
   preallocated buffer, one `read` for any file at least that long.
4. **Cloud placeholders are never opened.** Files with
   `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `FILE_ATTRIBUTE_RECALL_ON_OPEN` or
   `FILE_ATTRIBUTE_OFFLINE` are counted (`cloud_skipped`) instead of read, and folders
   with those attributes are not listed. A cloud-only file cannot run before it is
   downloaded, and once downloaded it is local and checked.
5. **Skip list from the server, with markers.** `.git` (marker `HEAD`), `.svn`
   (`wc.db`), `.hg` (`store`), `node_modules` (`../package.json`), `.venv` / `venv`
   (`pyvenv.cfg`), `target` (`CACHEDIR.TAG`), `steamapps` (`common`). A folder is
   skipped only when its marker exists, so an empty folder named `node_modules` hides
   nothing (tested). Virtual machine images (`.vmdk`, `.vdi`, `.vhdx`, `.iso`) and other
   large files with extensions outside the table were never opened and still are not;
   browser caches live in `AppData\Local`, outside these roots.
6. **Roots deduplicated.** Roots are compared by canonical path: a root that an
   earlier root already covers (same folder through a junction or a redirected known
   folder, or nested within the earlier root's depth) is not walked again. Files are
   deduplicated by path only when roots still overlap.
7. **Parallel header reads.** The server asks for 6 threads (agent default 4, at most
   8). On a disk with a seek penalty (`IOCTL_STORAGE_QUERY_PROPERTY`,
   `StorageDeviceSeekPenaltyProperty`) the agent uses 2.
8. **Read order chosen by the server.** Headers are read in the order of the `expected`
   list, files over 64 MiB last within an extension. The server lists pictures, audio,
   documents and `.class` first (where the "png/mp3 hitbox" disguise lives), then
   `.jar` / `.zip`, then `.exe` / `.dll` last: real executables can only produce
   warnings here, and they are the files antivirus scans on open. `.minecraft` is now
   the first root.
9. **Hard time budget: 90 s** (`FILE_CHECK_TIME_BUDGET_MS`); the walk may use half of
   it, so headers are always read. The file cap is 100,000 candidates.
10. **Honest reporting.** The result carries `stopped` (`time_budget`, `max_files`,
    `cancelled`), `candidates`, `files_seen`, `cloud_skipped`, `dirs_skipped`,
    `unreadable` and `mismatches_total`. The analysis shows the counters and adds an
    info finding "File type check was cut short" (or "Not every mismatch is listed"),
    the same level the DLL scan uses for its own limit. Findings and their levels are
    otherwise unchanged.
11. **Same results.** Results are assembled in walk order. A test runs the old
    sequential algorithm (kept in the test module) and the new collector on a 4,000
    file synthetic profile with several limits and thread counts and requires identical
    `scanned`, `truncated` and mismatch lists. A hand-made fixture's collector output
    is pinned in `server/tests/filecheck_fixture.json`, and `server/tests/test_filecheck.py`
    pins the findings the server derives from that same file.

The DLL scan (step 14) now reports progress from the same walk estimate (below)
instead of jumping per root; what it collects is unchanged.

### Spec (server, `plan.py` `_file_check`)

| Field | Before | Now |
|---|---|---|
| roots | user folders depth 5, then `.minecraft` depth 3 | `.minecraft` depth 3 first, then the same user folders |
| expected | table order | pictures, audio, documents, `.class`; then `.jar`, `.zip`; then `.exe`, `.dll` |
| max_files | 60,000 | 100,000 (time budget is the real limit) |
| skip_dirs | none | 8 rules with markers |
| time_budget_ms | none | 90,000 |
| threads | 1 | 6 |

## Measurements

Synthetic profile (`crates/agent/src/tasks/filecheck_fixture.rs`, deterministic):
49,035 files in about 3,000 folders. Downloads (4,000 installers, archives, pictures,
documents), Desktop, OneDrive\Desktop, Documents with a 7,800 photo library, three web
projects with `node_modules` and `.git`, a Rust `target`, a Python `.venv`, games and
office files, and `.minecraft` (assets, versions, mods, resource packs, screenshots).
13 disguised files are planted, one of them inside a real `node_modules`.
Linux, 4 vCPU, ext4 on a virtual disk; "cold" = page cache dropped before the run.

| | Old | New, server spec | New, no skip list |
|---|---|---|---|
| Cold cache | 1.43 to 1.69 s | 0.29 to 0.34 s (4 threads), 0.23 to 0.29 s (8) | 0.59 to 0.65 s |
| Warm cache | 90 to 117 ms | 30 to 36 ms | 55 to 68 ms |
| Simulated 300 µs per open | 6.5 to 8.6 s | 1.04 s (4 threads), 0.52 s (8) | 1.65 s |
| Simulated 1 ms per open | 18.0 to 18.9 s | 2.9 s (4 threads), 1.5 s (8) | 4.6 s |
| Files opened | 16,305 | 10,563 | 16,305 |
| `stat` calls | 46,517 | 10,593 | 16,327 |
| Directory reads (`getdents64`) | 6,011 | 852 | 6,011 |
| Disguised files found | 13 | 12 (the one inside `node_modules` is skipped by design) | 13 |

Cold cache by thread count (server spec): 1 thread 0.83 to 0.89 s, 2 threads 0.43 to
0.52 s, 4 threads 0.29 to 0.34 s, 8 threads 0.23 to 0.29 s. The walk alone (phase 1)
takes 48 to 57 ms cold and 7 to 9 ms warm (231 ms / 22 ms without the skip list).

Windows has no per-file `stat` in the walk (sizes come with the listing); its dominant
cost is opening files through Defender and other filter drivers. The "simulated cost
per open" rows model that: the same sleep is added to every open of the old algorithm
and of the new collector. Real Windows figures still need to be taken (see the end).

Reproduce:

```bash
QUIRK_BENCH_DIR=/tmp/qb cargo test --release -p quirk-agent bench_file_check -- --ignored --nocapture
```

Options: `QUIRK_BENCH_RUNS`, `QUIRK_BENCH_THREADS`, `QUIRK_BENCH_NO_SKIP=1`,
`QUIRK_BENCH_WALK_ONLY=1` (phase 1 only), `QUIRK_BENCH_OPEN_DELAY_US=300` (simulated
cost per open; also times the old algorithm). Drop the page cache between runs for cold
numbers (`sync; echo 3 > /proc/sys/vm/drop_caches`). Syscall counts: `strace -f -c`
on the test binary.

## Progress and ETA model

### Weights

Every plan step has a weight: its expected duration in seconds on a typical PC
(`DEFAULT_WEIGHTS` in `server/quirk_server/eta.py`; steps not listed get 3 s). Once a
step has at least 5 successful runs, the server uses the median of the last 40
server-measured durations instead (clamped to 0.5..900 s), so the weights follow the
real fleet. The weights are computed when a scan starts, stored in
`sessions.plan_weights` (fixed for that scan, so agent and panel agree) and sent with
every task as `Task.weights`. Tuning needs no new agent build.

### Overall progress

`(weights of finished and skipped steps + f * weight of the current step) / total weight`,
where `f` is the current step's progress (0..1). Collectors report `f` from real work
units: files and bytes (memory, USN journal, mods, prefetch), header reads for the file
check (the walk gets the first 10 %), and for walks without a known total the tree
estimate: each folder's share is split evenly between its own files and its
subfolders, which needs no counting pass, never goes backwards and reaches 1 at the
end. The agent sends `f` with 0.1 % precision in `Progress.fraction`.

### Remaining time (`estimate`, identical in `progress.rs` and `eta.py`)

* **Speed factor** `s`: how much slower than the weights this PC runs, shrunk towards 1
  with a prior of 5 s and clamped to 0.2..5:
  `s = (time of finished steps + g * e + 5) / (weight of finished steps + g * f * w + 5)`,
  where `e` is the time in the current step, `w` its weight and `g = f / (f + 0.1)`:
  the running step counts in proportion to the progress it reported, so a step that
  reports nothing, or a little late, does not inflate every step after it.
* **Current step**: its total duration blends the expected one (`w * s`) with the
  observed pace (`e / f`), trusting the observation in proportion to the progress
  seen: `D = (0.1 * w * s + e) / (0.1 + f)`; remaining `(1 - f) * D`. A step that
  reported no progress yet uses a time-based `f = e / (e + w * s)`, so its estimate
  settles near one more expected duration instead of growing without bound; a step
  that reports and then stalls pushes the estimate up.
* **Remaining** = current step + `s` * weight of the steps after it.
* No estimate during the first 2 s. Without server weights (older server) all steps
  weigh 1 and only the observed speed counts (no prior).

### Display filter (scanner window and panel)

The shown value counts down like a clock. It follows a new estimate only when the two
differ by more than 5 % (or 2 s), moving towards it with a time constant of 4 s when
the estimate is lower and 10 s when it is higher, and never shows less than 0:01 while
the scan runs. It cannot jump, and it does not go up and down with every update.

### Panel

The server computes the same `estimate` from what the agent reports: plan position
(`sessions.plan_index`), `Progress.fraction` (or the percent from older agents) stored
in `sessions.task_fraction`, time in step (`task_issued_at`) and since activation, and
the scan's weights. `GET /api/panel/pins/<PIN>` returns `eta: {remaining, overall}`
with `now`; `panel.js` counts down from it with the same display filter. The bar and
list percent use the weighted overall progress.

### Accuracy (simulated timelines)

`cargo test -p quirk-agent eta_metrics -- --ignored --nocapture` simulates a 16 step
scan (0.25 s ticks, collectors reporting whole permille, short steps reporting
nothing) and compares the shown ETA with the true remaining time (mean absolute error):

| Scenario | Whole scan, new | Whole scan, old | During step 15, new | During step 15, old |
|---|---|---|---|---|
| Durations match the weights | 2.0 s | 24.2 s | 2.4 s | 2.8 s |
| File check 8x slower than expected | 53.8 s | 64.2 s | 23.8 s | 48.4 s |
| 60 s stall halfway through step 15 | 52.9 s | 46.4 s | 36.0 s | 35.0 s |
| PC 4x faster than the weights | 8.1 s | 6.1 s | 4.0 s | 1.1 s |

A slow step cannot be foreseen before it starts; once it runs the estimate catches up
(halfway through the 8x step: model within 20 %, display within 30 %; the old model
showed 14 s for 61 s left). A stall is unpredictable for both models; the new one
never drains to 0:01 during it and rises again. A uniformly fast PC is the weak case
of a weight-based model: the weights learned from finished scans remove most of it.
Unit tests (`progress.rs`) check the invariants on every timeline: an estimate from
2 s on, never 0:00 while work remains, no change of more than 3 s between two
quarter-second ticks. `server/tests/eta_vectors.json` holds input/output pairs that
both implementations must reproduce.

## Protocol (additive, `#[serde(default)]`, protocol version unchanged)

* `Task.weights: Vec<f32>` (omitted when empty).
* `ClientMsg::Progress.fraction: Option<f32>` (omitted when unset).
* `FileCheckSpec`: `skip_dirs: [{name, marker}]`, `time_budget_ms`, `threads`.
* `FileCheckResult`: `stopped`, `candidates`, `files_seen`, `cloud_skipped`,
  `dirs_skipped`, `unreadable`, `mismatches_total`.

Older agents ignore the new spec fields and still work with this server (their file
check is slower and percent-only progress is used); older servers ignore the new
result and progress fields.

Database: `sessions.plan_weights` and `sessions.task_fraction`, added to existing
databases on start (`ADDED_COLUMNS` in `db.py`).

## To verify on real Windows

* Real step 15 timings on a PC with a large Documents folder, with and without
  Defender real-time protection; CPU use of 6 parallel header reads while the game
  runs.
* OneDrive Files On-Demand: placeholders carry `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`
  and are skipped without a download; check which attribute dehydrated folders carry
  (`RECALL_ON_OPEN` is assumed) and that listing their parent fetches nothing.
* The seek-penalty query (`\\.\C:`) on HDD, SATA SSD, NVMe and inside virtual
  machines; when it fails the agent keeps the server's thread count.
* `std::fs::read_dir` enumeration speed on a cold cache. If it turns out slower than
  expected, a direct FindFirstFileExW loop can replace it inside `fswalk::walk_tree`
  without touching the collectors.
* The ETA box in the scanner window over a full scan, and that it matches the panel.
* Real step durations: the defaults in `eta.py` are estimates until enough scans have
  finished for the learned medians to take over.
