(function () {
    "use strict";

    const app = document.getElementById("app");
    const S = { me: null, timer: null, clock: null, openKeys: new Set(), closedKeys: new Set(), lastHash: "", tab: null, skew: 0, eta: null, etaFilter: null };

    // ----------------------------------------------------------------- icons
    const ICONS = {
        users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
        key: '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
        logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/>',
        refresh: '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
        ban: '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
        copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
        check: '<polyline points="20 6 9 17 4 12"/>',
        plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
        search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
        back: '<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>',
        user: '<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/>',
        game: '<line x1="6" x2="10" y1="11" y2="11"/><line x1="8" x2="8" y1="9" y2="13"/><line x1="15" x2="15.01" y1="12" y2="12"/><line x1="18" x2="18.01" y1="10" y2="10"/><path d="M17.32 5H6.68a4 4 0 0 0-3.978 3.59C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258A4 4 0 0 0 17.32 5z"/>',
        bug: '<rect width="8" height="14" x="8" y="6" rx="4"/><path d="m19 7-3 2"/><path d="m5 7 3 2"/><path d="m19 19-3-2"/><path d="m5 19 3-2"/><path d="M20 13h-4"/><path d="M4 13h4"/><path d="m10 4 1 2"/><path d="m14 4-1 2"/>',
        x: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
        target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1.5v4"/><path d="M12 18.5v4"/><path d="M1.5 12h4"/><path d="M18.5 12h4"/>',
    };
    function icon(name) {
        const span = document.createElement("span");
        span.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + ICONS[name] + "</svg>";
        return span.firstChild;
    }

    // ----------------------------------------------------------------- utils
    function h(tag, attrs) {
        const el = document.createElement(tag);
        if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
                if (v === null || v === undefined || v === false) continue;
                if (k === "class") el.className = v;
                else if (k === "text") el.textContent = v;
                else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
                else el.setAttribute(k, v === true ? "" : v);
            }
        }
        for (let i = 2; i < arguments.length; i++) add(el, arguments[i]);
        return el;
    }
    function add(el, kid) {
        if (kid === null || kid === undefined || kid === false) return;
        if (Array.isArray(kid)) { kid.forEach(function (k) { add(el, k); }); return; }
        el.appendChild(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    function iconBtn(name, tip, onclick, extra) {
        return h("button", { class: "icon-btn " + (extra || ""), "data-tip": tip, "aria-label": tip, type: "button", onclick: onclick }, icon(name));
    }
    async function api(method, url, body) {
        const opts = { method: method, headers: {} };
        if (S.me) opts.headers["X-CSRF-Token"] = S.me.csrf;
        if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
        const r = await fetch(url, opts);
        if (r.status === 401) { location.href = "/login"; throw new Error("not logged in"); }
        const data = await r.json().catch(function () { return {}; });
        if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
        return data;
    }
    function toast(text) {
        const t = h("div", { class: "toast", text: text });
        document.body.appendChild(t);
        setTimeout(function () { t.remove(); }, 2400);
    }
    function copyWith(btn, text, label) {
        navigator.clipboard.writeText(text).then(function () {
            const old = btn.firstChild;
            btn.classList.add("ok");
            btn.replaceChildren(icon("check"));
            toast(label + " copied");
            setTimeout(function () { btn.classList.remove("ok"); btn.replaceChildren(old); }, 1400);
        }, function () { toast("Copy failed"); });
    }
    function fmt(ts) {
        if (!ts) return "";
        return new Date(ts * 1000).toLocaleString(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
    }
    function ago(ts, now) {
        if (!ts) return "";
        let d = (now || Date.now() / 1000) - ts;
        const future = d < 0; d = Math.abs(d);
        const s = d < 60 ? Math.round(d) + "s" : d < 3600 ? Math.round(d / 60) + "m" : d < 172800 ? Math.round(d / 3600) + "h" : Math.round(d / 86400) + "d";
        return future ? "in " + s : s + " ago";
    }
    function mmss(secs) {
        secs = Math.max(0, Math.floor(secs));
        return Math.floor(secs / 60) + ":" + String(secs % 60).padStart(2, "0");
    }
    function serverNow() { return Date.now() / 1000 + S.skew; }
    function stopTimers() {
        if (S.timer) { clearTimeout(S.timer); S.timer = null; }
        if (S.clock) { clearInterval(S.clock); S.clock = null; }
    }

    const STATUS_CLASS = {
        created: "b-neutral", downloaded: "b-aqua", in_progress: "b-aqua b-live", finished: "b-green",
        lost: "b-amber", failed: "b-red", expired: "b-neutral", revoked: "b-neutral",
    };
    const VERDICT_CLASS = { cheater: "b-red", suspicious: "b-amber", clean: "b-green" };
    const LIVE = ["created", "downloaded", "in_progress", "lost"];

    function statusBadge(p) { return h("span", { class: "badge " + (STATUS_CLASS[p.status] || "b-neutral"), text: p.status_label }); }
    function verdictBadge(p) {
        if (!p.verdict) return null;
        return h("span", { class: "badge " + (VERDICT_CLASS[p.verdict] || "b-neutral"), text: p.verdict_label });
    }
    // -------------------------------------------------------------- findings
    const ICON_TEXT = { info: "i", warning: "!" };
    const TIP = { info: "Information", warning: "Suspicious, needs attention", detect: "Detection" };
    function findingEl(f) {
        const ico = f.severity === "detect"
            ? h("span", { class: "ico", "data-tip": TIP.detect }, icon("target"))
            : h("span", { class: "ico", "data-tip": TIP[f.severity], text: ICON_TEXT[f.severity] || "i" });
        return h("div", { class: "finding " + f.severity },
            ico,
            h("div", { class: "minw0" },
                h("div", { class: "name" }, f.title, f.source ? h("span", { class: "src", text: f.source }) : null),
                f.detail ? h("div", { class: "why", text: f.detail }) : null));
    }

    function keyed(details, key, defaultOpen) {
        details.dataset.key = key;
        if (S.openKeys.has(key) || (defaultOpen && !S.closedKeys.has(key))) details.open = true;
        details.addEventListener("toggle", function () {
            if (details.open) { S.openKeys.add(key); S.closedKeys.delete(key); }
            else { S.openKeys.delete(key); S.closedKeys.add(key); }
        });
        return details;
    }

    function tableEl(t, key) {
        const head = h("tr", null, t.columns.map(function (c) { return h("th", { text: c }); }));
        const rows = t.rows.map(function (r) { return h("tr", null, r.map(function (c) { return h("td", { text: c === null || c === undefined ? "" : String(c) }); })); });
        const label = t.title + " (" + (t.total || t.rows.length) + (t.total ? ", first " + t.rows.length : "") + ")";
        return keyed(h("details", { class: "tbl" },
            h("summary", { text: label }),
            h("div", { class: "table-wrap" }, h("table", null, h("thead", null, head), h("tbody", null, rows)))), key, t.open);
    }

    // ------------------------------------------------------------------ home
    async function renderHome() {
        stopTimers();
        S.lastHash = "";
        const result = h("div");
        const createBtn = h("button", { class: "btn btn-primary w-full", type: "button" }, icon("plus"), "Create PIN");
        createBtn.addEventListener("click", async function () {
            createBtn.disabled = true;
            try {
                const r = await api("POST", "/api/panel/pins", {});
                const pinBtn = iconBtn("copy", "Copy PIN", function () { copyWith(pinBtn, r.pin, "PIN"); }, "tip-left");
                result.replaceChildren(h("div", { class: "new-pin" },
                    h("a", { class: "pin", href: "#/pin/" + r.pin, "data-tip": "Open check", text: r.pin }),
                    h("div", { class: "acts" }, pinBtn)));
                loadList();
            } catch (e) { toast(e.message); }
            createBtn.disabled = false;
        });

        const filter = h("select", null,
            h("option", { value: "", text: "All statuses" }),
            [["created", "Not activated"], ["downloaded", "Downloaded"], ["in_progress", "In progress"], ["finished", "Finished"],
             ["lost", "Connection lost"], ["failed", "Failed"], ["expired", "Expired"], ["revoked", "Revoked"]].map(function (s) {
                return h("option", { value: s[0], text: s[1] });
            }));
        const searchIn = h("input", { placeholder: "Search PIN or player" });
        const tbody = h("tbody");
        S.listEls = { filter: filter, search: searchIn, tbody: tbody };
        filter.addEventListener("change", loadList);
        let st = null;
        searchIn.addEventListener("input", function () { clearTimeout(st); st = setTimeout(loadList, 250); });

        app.replaceChildren(h("div", { class: "home-grid" },
            h("div", { class: "card" },
                h("h2", { class: "mb", text: "New check" }),
                createBtn, result),
            h("div", { class: "card" },
                h("div", { class: "card-head" }, h("h2", { text: "Checks" }),
                    h("div", { class: "list-tools" }, h("div", { class: "search" }, icon("search"), searchIn), filter)),
                h("div", { class: "table-wrap" }, h("table", null,
                    h("thead", null, h("tr", null, ["PIN", "Player", "Status", "Verdict", "Created"].map(function (c) { return h("th", { text: c }); }))),
                    tbody)))));
        await loadList();
    }

    async function loadList() {
        if (!S.listEls) return;
        if (S.timer) { clearTimeout(S.timer); S.timer = null; }
        const q = new URLSearchParams({ status: S.listEls.filter.value, q: S.listEls.search.value });
        try {
            const data = await api("GET", "/api/panel/pins?" + q.toString());
            S.listEls.tbody.replaceChildren.apply(S.listEls.tbody, data.pins.map(function (p) {
                const running = p.status === "in_progress" || p.status === "lost";
                return h("tr", { class: "click", onclick: function () { location.hash = "#/pin/" + p.pin; } },
                    h("td", { class: "pin-cell", text: p.pin }),
                    h("td", { class: "player-cell", text: p.player || "" }),
                    h("td", { class: "nowrap" }, h("span", { class: "row-gap" }, statusBadge(p), running ? h("b", { class: "pct", text: p.progress_pct + "%" }) : null)),
                    h("td", null, verdictBadge(p)),
                    h("td", { class: "nowrap", text: ago(p.created_at, data.now) }));
            }));
            if (!data.pins.length) S.listEls.tbody.replaceChildren(h("tr", null, h("td", { colspan: "5", class: "empty", text: "No checks yet. Create a PIN to start." })));
        } catch (e) { toast(e.message); }
        if (location.hash === "" || location.hash === "#/") S.timer = setTimeout(loadList, 4000);
    }

    // ---------------------------------------------------------------- detail
    async function renderDetail(pin) {
        if (S.timer) { clearTimeout(S.timer); S.timer = null; }
        S.listEls = null;
        let d;
        try { d = await api("GET", "/api/panel/pins/" + encodeURIComponent(pin)); }
        catch (e) { stopTimers(); app.replaceChildren(h("div", { class: "card" }, h("p", { text: e.message }), h("a", { href: "#/", text: "Back to checks" }))); return; }
        S.skew = d.now - Date.now() / 1000;
        S.eta = d.eta ? { remaining: d.eta.remaining, at: d.now } : null;
        if (!d.eta) S.etaFilter = null;
        const hash = JSON.stringify(d, function (k, v) { return (k === "now" || k === "last_seen_at" || k === "eta") ? undefined : v; });
        const live = LIVE.indexOf(d.status) >= 0 || d.stages.some(function (s) { return s.state === "analyzing"; });
        if (hash !== S.lastHash) {
            S.lastHash = hash;
            const y = window.scrollY;
            app.replaceChildren(detailView(d));
            window.scrollTo(0, y);
        }
        if (live && location.hash === "#/pin/" + pin) S.timer = setTimeout(function () { renderDetail(pin); }, 2500);
    }

    // ETA display filter, the same as the scanner window's (progress.rs
    // EtaDisplay): counts down like a clock, follows a new estimate only when
    // it differs by more than 5 % (or 2 s), rises slower than it falls, and
    // never shows 0:00 while the scan runs.
    const ETA_RISE_TAU = 10, ETA_FALL_TAU = 4, ETA_FLOOR = 1;
    function etaShown(model, now) {
        const f = S.etaFilter;
        if (typeof model !== "number" || !isFinite(model) || model < 0) model = null;
        if (!f) {
            if (model === null) return null;
            S.etaFilter = { shown: Math.max(model, ETA_FLOOR), last: now };
            return S.etaFilter.shown;
        }
        const dt = Math.min(30, Math.max(0, now - f.last));
        f.last = now;
        let next = f.shown - dt;
        if (model !== null) {
            const diff = model - next;
            if (Math.abs(diff) > Math.max(2, 0.05 * Math.abs(next))) {
                next += diff * (1 - Math.exp(-dt / (diff > 0 ? ETA_RISE_TAU : ETA_FALL_TAU)));
            }
        }
        f.shown = Math.max(next, ETA_FLOOR);
        return f.shown;
    }

    // mode "eta": time until the scan finishes, from the server's estimate
    // (the agent's ETA model: steps weighted by expected duration, blended
    // with the observed pace), never beyond the deadline; mode "deadline":
    // countdown to expires_at.
    function timerEl(d, label, mode) {
        const t = h("div", { class: "t" });
        const box = h("div", { class: "timer" }, t, h("div", { class: "l", text: label }));
        const tick = function () {
            const now = serverNow();
            const deadline = d.expires_at - now;
            let left = deadline;
            if (mode === "eta") {
                const e = S.eta;
                const model = e && typeof e.remaining === "number" ? Math.max(0, e.remaining - (now - e.at)) : null;
                const shown = etaShown(model, now);
                if (shown === null) { t.textContent = "…"; box.classList.remove("low"); return; }
                left = Math.min(deadline, shown);
            }
            t.textContent = mmss(left);
            box.classList.toggle("low", deadline < 180);
        };
        tick();
        if (S.clock) clearInterval(S.clock);
        S.clock = setInterval(tick, 1000);
        return box;
    }

    function detailView(d) {
        const actions = h("div", { class: "actions" },
            d.stages.some(function (s) { return s.report; }) ? iconBtn("refresh", "Analyze again", async function () {
                try { await api("POST", "/api/panel/pins/" + d.pin + "/reanalyze"); toast("Analysis queued"); S.lastHash = ""; setTimeout(function () { renderDetail(d.pin); }, 800); } catch (e) { toast(e.message); }
            }) : null,
            ["created", "downloaded", "in_progress", "lost"].indexOf(d.status) >= 0 ? iconBtn("ban", "Revoke PIN", async function () {
                if (!confirm("Revoke PIN " + d.pin + "? A running scan will be stopped.")) return;
                try { await api("POST", "/api/panel/pins/" + d.pin + "/revoke"); S.lastHash = ""; renderDetail(d.pin); } catch (e) { toast(e.message); }
            }, "danger tip-left") : null);

        const sub = h("div", { class: "detail-sub" },
            d.player ? h("span", { "data-tip": "Nickname in game" }, icon("game"), d.player) : null);
        const head = h("div", { class: "card" },
            h("div", { class: "detail-head" },
                h("div", { class: "detail-id" },
                    h("a", { class: "icon-btn ghost", href: "#/", "data-tip": "All checks", "aria-label": "All checks" }, icon("back")),
                    h("span", { class: "detail-pin", text: d.pin }), statusBadge(d), verdictBadge(d)),
                actions),
            sub.childNodes.length ? sub : null);

        let progress = null;
        if (d.status === "in_progress" || d.status === "lost") {
            const bar = h("i"); bar.style.width = d.progress_pct + "%";
            const stage = (d.progress_msg || "Starting").split(": ")[0];
            progress = h("div", { class: "card progress-card" },
                h("div", { class: "minw0" },
                    h("div", { class: "stage-row" }, h("span", { class: "stage-name", text: stage }), h("span", { class: "stage-pct", text: d.progress_pct + "%" })),
                    h("div", { class: "bar" + (d.status === "lost" ? " lost" : "") }, bar),
                    d.status === "lost" ? h("div", { class: "lost-note", text: "Connection lost, waiting for the scanner to reconnect" }) : null),
                timerEl(d, "ETA", "eta"));
        } else if (d.status === "created" || d.status === "downloaded") {
            progress = h("div", { class: "card progress-card" },
                h("div", { class: "stage-name", text: d.status === "created" ? "Waiting for the player to enter the PIN" : "Scanner downloaded, waiting for it to start" }),
                timerEl(d, "until the PIN expires", "deadline"));
        } else if (S.clock) {
            clearInterval(S.clock); S.clock = null;
        }

        const side = h("div", { class: "stack" }, timelineView(d), d.debug ? debugView(d) : null);
        return h("div", { class: "stack" }, head, progress, d.no_game ? noGameBanner() : null,
            h("div", { class: "detail-grid" }, findingsSwitcher(d), side));
    }

    function noGameBanner() {
        return h("div", { class: "card banner-warn", role: "alert", "data-tip": "Minecraft was not running during the check, so the game itself could not be inspected." },
            h("span", { class: "banner-icon", text: "!" }),
            h("span", { class: "banner-title", text: "No game instance detected" }));
    }

    function allFindings(d) {
        const out = [];
        d.integrity.forEach(function (f) { out.push(Object.assign({ source: "Agent integrity" }, f)); });
        d.stages.forEach(function (s) {
            ((s.report && s.report.findings) || []).forEach(function (f) { out.push(Object.assign({ source: s.title }, f)); });
        });
        return out;
    }

    const TABS = [["detect", "Detects"], ["warning", "Warnings"], ["info", "Info"], ["details", "Details"]];

    function findingsSwitcher(d) {
        const all = allFindings(d);
        const count = { detect: 0, warning: 0, info: 0 };
        all.forEach(function (f) { count[f.severity] += 1; });
        if (!S.tab) S.tab = count.detect ? "detect" : count.warning ? "warning" : "info";
        const body = h("div");
        const tabs = h("div", { class: "seg" });
        function show(tab) {
            S.tab = tab;
            tabs.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b.dataset.tab === tab); });
            if (tab === "details") { body.replaceChildren(detailsView(d)); return; }
            const list = all.filter(function (f) { return f.severity === tab; });
            body.replaceChildren(list.length ? h("div", { class: "findings" }, list.map(findingEl))
                : h("p", { class: "empty", text: tab === "detect" ? "No detections." : tab === "warning" ? "No warnings." : "Nothing here." }));
        }
        TABS.forEach(function (t) {
            tabs.appendChild(h("button", { class: "seg-btn", type: "button", "data-tab": t[0], onclick: function () { show(t[0]); } },
                t[1], t[0] !== "details" ? h("span", { class: "circle " + t[0], text: count[t[0]] }) : null));
        });
        show(S.tab);
        return h("div", { class: "card minw0" }, tabs, body);
    }

    const STATE_BADGE = { pending: ["b-neutral", "Waiting"], running: ["b-aqua b-live", "Running"], analyzing: ["b-aqua", "Analyzing"], error: ["b-red", "Error"] };

    function detailsView(d) {
        return h("div", null, d.stages.map(function (s) {
            const rep = s.report;
            const body = h("div", { class: "body" });
            if (!rep) {
                body.appendChild(h("p", { text: s.state === "pending" ? "Not run yet." : s.state === "running" ? "Running on the player's PC." : "Analyzing." }));
            } else {
                if (rep.error) body.appendChild(h("p", { text: rep.error }));
                if (rep.summary && rep.summary.length) body.appendChild(h("div", { class: "stats" }, rep.summary.map(function (kv) {
                    return h("div", { class: "stat" }, h("div", { class: "v", text: String(kv[1]) }), h("div", { class: "l", text: kv[0] }));
                })));
                (rep.tables || []).forEach(function (t) { body.appendChild(tableEl(t, s.kind + ":t:" + t.title)); });
                if (!rep.error && !(rep.summary || []).length && !(rep.tables || []).length) body.appendChild(h("p", { text: "No data." }));
            }
            const st = STATE_BADGE[s.state];
            return keyed(h("details", { class: "block" },
                h("summary", null, h("span", { text: s.title }), h("span", { class: "spacer" }), st ? h("span", { class: "badge " + st[0], text: st[1] }) : null),
                body), "stage:" + s.kind, false);
        }));
    }

    function timelineView(d) {
        const list = h("div", { class: "timeline" });
        let lastMinute = "", last = null;
        d.events.forEach(function (e) {
            const minute = new Date(e.ts * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
            const text = e.message.replace(/^Task (\w+) failed on the agent: /, "$1 failed: ");
            if (last && last.text === text) { last.n += 1; last.count.textContent = "×" + last.n; return; }
            if (minute !== lastMinute) { list.appendChild(h("div", { class: "tl-time", text: minute })); lastMinute = minute; }
            const count = h("span", { class: "n" });
            list.appendChild(h("div", { class: "tl-ev " + (e.level === "error" ? "error" : "") }, text, count));
            last = { text: text, n: 1, count: count };
        });
        return h("div", { class: "card" }, h("h2", { class: "mb", text: "Timeline" }), d.events.length ? list : h("p", { text: "No events yet." }));
    }

    function debugView(d) {
        const x = d.debug;
        const kv = h("dl", { class: "kv" });
        [["PC user", x.username && x.hostname ? x.username + "@" + x.hostname : ""], ["IP", x.client_ip], ["Machine GUID", x.machine_guid],
         ["Agent", x.agent_version], ["Binary check", x.challenge], ["Score", x.score], ["Created by", x.created_by],
         ["Created", fmt(d.created_at)], ["Downloaded", fmt(x.downloaded_at)], ["Started", fmt(x.activated_at)],
         ["Finished", fmt(x.finished_at)], ["Last contact", fmt(x.last_seen_at)]].forEach(function (p) {
            if (p[1] === null || p[1] === undefined || p[1] === "") return;
            kv.appendChild(h("dt", { text: p[0] })); kv.appendChild(h("dd", { text: String(p[1]) }));
        });
        return keyed(h("details", { class: "block debug" }, h("summary", null, icon("bug"), h("span", { text: "Debug (admin)" })), h("div", { class: "body" }, kv)), "debug", false);
    }

    // ---------------------------------------------------------------- modals
    function modal(title, content) {
        const bg = h("div", { class: "modal-bg" });
        const close = function () { bg.remove(); };
        bg.addEventListener("click", function (e) { if (e.target === bg) close(); });
        bg.appendChild(h("div", { class: "card modal" }, h("div", { class: "card-head" }, h("h2", { text: title }), iconBtn("x", "Close", close, "ghost tip-left")), content));
        document.body.appendChild(bg);
        return close;
    }

    async function usersModal() {
        const list = h("tbody");
        async function load() {
            const data = await api("GET", "/api/panel/users");
            list.replaceChildren.apply(list, data.users.map(function (u) {
                return h("tr", null, h("td", { text: u.username }), h("td", { text: u.is_admin ? "Admin" : "Moderator" }),
                    h("td", null, u.username === S.me.username ? null : iconBtn("x", "Remove " + u.username, async function () {
                        if (!confirm("Remove " + u.username + "?")) return;
                        try { await api("DELETE", "/api/panel/users/" + u.id); load(); } catch (e) { toast(e.message); }
                    }, "danger tip-left")));
            }));
        }
        const name = h("input", { class: "w-full", placeholder: "Username" }), pw = h("input", { class: "w-full", type: "password", placeholder: "Password, 10+ characters" });
        const adm = h("input", { type: "checkbox", id: "admChk" });
        modal("Moderators", h("div", null,
            h("table", null, list),
            h("h3", { class: "mt mb", text: "Add account" }),
            h("div", { class: "field" }, name), h("div", { class: "field" }, pw),
            h("label", { class: "check", for: "admChk" }, adm, "Admin: manages accounts and sees debug info"),
            h("button", { class: "btn btn-primary mt", type: "button", onclick: async function () {
                try { await api("POST", "/api/panel/users", { username: name.value, password: pw.value, is_admin: adm.checked }); name.value = ""; pw.value = ""; load(); toast("Account added"); } catch (e) { toast(e.message); }
            } }, icon("plus"), "Add")));
        load();
    }

    function passwordModal() {
        const cur = h("input", { type: "password", class: "w-full", autocomplete: "current-password" });
        const nw = h("input", { type: "password", class: "w-full", autocomplete: "new-password" });
        const close = modal("Change password", h("div", null,
            h("div", { class: "field" }, h("label", { text: "Current password" }), cur),
            h("div", { class: "field" }, h("label", { text: "New password, 10+ characters" }), nw),
            h("button", { class: "btn btn-primary", type: "button", onclick: async function () {
                try { await api("POST", "/api/panel/password", { current: cur.value, new: nw.value }); close(); toast("Password changed, sign in again"); setTimeout(function () { location.href = "/login"; }, 1200); }
                catch (e) { toast(e.message); }
            } }, "Change")));
    }

    // ------------------------------------------------------------------ boot
    function route() {
        const m = location.hash.match(/^#\/pin\/([0-9A-Za-z]{6})$/);
        S.eta = null; S.etaFilter = null;
        if (m) { S.lastHash = ""; S.tab = null; renderDetail(m[1].toUpperCase()); } else renderHome();
    }

    async function boot() {
        try { S.me = await api("GET", "/api/panel/me"); } catch (e) { return; }
        const right = document.getElementById("topRight");
        right.replaceChildren(
            h("span", { class: "user-chip", "data-tip": S.me.is_admin ? "Admin" : "Moderator" }, icon("user"), S.me.username),
            S.me.is_admin ? iconBtn("users", "Moderators", usersModal) : null,
            iconBtn("key", "Change password", passwordModal),
            iconBtn("logout", "Sign out", async function () {
                await api("POST", "/api/auth/logout").catch(function () {});
                location.href = "/login";
            }, "tip-left"));
        window.addEventListener("hashchange", route);
        route();
    }
    boot();
})();
