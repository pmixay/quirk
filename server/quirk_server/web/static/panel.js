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
        link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
        check: '<polyline points="20 6 9 17 4 12"/>',
        plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
        search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
        back: '<path d="m12 19-7-7 7-7"/><path d="M19 12H5"/>',
        user: '<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/>',
        game: '<line x1="6" x2="10" y1="11" y2="11"/><line x1="8" x2="8" y1="9" y2="13"/><line x1="15" x2="15.01" y1="12" y2="12"/><line x1="18" x2="18.01" y1="10" y2="10"/><path d="M17.32 5H6.68a4 4 0 0 0-3.978 3.59C2.604 9.416 2 14.456 2 16a3 3 0 0 0 3 3c1 0 1.5-.5 2-1l1.414-1.414A2 2 0 0 1 9.828 16h4.344a2 2 0 0 1 1.414.586L17 18c.5.5 1 1 2 1a3 3 0 0 0 3-3c0-1.545-.604-6.584-.685-7.258A4 4 0 0 0 17.32 5z"/>',
        bug: '<rect width="8" height="14" x="8" y="6" rx="4"/><path d="m19 7-3 2"/><path d="m5 7 3 2"/><path d="m19 19-3-2"/><path d="m5 19 3-2"/><path d="M20 13h-4"/><path d="M4 13h4"/><path d="m10 4 1 2"/><path d="m14 4-1 2"/>',
        x: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
        download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" x2="12" y1="15" y2="3"/>',
        moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
        target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 1.5v4"/><path d="M12 18.5v4"/><path d="M1.5 12h4"/><path d="M18.5 12h4"/>',
        package: '<path d="m7.5 4.27 9 5.15"/><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/>',
        upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/>',
        folder: '<path d="m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2"/>',
        database: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>',
        globe: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
        history: '<path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/>',
        file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
        shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
        trash: '<path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
        cpu: '<rect width="16" height="16" x="4" y="4" rx="2"/><rect width="6" height="6" x="9" y="9" rx="1"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/>',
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
    // Opens the download page with the code filled in; the download starts right away.
    function downloadUrl(pin) {
        return ((S.me && S.me.public_url) || location.origin).replace(/\/+$/, "") + "/?code=" + encodeURIComponent(pin);
    }
    // "Copy PIN" and "Copy download link" buttons, for a PIN nobody downloaded yet.
    function shareBtns(pin, extra) {
        const cls = extra ? " " + extra : "";
        const stop = function (fn) { return function (e) { e.stopPropagation(); fn(); }; };
        const pinBtn = iconBtn("copy", "Copy PIN", stop(function () { copyWith(pinBtn, pin, "PIN"); }), cls.trim());
        const linkBtn = iconBtn("link", "Copy download link", stop(function () { copyWith(linkBtn, downloadUrl(pin), "Link"); }), ("tip-left" + cls));
        return [pinBtn, linkBtn];
    }
    function fmt(ts) {
        if (!ts) return "";
        return new Date(ts * 1000).toLocaleString(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
    }
    function span(d) {
        d = Math.abs(d);
        return d < 60 ? Math.round(d) + "s" : d < 3600 ? Math.round(d / 60) + "m" : d < 172800 ? Math.round(d / 3600) + "h" : Math.round(d / 86400) + "d";
    }
    function ago(ts, now) {
        if (!ts) return "";
        const d = (now || Date.now() / 1000) - ts;
        return d < 0 ? "in " + span(d) : span(d) + " ago";
    }
    function mmss(secs) {
        secs = Math.max(0, Math.floor(secs));
        return Math.floor(secs / 60) + ":" + String(secs % 60).padStart(2, "0");
    }
    // h:mm:ss for an hour or more
    function clock(secs) {
        secs = Math.max(0, Math.floor(secs));
        return secs < 3600 ? mmss(secs) : Math.floor(secs / 3600) + ":" + mmss(secs % 3600).padStart(5, "0");
    }
    // One 1-second clock for every live value on the page.
    function startClock(ticks) {
        if (S.clock) { clearInterval(S.clock); S.clock = null; }
        if (!ticks.length) return;
        const run = function () { ticks.forEach(function (f) { f(); }); };
        run();
        S.clock = setInterval(run, 1000);
    }
    function serverNow() { return Date.now() / 1000 + S.skew; }
    function stopTimers() {
        if (S.timer) { clearTimeout(S.timer); S.timer = null; }
        if (S.clock) { clearInterval(S.clock); S.clock = null; }
    }

    const STATUS_CLASS = {
        created: "b-neutral", downloaded: "b-accent", in_progress: "b-accent b-live", finished: "b-green",
        error: "b-red", lost: "b-amber", failed: "b-red", expired: "b-neutral", revoked: "b-neutral",
    };
    const VERDICT_CLASS = { cheater: "b-red", suspicious: "b-amber", clean: "b-green" };
    const LIVE = ["created", "downloaded", "in_progress", "lost"];

    // Why an error scan is incomplete. Broken checks are red; checks the scanner
    // could not or chose not to run (no game) are amber.
    const ERROR_KINDS = {
        failed: { label: "Failed", cls: "b-red", tip: "A check broke: its collector crashed on the player's PC, or the server could not prepare or analyse it." },
        partial: { label: "Partially completed", cls: "b-red", tip: "A check ran but covered only part of what it was sent to do." },
        unsupported: { label: "Unsupported", cls: "b-amber", tip: "The scanner cannot do this check on the player's PC." },
        skipped: { label: "Skipped intentionally", cls: "b-amber", tip: "The check was skipped on purpose: Minecraft was not running, so the game itself was not inspected." },
    };
    function statusBadge(p) {
        const k = p.status === "error" ? ERROR_KINDS[p.error_kind] : null;
        if (k) return h("span", { class: "badge " + k.cls, "data-tip": k.tip, text: "Error \u00b7 " + k.label });
        return h("span", { class: "badge " + (STATUS_CLASS[p.status] || "b-neutral"), text: p.status_label });
    }
    function verdictBadge(p) {
        if (!p.verdict) return null;
        return h("span", { class: "badge " + (VERDICT_CLASS[p.verdict] || "b-neutral"), text: p.verdict_label });
    }
    // -------------------------------------------------------------- findings
    const ICON_TEXT = { info: "i", warning: "!" };
    const TIP = { info: "Information", warning: "Suspicious, needs attention", detect: "Detection" };
    const INACTIVE_TIP = "Inactive threat: no trace of it in the 7 days before the PIN was created. Listed with the detects, counted like a warning in the verdict.";
    function findingEl(f) {
        const inactive = f.severity === "detect" && f.inactive;
        const ico = inactive
            ? h("span", { class: "ico", "data-tip": INACTIVE_TIP }, icon("moon"))
            : f.severity === "detect"
            ? h("span", { class: "ico", "data-tip": TIP.detect }, icon("target"))
            : h("span", { class: "ico", "data-tip": TIP[f.severity], text: ICON_TEXT[f.severity] || "i" });
        return h("div", { class: "finding " + f.severity + (inactive ? " inactive" : "") },
            ico,
            h("div", { class: "minw0" },
                h("div", { class: "name" }, f.title,
                    inactive ? h("span", { class: "tag-inactive", "data-tip": INACTIVE_TIP }, icon("moon"), "Inactive threat") : null,
                    f.source ? h("span", { class: "src", text: f.source }) : null),
                f.detail ? h("div", { class: "why", text: f.detail }) : null));
    }
    // Active detects first, inactive ones after them.
    function byActivity(list) {
        return list.slice().sort(function (a, b) { return (a.inactive ? 1 : 0) - (b.inactive ? 1 : 0); });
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
                result.replaceChildren(h("div", { class: "new-pin" },
                    h("a", { class: "pin", href: "#/pin/" + r.pin, "data-tip": "Open check", text: r.pin }),
                    h("div", { class: "acts" }, shareBtns(r.pin))));
                loadList();
            } catch (e) { toast(e.message); }
            createBtn.disabled = false;
        });

        const filter = h("select", null,
            h("option", { value: "", text: "All statuses" }),
            [["created", "Not activated"], ["downloaded", "Downloaded"], ["in_progress", "In progress"], ["finished", "Finished"],
             ["error", "Error"], ["lost", "Connection lost"], ["failed", "Failed"], ["expired", "Expired"], ["revoked", "Revoked"]].map(function (s) {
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
                    h("td", { class: "pin-cell" }, h("span", { class: "pin-share" }, h("span", { text: p.pin }),
                        p.status === "created" ? h("span", { class: "acts" }, shareBtns(p.pin, "sm")) : null)),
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
    function timerEl(d, label, mode, ticks) {
        const t = h("div", { class: "t" });
        const box = h("div", { class: "timer" }, t, h("div", { class: "l", text: label }));
        const tick = function () {
            const now = serverNow();
            const deadline = d.expires_at - now;
            let left = deadline;
            if (mode === "eta") {
                left = etaLeft(d, now);
                if (left === null) { t.textContent = "…"; box.classList.remove("low"); return; }
            }
            t.textContent = mmss(left);
            box.classList.toggle("low", deadline < 180);
        };
        ticks.push(tick);
        return box;
    }

    // Seconds left in a running scan: the server's estimate through the
    // display filter, never beyond the deadline; null while there is none.
    function etaLeft(d, now) {
        const e = S.eta;
        const model = e && typeof e.remaining === "number" ? Math.max(0, e.remaining - (now - e.at)) : null;
        const shown = etaShown(model, now);
        return shown === null ? null : Math.min(d.expires_at - now, shown);
    }

    function detailView(d) {
        const actions = h("div", { class: "actions" },
            d.status === "created" ? shareBtns(d.pin) : null,
            S.me && S.me.is_admin ? h("a", { class: "icon-btn", href: "/api/panel/pins/" + d.pin + "/export", download: "quirk-" + d.pin + "-report.json",
                "data-tip": "Export scan (JSON)", "aria-label": "Export scan (JSON)" }, icon("download")) : null,
            d.stages.some(function (s) { return s.report; }) ? iconBtn("refresh", "Analyze again", async function () {
                try { await api("POST", "/api/panel/pins/" + d.pin + "/reanalyze"); toast("Analysis queued"); S.lastHash = ""; setTimeout(function () { renderDetail(d.pin); }, 800); } catch (e) { toast(e.message); }
            }) : null,
            ["created", "downloaded", "in_progress", "lost"].indexOf(d.status) >= 0 ? iconBtn("ban", "Revoke PIN", async function () {
                if (!confirm("Revoke PIN " + d.pin + "? A running scan will be stopped.")) return;
                try { await api("POST", "/api/panel/pins/" + d.pin + "/revoke"); S.lastHash = ""; renderDetail(d.pin); } catch (e) { toast(e.message); }
            }, "danger tip-left") : null);

        const head = h("div", { class: "card" },
            h("div", { class: "detail-head" },
                h("div", { class: "detail-id" },
                    h("a", { class: "icon-btn ghost", href: "#/", "data-tip": "All checks", "aria-label": "All checks" }, icon("back")),
                    h("span", { class: "detail-pin", text: d.pin }), statusBadge(d), verdictBadge(d)),
                actions));

        const ticks = [];
        let progress = null;
        if (d.status === "in_progress" || d.status === "lost") {
            const bar = h("i"); bar.style.width = d.progress_pct + "%";
            const stage = (d.progress_msg || "Starting").split(": ")[0];
            progress = h("div", { class: "card progress-card" },
                h("div", { class: "minw0" },
                    h("div", { class: "stage-row" }, h("span", { class: "stage-name", text: stage }), h("span", { class: "stage-pct", text: d.progress_pct + "%" })),
                    h("div", { class: "bar" + (d.status === "lost" ? " lost" : "") }, bar),
                    d.status === "lost" ? h("div", { class: "lost-note", text: "Connection lost, waiting for the scanner to reconnect" }) : null));
        } else if (d.status === "created" || d.status === "downloaded") {
            progress = h("div", { class: "card progress-card" },
                h("div", { class: "stage-name", text: d.status === "created" ? "Waiting for the player to enter the PIN" : "Scanner downloaded, waiting for it to start" }),
                timerEl(d, "until the PIN expires", "deadline", ticks));
        }

        const side = h("div", { class: "stack" }, overviewView(d, ticks), d.debug ? debugView(d) : null);
        startClock(ticks);
        return h("div", { class: "stack" }, head, progress,
            d.failures && d.failures.length ? failureBanner(d) : d.no_game ? noGameBanner() : null,
            h("div", { class: "detail-grid" }, findingsSwitcher(d), side));
    }

    // Critical checks that broke: why the scan is an error and not finished.
    function failureBanner(d) {
        const failures = d.failures;
        const k = ERROR_KINDS[d.error_kind] || ERROR_KINDS.failed;
        const soft = k.cls === "b-amber";
        return h("div", { class: "card banner-warn banner-error" + (soft ? " soft" : ""), role: "alert" },
            h("span", { class: "banner-icon", text: soft ? "!" : "\u00d7" }),
            h("div", { class: "banner-body" },
                h("span", { class: "banner-title", text: "Scan incomplete \u2014 " + k.label.toLowerCase() + ": " + failures.length +
                    (failures.length === 1 ? " critical check did not fully run" : " critical checks did not fully run") }),
                h("ul", { class: "banner-list" }, failures.map(function (f) {
                    const t = ERROR_KINDS[f.type] || ERROR_KINDS.failed;
                    return h("li", null, h("span", { class: "badge sm " + t.cls, "data-tip": t.tip, text: t.label }), " ",
                        h("b", { text: f.title }), f.reason ? h("span", { class: "muted", text: " \u2014 " + f.reason }) : null);
                })),
                h("span", { class: "banner-text muted", text: "Findings of the other checks are kept. The result cannot be called clean; ask the player to run the check again" +
                    (failures.some(function (f) { return f.type === "skipped"; }) ? " with Minecraft open." : ".") })));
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
            const list = byActivity(all.filter(function (f) { return f.severity === tab; }));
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

    const STATE_BADGE = { pending: ["b-neutral", "Waiting"], running: ["b-accent b-live", "Running"], analyzing: ["b-accent", "Analyzing"], error: ["b-red", "Error"] };

    // The deep analysis of uploaded mods is shown inside the Mods section.
    const MERGED_STAGES = { upload_files: "mod_scan" };

    function stageBody(s, body) {
        const rep = s.report;
        if (!rep) {
            body.appendChild(h("p", { text: s.state === "pending" ? "Not run yet." : s.state === "running" ? "Running on the player's PC." : "Analyzing." }));
            return;
        }
        if (rep.error) body.appendChild(h("p", { text: rep.error }));
        if (rep.summary && rep.summary.length) body.appendChild(h("div", { class: "stats" }, rep.summary.map(function (kv) {
            return h("div", { class: "stat" }, h("div", { class: "v", text: String(kv[1]) }), h("div", { class: "l", text: kv[0] }));
        })));
        (rep.tables || []).forEach(function (t) { body.appendChild(tableEl(t, s.kind + ":t:" + t.title)); });
        if (!rep.error && !(rep.summary || []).length && !(rep.tables || []).length) body.appendChild(h("p", { text: "No data." }));
    }

    function detailsView(d) {
        const byKind = {};
        d.stages.forEach(function (s) { byKind[s.kind] = s; });
        return h("div", null, d.stages.filter(function (s) { return !(MERGED_STAGES[s.kind] && byKind[MERGED_STAGES[s.kind]]); }).map(function (s) {
            const body = h("div", { class: "body" });
            stageBody(s, body);
            let state = s.state;
            Object.keys(MERGED_STAGES).forEach(function (k) {
                const extra = byKind[k];
                if (MERGED_STAGES[k] !== s.kind || !extra) return;
                body.appendChild(h("h3", { class: "sub-head", text: extra.title }));
                stageBody(extra, body);
                // the busier of the two states shows on the section
                const rank = { done: 0, pending: 1, analyzing: 2, running: 3, error: 4 };
                if ((rank[extra.state] || 0) > (rank[state] || 0)) state = extra.state;
            });
            const st = STATE_BADGE[state];
            return keyed(h("details", { class: "block" },
                h("summary", null, h("span", { text: s.title }), h("span", { class: "spacer" }), st ? h("span", { class: "badge " + st[0], text: st[1] }) : null),
                body), "stage:" + s.kind, false);
        }));
    }

    // "4m before the scan" / "2h after the scan started"
    function scanRel(ts, ref) {
        if (!ts) return null;
        const d = ref - ts;
        return d >= 0 ? span(d) + " before the scan" : span(d) + " after the scan started";
    }

    function scanTime(d, ticks) {
        if (!d.activated_at) {
            return h("span", { class: "muted", text: d.status === "created" || d.status === "downloaded" ? "Not started" : "Did not start" });
        }
        if (d.status === "in_progress" || d.status === "lost") {
            const el = h("span");
            ticks.push(function () {
                const now = serverNow();
                const parts = [clock(now - d.activated_at) + " elapsed"];
                if (d.status === "lost") parts.push("connection lost");
                else { const left = etaLeft(d, now); parts.push(left === null ? "ETA …" : "ETA " + mmss(left)); }
                el.textContent = parts.join(" · ");
            });
            return el;
        }
        const end = d.finished_at || d.last_seen_at;
        if (!end) return d.status_label;
        return clock(end - d.activated_at) + (d.status === "finished" ? "" : " (" + d.status_label.toLowerCase() + ")");
    }

    function gamesEl(o, d) {
        if (o.games === null || o.games === undefined) return h("span", { class: "muted", text: d.activated_at ? "Not checked yet" : "—" });
        if (!o.games.length) return h("span", { class: "warn-text", text: "Not running" });
        return h("div", { class: "ov-lines" }, o.games.map(function (g) {
            const what = [g.version || "Unknown version", g.client].filter(Boolean).join(", ");
            return h("div", { "data-tip": g.profile ? "Profile " + g.profile : null }, what,
                h("span", { class: "muted", text: " · PID " + g.pid }));
        }));
    }

    function recycleEl(o, d, ref) {
        const r = o.recycle_bin;
        if (!r) return h("span", { class: "muted", text: d.activated_at ? "Not checked yet" : "—" });
        const items = r.items === 1 ? "1 item" : r.items + " items";
        if (!r.changed_at) return items;
        return h("span", null, "Changed " + scanRel(r.changed_at, ref), h("span", { class: "muted", text: " · " + items }));
    }

    // The server the running game is on (from its log, or its launch arguments).
    function serverEl(sv) {
        if (!sv) return null;
        const file = sv.source ? sv.source.split("\\").pop() : null;
        const note = function (text) { return text ? h("span", { class: "muted", text: " \u00b7 " + text }) : null; };
        const when = sv.time ? "joined at " + sv.time : null;
        if (sv.state === "connected")
            return h("span", { "data-tip": sv.source ? "Last server join in " + sv.source + ". Versions before 1.20.2 do not log leaving a server." : "" },
                h("b", { text: sv.address }), note(when));
        if (sv.state === "disconnected" && sv.address)
            return h("span", { "data-tip": sv.source || "" }, sv.address,
                note([when, sv.left_at ? "left at " + sv.left_at : "left"].filter(Boolean).join(", ")));
        if (sv.state === "singleplayer") return h("span", { "data-tip": sv.source || "", text: "Singleplayer world" });
        if (sv.state === "disconnected") return h("span", { class: "muted", "data-tip": sv.source || "", text: "Left the singleplayer world" });
        if (sv.state === "launched") return h("span", null, h("b", { text: sv.address }), note("launched straight into it"));
        return h("span", { class: "muted", "data-tip": file ? "Nothing in " + file : "", text: "Not on a server" });
    }

    function overviewView(d, ticks) {
        const o = d.overview || {};
        const sys = o.system || {};
        const ref = d.activated_at || d.created_at;
        const kv = h("dl", { class: "kv overview" });
        function row(label, value) {
            if (value === null || value === undefined || value === "") return;
            kv.appendChild(h("dt", { text: label }));
            kv.appendChild(h("dd", null, value));
        }
        row("Player", d.player || h("span", { class: "muted", text: "Not seen yet" }));
        row("Scan time", scanTime(d, ticks));
        row("Minecraft", gamesEl(o, d));
        row("Server", serverEl(o.server));
        row("Recycle Bin", recycleEl(o, d, ref));
        row("Windows", sys.os);
        row("Hardware", [sys.cpu, sys.ram_gb ? sys.ram_gb + " GB RAM" : null].filter(Boolean).join(" · "));
        row("PC started", scanRel(sys.boot_at, ref));
        row("PIN created", fmt(d.created_at));
        if (d.activated_at) row("Scan started", fmt(d.activated_at));
        if (d.finished_at) row(d.activated_at ? "Scan ended" : "Closed", fmt(d.finished_at));
        return h("div", { class: "card" }, h("h2", { class: "mb", text: "Overview" }), kv);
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

    // ------------------------------------------------------------ mod scanner
    // A separate page (#/mods): moderators drop up to 10 jars and get the
    // server's deep analysis per jar, plus its hash lookups.
    const MOD_MAX_FILES = 10;
    const MOD_VERDICT = { clean: ["b-green", "Clean"], suspicious: ["b-amber", "Suspicious"], cheat: ["b-red", "Cheat"] };
    const MOD_TABLE_ORDER = ["Signatures", "URLs and domains", "Runtime code loading", "Native libraries", "Mixins", "Java agent",
        "Reflection into Minecraft", "Obfuscation", "Nested jars", "Packages", "Archive structure"];
    S.mods = { cards: [], seq: 0, running: 0, queue: [] };

    function human(n) {
        if (!n) return "0 B";
        const u = ["B", "KB", "MB", "GB"];
        let i = 0, v = n;
        while (v >= 1024 && i < u.length - 1) { v /= 1024; i += 1; }
        return (i ? v.toFixed(1) : String(v)) + " " + u[i];
    }

    function maxModBytes() { return ((S.me && S.me.modscan_max_mb) || 50) * 1024 * 1024; }

    function renderMods() {
        stopTimers();
        S.listEls = null;
        S.lastHash = "";
        const input = h("input", { type: "file", multiple: true, accept: ".jar,.zip", class: "hidden", tabindex: "-1" });
        input.addEventListener("change", function () { queueFiles(input.files); input.value = ""; });
        const pick = iconBtn("folder", "Choose jar files", function (e) { e.stopPropagation(); input.click(); }, "accent");
        const drop = h("div", { class: "drop", role: "button", tabindex: "0", "aria-label": "Drop jar files here or choose them" },
            h("span", { class: "drop-icon" }, icon("upload")),
            h("div", { class: "drop-body minw0" },
                h("div", { class: "drop-title", text: "Drop jars to scan" }),
                h("div", { class: "drop-text", text: "Up to " + MOD_MAX_FILES + " files at once, .jar or .zip, " + (maxModBytes() >> 20) + " MB each" })),
            pick, input);
        drop.addEventListener("click", function () { input.click(); });
        drop.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); } });
        ["dragenter", "dragover"].forEach(function (ev) {
            drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); });
        });
        ["dragleave", "dragend"].forEach(function (ev) {
            drop.addEventListener(ev, function (e) { if (!drop.contains(e.relatedTarget)) drop.classList.remove("over"); });
        });
        drop.addEventListener("drop", function (e) {
            e.preventDefault(); drop.classList.remove("over");
            if (e.dataTransfer && e.dataTransfer.files) queueFiles(e.dataTransfer.files);
        });
        const results = h("div", { class: "mod-results", id: "modResults" });
        const recent = h("div", { class: "recent-list", id: "modRecent" });
        app.replaceChildren(h("div", { class: "stack" },
            h("div", { class: "card" },
                h("div", { class: "detail-head mb" },
                    h("div", { class: "detail-id" },
                        h("a", { class: "icon-btn ghost", href: "#/", "data-tip": "All checks", "aria-label": "All checks" }, icon("back")),
                        h("h1", { class: "page-title", text: "Mod scanner" })),
                    h("div", { class: "actions" },
                        iconBtn("trash", "Clear results", function () {
                            S.mods.cards = S.mods.cards.filter(function (c) { return c.state === "uploading"; }); drawCards();
                        }, "tip-left"))),
                drop),
            h("div", { class: "mods-grid" }, results,
                h("div", { class: "card" }, h("div", { class: "card-head" }, h("h2", { text: "Recent" }),
                    iconBtn("refresh", "Refresh", loadRecent, "ghost tip-left")), recent))));
        drawCards();
        loadRecent();
    }

    function queueFiles(list) {
        let files = Array.prototype.slice.call(list || []);
        if (!files.length) return;
        if (files.length > MOD_MAX_FILES) {
            toast("Up to " + MOD_MAX_FILES + " files at once: the first " + MOD_MAX_FILES + " are scanned");
            files = files.slice(0, MOD_MAX_FILES);
        }
        files.forEach(function (f) {
            const c = { id: ++S.mods.seq, name: f.name, size: f.size, state: "uploading", tab: null };
            if (!/\.(jar|zip)$/i.test(f.name)) { c.state = "error"; c.error = "Only .jar and .zip files can be scanned."; }
            else if (f.size > maxModBytes()) { c.state = "error"; c.error = "File too large: the limit is " + (maxModBytes() >> 20) + " MB."; }
            else S.mods.queue.push({ card: c, file: f });
            S.mods.cards.unshift(c);
        });
        drawCards();
        pump();
    }

    function pump() {
        while (S.mods.running < 2 && S.mods.queue.length) {
            const job = S.mods.queue.shift();
            S.mods.running += 1;
            uploadOne(job).finally(function () { S.mods.running -= 1; pump(); });
        }
    }

    async function uploadOne(job) {
        const c = job.card;
        try {
            const r = await fetch("/api/panel/modscan", {
                method: "POST", body: job.file,
                headers: { "X-CSRF-Token": S.me.csrf, "Content-Type": "application/java-archive", "X-File-Name": encodeURIComponent(job.file.name) },
            });
            if (r.status === 401) { location.href = "/login"; return; }
            const data = await r.json().catch(function () { return {}; });
            if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
            c.state = "done"; c.data = data;
        } catch (e) {
            c.state = "error"; c.error = e.message;
        }
        drawCards();
        loadRecent();
    }

    function drawCards() {
        const box = document.getElementById("modResults");
        if (!box) return;
        box.replaceChildren.apply(box, S.mods.cards.map(modCard));
        if (!S.mods.cards.length) box.appendChild(h("div", { class: "card mod-empty" },
            h("span", { class: "drop-icon" }, icon("package")),
            h("div", { class: "drop-text", text: "Results appear here. Every jar is unpacked and analysed on the server: code, metadata, mixins, nested jars and native libraries." })));
    }

    async function loadRecent() {
        const box = document.getElementById("modRecent");
        if (!box) return;
        try {
            const data = await api("GET", "/api/panel/modscan/recent");
            box.replaceChildren.apply(box, data.files.map(function (f) {
                const v = MOD_VERDICT[f.verdict] || ["b-neutral", "Not analysed"];
                return h("button", { class: "recent-item", type: "button", onclick: function () { openStored(f.sha256, f.file_name); } },
                    h("span", { class: "vdot " + v[0], "data-tip": v[1] }),
                    h("span", { class: "recent-name", text: f.file_name || f.sha256.slice(0, 16) }),
                    h("span", { class: "recent-src", "data-tip": f.source === "scan" ? "Uploaded by a check" : "Uploaded in the panel" },
                        icon(f.source === "scan" ? "shield" : "upload")));
            }));
            if (!data.files.length) box.replaceChildren(h("p", { class: "empty", text: "No jars scanned yet." }));
        } catch (e) { box.replaceChildren(h("p", { class: "empty", text: e.message })); }
    }

    async function openStored(sha, name) {
        const have = S.mods.cards.find(function (c) { return c.data && c.data.sha256 === sha; });
        if (have) {
            const el = document.getElementById("mod-" + have.id);
            if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
            return;
        }
        const c = { id: ++S.mods.seq, name: name || sha.slice(0, 16), size: 0, state: "uploading", tab: null };
        S.mods.cards.unshift(c); drawCards();
        try { c.data = await api("GET", "/api/panel/modscan/" + sha); c.state = "done"; }
        catch (e) { c.state = "error"; c.error = e.message; }
        drawCards();
    }

    function lookupChip(cls, ico, text, tip, href) {
        const inner = [icon(ico), h("span", { text: text })];
        return href ? h("a", { class: "lookup " + cls, href: href, target: "_blank", rel: "noopener noreferrer", "data-tip": tip }, inner)
            : h("span", { class: "lookup " + cls, "data-tip": tip }, inner);
    }

    function lookupRow(d) {
        const L = d.lookups || {}, out = [];
        if (L.override) out.push(lookupChip(L.override.verdict === "cheat" ? "bad" : "ok", "shield", "Marked " + L.override.verdict + " by a moderator",
            L.override.note || "Moderator override by hash"));
        if (L.hashdb === "hack") out.push(lookupChip("bad", "database", "Known cheat", "Hash database: this exact file is a known cheat"));
        else if (L.hashdb === "normal") out.push(lookupChip("ok", "database", "Known clean build", "Hash database: this exact file is a verified build"));
        else out.push(lookupChip("plain", "database", "Not in the hash DB", "The hash database does not know this exact file"));
        const m = L.modrinth || {};
        if (m.status === "found") out.push(lookupChip("ok", "globe", "Modrinth: " + (m.title || "published") + (m.version ? " " + m.version : ""),
            "This exact file is published on Modrinth", m.url));
        else if (m.status === "not_found") out.push(lookupChip("plain", "globe", "Not on Modrinth", "No Modrinth project publishes this exact file"));
        else if (m.status === "error") out.push(lookupChip("warn", "globe", "Modrinth lookup failed", m.error || "Modrinth did not answer"));
        else out.push(lookupChip("plain", "globe", m.status === "disabled" ? "Modrinth lookups off" : "Modrinth not checked", "Modrinth was not asked about this file"));
        const seen = (L.cache && L.cache.seen_count) || 0;
        out.push(lookupChip("plain", "history", seen ? "Seen in " + seen + (seen === 1 ? " check" : " checks") : "Not seen in checks",
            "Checks whose mod scan found this exact file"));
        if (d.cached) out.push(lookupChip("plain", "cpu", "Analysis reused", "Analysed before with the same rules, not recomputed"));
        return h("div", { class: "lookups" }, out);
    }

    function metaGrid(d) {
        const m = d.meta || {};
        const rows = [["Name", m.name], ["Mod id", m.mod_id], ["Version", m.version], ["Loader", m.loader],
            ["Authors", (m.authors || []).join(", ")], ["Entry point", m.main_class], ["Metadata", (m.sources || []).join(", ")]];
        const kv = h("dl", { class: "kv meta-kv" });
        rows.forEach(function (r) {
            if (!r[1]) return;
            kv.appendChild(h("dt", { text: r[0] })); kv.appendChild(h("dd", { text: String(r[1]) }));
        });
        return kv.childNodes.length ? kv : h("p", { class: "meta-none", text: "No mod metadata in this jar." });
    }

    function modDetails(d) {
        const st = d.stats || {};
        const stats = h("div", { class: "stats" }, [["Entries", st.entries], ["Classes", st.classes_parsed], ["Nested jars", st.nested],
            ["Native libraries", st.natives], ["Size", human(d.size)],
            ["Analysis", st.elapsed_ms !== undefined ? (st.elapsed_ms / 1000).toFixed(1) + " s" : undefined]]
            .filter(function (kv) { return kv[1] !== undefined && kv[1] !== null; })
            .map(function (kv) { return h("div", { class: "stat" }, h("div", { class: "v", text: String(kv[1]) }), h("div", { class: "l", text: kv[0] })); }));
        const hashes = { title: "Hashes", columns: ["Algorithm", "Value"], rows: [["SHA-256", d.sha256], ["SHA-512", d.sha512], ["SHA-1", d.sha1], ["MD5", d.md5]] };
        const tables = (d.tables || []).slice().sort(function (a, b) { return MOD_TABLE_ORDER.indexOf(a.title) - MOD_TABLE_ORDER.indexOf(b.title); });
        return h("div", null, stats,
            tables.map(function (t) { return tableEl(t, "mod:" + d.sha256 + ":" + t.title); }),
            tableEl(hashes, "mod:" + d.sha256 + ":hashes"));
    }

    function modSwitcher(c) {
        const d = c.data;
        const count = { detect: 0, warning: 0, info: 0 };
        d.findings.forEach(function (f) { count[f.severity] += 1; });
        if (!c.tab) c.tab = count.detect ? "detect" : count.warning ? "warning" : count.info ? "info" : "details";
        const body = h("div");
        const tabs = h("div", { class: "seg" });
        function show(tab) {
            c.tab = tab;
            tabs.querySelectorAll("button").forEach(function (b) { b.classList.toggle("on", b.dataset.tab === tab); });
            if (tab === "details") { body.replaceChildren(modDetails(d)); return; }
            const list = byActivity(d.findings.filter(function (f) { return f.severity === tab; }));
            body.replaceChildren(list.length ? h("div", { class: "findings" }, list.map(findingEl))
                : h("p", { class: "empty", text: tab === "detect" ? "No detections." : tab === "warning" ? "No warnings." : "Nothing here." }));
        }
        TABS.forEach(function (t) {
            tabs.appendChild(h("button", { class: "seg-btn", type: "button", "data-tab": t[0], onclick: function () { show(t[0]); } },
                t[1], t[0] !== "details" ? h("span", { class: "circle " + t[0], text: count[t[0]] }) : null));
        });
        show(c.tab);
        return h("div", { class: "mod-switch" }, tabs, body);
    }

    function modCard(c) {
        const remove = iconBtn("x", "Remove from the list", function () {
            S.mods.cards = S.mods.cards.filter(function (x) { return x !== c; }); drawCards();
        }, "ghost tip-left");
        if (c.state !== "done") {
            const badge = c.state === "uploading" ? h("span", { class: "badge b-accent b-live", text: "Analyzing" }) : h("span", { class: "badge b-red", text: "Failed" });
            return h("div", { class: "card mod-card", id: "mod-" + c.id },
                h("div", { class: "mod-head" },
                    h("div", { class: "mod-title minw0" }, h("span", { class: "mod-ico" }, icon("file")), h("span", { class: "mod-name", text: c.name }), badge),
                    c.state === "error" ? remove : null),
                c.state === "error" ? h("div", { class: "mod-error", text: c.error }) : null);
        }
        const d = c.data;
        const v = MOD_VERDICT[d.verdict] || MOD_VERDICT.clean;
        const copy = iconBtn("copy", "Copy SHA-256", function () { copyWith(copy, d.sha256, "SHA-256"); });
        return h("div", { class: "card mod-card v-" + d.verdict, id: "mod-" + c.id },
            h("div", { class: "mod-head" },
                h("div", { class: "mod-title minw0" },
                    h("span", { class: "mod-ico" }, icon("file")),
                    h("span", { class: "mod-name", text: d.file_name || c.name }),
                    h("span", { class: "badge " + v[0], text: v[1] }),
                    h("span", { class: "badge b-neutral", text: human(d.size) })),
                h("div", { class: "actions" }, copy, remove)),
            lookupRow(d),
            metaGrid(d),
            modSwitcher(c));
    }

    // ------------------------------------------------------------------ boot
    function route() {
        const m = location.hash.match(/^#\/pin\/([0-9A-Za-z]{6})$/);
        S.eta = null; S.etaFilter = null;
        const mods = location.hash === "#/mods";
        const btn = document.getElementById("modsBtn");
        if (btn) btn.classList.toggle("on", mods);
        if (mods) renderMods();
        else if (m) { S.lastHash = ""; S.tab = null; renderDetail(m[1].toUpperCase()); } else renderHome();
    }

    async function boot() {
        try { S.me = await api("GET", "/api/panel/me"); } catch (e) { return; }
        const right = document.getElementById("topRight");
        // through add(): replaceChildren() would print a skipped (null) button as the text "null"
        right.replaceChildren();
        add(right, [
            h("span", { class: "user-chip", "data-tip": (S.me.is_admin ? "Admin " : "Moderator ") + S.me.username }, icon("user"), h("span", { class: "uname", text: S.me.username })),
            h("a", { class: "icon-btn", id: "modsBtn", href: "#/mods", "data-tip": "Mod scanner", "aria-label": "Mod scanner" }, icon("package")),
            S.me.is_admin ? iconBtn("users", "Moderators", usersModal) : null,
            iconBtn("key", "Change password", passwordModal),
            iconBtn("logout", "Sign out", async function () {
                await api("POST", "/api/auth/logout").catch(function () {});
                location.href = "/login";
            }, "tip-left")]);
        window.addEventListener("hashchange", route);
        route();
    }
    boot();
})();
