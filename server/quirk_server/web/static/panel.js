(function () {
    "use strict";

    const app = document.getElementById("app");
    const S = { me: null, timer: null, openKeys: new Set(), closedKeys: new Set(), lastHash: "" };

    // ------------------------------------------------------------------ utils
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
        setTimeout(function () { t.remove(); }, 2600);
    }
    function copy(text) {
        navigator.clipboard.writeText(text).then(function () { toast("Copied " + text); }, function () { toast("Copy failed"); });
    }
    function fmt(ts) {
        if (!ts) return "—";
        const d = new Date(ts * 1000);
        return d.toLocaleString(undefined, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
    }
    function ago(ts, now) {
        if (!ts) return "";
        let d = (now || Date.now() / 1000) - ts;
        const future = d < 0; d = Math.abs(d);
        const s = d < 60 ? Math.round(d) + "s" : d < 3600 ? Math.round(d / 60) + "m" : d < 172800 ? Math.round(d / 3600) + "h" : Math.round(d / 86400) + "d";
        return future ? "in " + s : s + " ago";
    }
    function stopTimer() { if (S.timer) { clearTimeout(S.timer); S.timer = null; } }

    const STATUS_CLASS = {
        created: "b-gray", downloaded: "b-blue", in_progress: "b-blue b-live", finished: "b-green",
        lost: "b-amber", failed: "b-red", expired: "b-gray", revoked: "b-gray",
    };
    const VERDICT_CLASS = { cheater: "b-red", suspicious: "b-amber", clean: "b-green" };
    const LIVE = ["downloaded", "in_progress", "lost"];

    function statusBadge(p) { return h("span", { class: "badge " + (STATUS_CLASS[p.status] || "b-gray"), text: p.status_label }); }
    function verdictBadge(p) {
        if (!p.verdict) return h("span", { class: "dim", text: "—" });
        return h("span", { class: "badge " + (VERDICT_CLASS[p.verdict] || "b-gray"), title: "Score " + p.score, text: p.verdict_label });
    }

    // ------------------------------------------------------------ findings
    const ICON = { info: "i", warning: "!", detect: "✕" };
    const TIP = { info: "Information", warning: "Suspicious — needs attention", detect: "Detection" };
    function findingEl(f) {
        const icon = h("span", { class: "ico tip", "data-tip": TIP[f.severity], text: ICON[f.severity] || "i" });
        return h("div", { class: "finding " + f.severity },
            icon,
            h("div", { class: "minw0" },
                h("div", { class: "name" }, f.title, f.source ? h("span", { class: "src", text: f.source }) : null),
                f.detail ? h("div", { class: "why", text: f.detail }) : null));
    }

    function keyed(details, key, defaultOpen) {
        details.dataset.key = key;
        const open = S.openKeys.has(key) || (defaultOpen && !S.closedKeys.has(key));
        if (open) details.open = true;
        details.addEventListener("toggle", function () {
            if (details.open) { S.openKeys.add(key); S.closedKeys.delete(key); }
            else { S.openKeys.delete(key); S.closedKeys.add(key); }
        });
        return details;
    }

    function tableEl(t, key) {
        const head = h("tr", null, t.columns.map(function (c) { return h("th", { text: c }); }));
        const rows = t.rows.map(function (r) { return h("tr", null, r.map(function (c) { return h("td", { text: c === null || c === undefined ? "" : String(c) }); })); });
        const label = t.title + " (" + (t.total || t.rows.length) + (t.total ? ", showing " + t.rows.length : "") + ")";
        return keyed(h("details", { class: "tbl" },
            h("summary", { text: label }),
            t.note ? h("div", { class: "small dim", text: t.note }) : null,
            h("div", { class: "table-wrap" }, h("table", null, h("thead", null, head), h("tbody", null, rows)))), key, t.open);
    }

    // ---------------------------------------------------------------- home
    async function renderHome() {
        stopTimer();
        S.lastHash = "";
        const note = h("input", { class: "w-full", placeholder: "Player name / note (optional)", maxlength: "200" });
        const result = h("div");
        const createBtn = h("button", { class: "btn btn-primary w-full", text: "Create PIN" });
        createBtn.addEventListener("click", async function () {
            createBtn.disabled = true;
            try {
                const r = await api("POST", "/api/panel/pins", { note: note.value });
                note.value = "";
                result.replaceChildren(h("div", { class: "new-pin" },
                    h("div", { class: "small muted", text: "New PIN — give it to the player" }),
                    h("div", { class: "pin", text: r.pin }),
                    h("div", { class: "row" },
                        h("button", { class: "btn btn-sm", text: "Copy PIN", onclick: function () { copy(r.pin); } }),
                        h("button", { class: "btn btn-sm", text: "Copy message", onclick: function () { copy("Open " + S.me.public_url + " and enter PIN " + r.pin); } }),
                        h("a", { class: "btn btn-sm", href: "#/pin/" + r.pin, text: "Open" })),
                    h("div", { class: "small dim", text: "Expires " + fmt(r.expires_at) })));
                loadList();
            } catch (e) { toast(e.message); }
            createBtn.disabled = false;
        });

        const filter = h("select", null,
            h("option", { value: "", text: "All statuses" }),
            ["created", "downloaded", "in_progress", "finished", "lost", "failed", "expired", "revoked"].map(function (s) {
                return h("option", { value: s, text: s.replace("_", " ") });
            }));
        const search = h("input", { class: "grow", placeholder: "Search PIN, note, host, user" });
        const tbody = h("tbody");
        S.listEls = { filter: filter, search: search, tbody: tbody };
        filter.addEventListener("change", loadList);
        let st = null;
        search.addEventListener("input", function () { clearTimeout(st); st = setTimeout(loadList, 250); });

        app.replaceChildren(h("div", { class: "grid-2" },
            h("div", null,
                h("div", { class: "card" },
                    h("h2", { text: "New check" }),
                    h("p", { class: "small muted", text: "Create a PIN and give it to the player. They enter it on " + S.me.public_url +
                        " to download the scanner. A PIN is valid " + S.me.pin_ttl_minutes + " minutes, +" + S.me.scan_extension_minutes + " minutes once the scan starts." }),
                    h("div", { class: "field" }, h("label", { text: "Note" }), note),
                    createBtn, result),
                h("div", { class: "card small muted" }, h("div", null, "Agent binary: ", h("span", { class: "mono", text: S.me.agent })))),
            h("div", { class: "card" },
                h("div", { class: "card-head" }, h("h2", { text: "Checks" }), h("div", { class: "row grow" }, search, filter)),
                h("div", { class: "table-wrap" }, h("table", null,
                    h("thead", null, h("tr", null, ["PIN", "Note", "Status", "Verdict", "Player", "Created", ""].map(function (c) { return h("th", { text: c }); }))),
                    tbody)))));
        await loadList();
    }

    async function loadList() {
        if (!S.listEls) return;
        stopTimer();
        const q = new URLSearchParams({ status: S.listEls.filter.value, q: S.listEls.search.value });
        try {
            const data = await api("GET", "/api/panel/pins?" + q.toString());
            S.listEls.tbody.replaceChildren.apply(S.listEls.tbody, data.pins.map(function (p) {
                const live = p.status === "in_progress" || p.status === "lost";
                const extra = live ? h("span", null, h("span", { class: "mini-bar" }, (function () { const i = h("i"); i.style.width = p.progress_pct + "%"; return i; })()), " ", h("span", { class: "small dim", text: p.progress_pct + "%" }))
                    : (p.status === "created" || p.status === "downloaded") ? h("span", { class: "small dim", text: "expires " + ago(p.expires_at, data.now) }) : null;
                return h("tr", { class: "click", onclick: function () { location.hash = "#/pin/" + p.pin; } },
                    h("td", { class: "pin-cell", text: p.pin }),
                    h("td", { text: p.note || "" }),
                    h("td", null, statusBadge(p)),
                    h("td", null, verdictBadge(p)),
                    h("td", { class: "small", text: p.username ? p.username + "@" + (p.hostname || "") : "" }),
                    h("td", { class: "small dim nowrap", text: ago(p.created_at, data.now) + (p.created_by ? " · " + p.created_by : "") }),
                    h("td", { class: "nowrap" }, extra));
            }));
            if (!data.pins.length) S.listEls.tbody.replaceChildren(h("tr", null, h("td", { colspan: "7", class: "dim", text: "No checks yet." })));
        } catch (e) { toast(e.message); }
        if (location.hash === "" || location.hash === "#/") S.timer = setTimeout(loadList, 4000);
    }

    // -------------------------------------------------------------- detail
    async function renderDetail(pin) {
        stopTimer();
        S.listEls = null;
        let d;
        try { d = await api("GET", "/api/panel/pins/" + encodeURIComponent(pin)); }
        catch (e) { app.replaceChildren(h("div", { class: "card" }, h("p", { text: e.message }), h("a", { href: "#/", text: "← Back" }))); return; }
        const hash = JSON.stringify(d, function (k, v) { return (k === "now" || k === "last_seen_at") ? undefined : v; });
        const live = LIVE.indexOf(d.status) >= 0 || d.stages.some(function (s) { return s.state === "analyzing"; });
        if (hash !== S.lastHash) {
            S.lastHash = hash;
            const y = window.scrollY;
            app.replaceChildren(detailView(d));
            window.scrollTo(0, y);
        } else {
            const lc = document.getElementById("lastContact");
            if (lc && d.last_seen_at) lc.textContent = "last contact " + ago(d.last_seen_at, d.now);
        }
        if (live && location.hash === "#/pin/" + pin) S.timer = setTimeout(function () { renderDetail(pin); }, 2500);
    }

    function detailView(d) {
        const actions = h("div", { class: "row" },
            h("button", { class: "btn btn-sm", text: "Copy PIN", onclick: function () { copy(d.pin); } }),
            h("a", { class: "btn btn-sm", href: "/api/panel/pins/" + d.pin + "/export", text: "Export JSON" }),
            d.stages.some(function (s) { return s.report; }) ? h("button", { class: "btn btn-sm", text: "Re-analyze", onclick: async function () {
                try { const r = await api("POST", "/api/panel/pins/" + d.pin + "/reanalyze"); toast("Queued " + r.queued + " stage(s)"); S.lastHash = ""; setTimeout(function () { renderDetail(d.pin); }, 800); } catch (e) { toast(e.message); }
            } }) : null,
            ["created", "downloaded", "in_progress", "lost"].indexOf(d.status) >= 0 ? h("button", { class: "btn btn-sm btn-danger", text: "Revoke", onclick: async function () {
                if (!confirm("Revoke PIN " + d.pin + "? A running scan will be stopped.")) return;
                try { await api("POST", "/api/panel/pins/" + d.pin + "/revoke"); S.lastHash = ""; renderDetail(d.pin); } catch (e) { toast(e.message); }
            } }) : null,
            ["in_progress", "lost"].indexOf(d.status) < 0 ? h("button", { class: "btn btn-sm btn-danger", text: "Delete", onclick: async function () {
                if (!confirm("Delete PIN " + d.pin + " and all its results?")) return;
                try { await api("DELETE", "/api/panel/pins/" + d.pin); location.hash = "#/"; } catch (e) { toast(e.message); }
            } }) : null);

        const head = h("div", { class: "card" },
            h("div", { class: "detail-head" },
                h("div", { class: "minw0" },
                    h("a", { href: "#/", class: "small", text: "← All checks" }),
                    h("div", { class: "row" }, h("span", { class: "detail-pin", text: d.pin }), statusBadge(d), verdictBadge(d),
                        d.verdict ? h("span", { class: "small dim", text: "score " + d.score }) : null),
                    d.note ? h("div", { class: "muted", text: d.note }) : null),
                actions));

        let progress = null;
        const deadline = d.expires_at ? " · time left " + ago(d.expires_at, d.now).replace("in ", "") : "";
        if (d.status === "in_progress" || d.status === "lost") {
            const bar = h("i"); bar.style.width = d.progress_pct + "%";
            progress = h("div", { class: "card" },
                h("div", { class: "card-head" }, h("h3", { text: d.status === "lost" ? "Connection lost — showing partial results" : "Scan in progress" }),
                    h("span", { class: "small dim", id: "lastContact", text: (d.last_seen_at ? "last contact " + ago(d.last_seen_at, d.now) : "") + deadline })),
                h("div", { class: "bar" }, bar),
                h("div", { class: "small muted", text: d.progress_pct + "% — " + (d.progress_msg || "") }));
        } else if (d.status === "created" || d.status === "downloaded") {
            progress = h("div", { class: "card muted" }, d.status === "created" ? "Waiting for the player to enter the PIN and download the scanner. " : "The scanner was downloaded; waiting for it to connect. ",
                "PIN expires " + ago(d.expires_at, d.now) + ".");
        }

        const kv = h("dl", { class: "kv" });
        [["Player", d.username ? d.username + "@" + (d.hostname || "") : "—"], ["IP", d.client_ip || "—"], ["Machine GUID", d.machine_guid || "—"],
         ["Agent", d.agent_version || "—"], ["Binary check", d.challenge || "—"], ["Created", fmt(d.created_at) + (d.created_by ? " by " + d.created_by : "")],
         ["Downloaded", fmt(d.downloaded_at)], ["Started", fmt(d.activated_at)], ["Finished", fmt(d.finished_at)]].forEach(function (p) {
            kv.appendChild(h("dt", { text: p[0] })); kv.appendChild(h("dd", { text: p[1] }));
        });
        const overview = h("div", { class: "card" }, h("h3", { text: "Overview" }), kv);

        return h("div", { class: "stack" }, head, progress, h("div", { class: "detail-grid" },
            h("div", { class: "stack" }, overview, timelineView(d)),
            findingsSwitcher(d)));
    }

    // All findings of the scan (every stage + agent integrity), by level.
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
                : h("p", { class: "empty", text: tab === "detect" ? "No detections." : tab === "warning" ? "No warnings." : "Nothing to show." }));
        }
        TABS.forEach(function (t) {
            const b = h("button", { class: "seg-btn " + t[0], "data-tab": t[0], onclick: function () { show(t[0]); } },
                t[1], t[0] !== "details" ? h("span", { class: "n", text: count[t[0]] }) : null);
            tabs.appendChild(b);
        });
        show(S.tab);
        return h("div", { class: "card minw0" }, tabs, body);
    }

    const STATE_BADGE = { pending: ["b-gray", "pending"], running: ["b-blue b-live", "running"], analyzing: ["b-blue", "analyzing"], done: null, error: ["b-red", "error"] };

    // Raw context per check: summary cards and tables, no findings/counters.
    function detailsView(d) {
        return h("div", null, d.stages.map(function (s) {
            const rep = s.report;
            const body = h("div", { class: "body" });
            if (!rep) {
                body.appendChild(h("p", { class: "small muted", text: s.state === "pending" ? "Not run yet." : s.state === "running" ? "Running on the player's PC…" : "Analyzing…" }));
            } else {
                if (rep.error) body.appendChild(h("p", { class: "small", text: rep.error }));
                if (rep.summary && rep.summary.length) body.appendChild(h("div", { class: "stats" }, rep.summary.map(function (kv) {
                    return h("div", { class: "stat" }, h("div", { class: "v", text: String(kv[1]) }), h("div", { class: "l", text: kv[0] }));
                })));
                (rep.tables || []).forEach(function (t) { body.appendChild(tableEl(t, s.kind + ":t:" + t.title)); });
                if (!rep.error && !(rep.summary || []).length && !(rep.tables || []).length) body.appendChild(h("p", { class: "small muted", text: "No data." }));
            }
            const st = STATE_BADGE[s.state];
            const det = h("details", { class: "stage" },
                h("summary", null, h("span", { class: "title", text: s.title }), h("span", { class: "spacer" }),
                    st ? h("span", { class: "badge " + st[0], text: st[1] }) : null,
                    s.elapsed_ms ? h("span", { class: "small dim", text: (s.elapsed_ms / 1000).toFixed(1) + "s" }) : null),
                body);
            return keyed(det, "stage:" + s.kind, false);
        }));
    }

    // Compact timeline: one time label per minute, consecutive identical
    // messages collapsed.
    function timelineView(d) {
        const list = h("div", { class: "timeline" });
        let lastMinute = "", last = null;
        d.events.forEach(function (e) {
            const minute = new Date(e.ts * 1000).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
            const text = e.message.replace(/^Task (\w+) failed on the agent: /, "$1 failed: ");
            if (last && last.text === text) { last.n += 1; last.count.textContent = " ×" + last.n; return; }
            if (minute !== lastMinute) { list.appendChild(h("div", { class: "tl-time", text: minute })); lastMinute = minute; }
            const count = h("span", { class: "dim" });
            list.appendChild(h("div", { class: "tl-ev " + (e.level === "error" ? "error" : "") }, text, count));
            last = { text: text, n: 1, count: count };
        });
        return keyed(h("details", { class: "card tl-card" }, h("summary", null, h("span", { class: "title", text: "Timeline" }), h("span", { class: "small dim", text: " " + d.events.length + " events" })),
            d.events.length ? list : h("p", { class: "small muted", text: "No events yet." })), "timeline", true);
    }

    // -------------------------------------------------------------- modals
    function modal(title, content) {
        const bg = h("div", { class: "modal-bg" });
        const close = function () { bg.remove(); };
        bg.addEventListener("click", function (e) { if (e.target === bg) close(); });
        bg.appendChild(h("div", { class: "card modal" }, h("div", { class: "card-head" }, h("h2", { text: title }), h("button", { class: "btn btn-ghost btn-sm", text: "✕", onclick: close })), content));
        document.body.appendChild(bg);
        return close;
    }

    async function usersModal() {
        const list = h("tbody");
        async function load() {
            const data = await api("GET", "/api/panel/users");
            list.replaceChildren.apply(list, data.users.map(function (u) {
                return h("tr", null, h("td", { text: u.username }), h("td", { text: u.is_admin ? "admin" : "moderator" }),
                    h("td", null, u.username === S.me.username ? null : h("button", { class: "btn btn-sm btn-danger", text: "Remove", onclick: async function () {
                        if (!confirm("Remove " + u.username + "?")) return;
                        try { await api("DELETE", "/api/panel/users/" + u.id); load(); } catch (e) { toast(e.message); }
                    } })));
            }));
        }
        const name = h("input", { placeholder: "username" }), pw = h("input", { type: "password", placeholder: "password (10+ chars)" });
        const adm = h("input", { type: "checkbox" });
        modal("Moderators", h("div", null,
            h("table", null, list),
            h("h3", { class: "small", text: "Add account" }),
            h("div", { class: "row" }, name, pw, h("label", null, adm, " admin"),
                h("button", { class: "btn btn-sm btn-primary", text: "Add", onclick: async function () {
                    try { await api("POST", "/api/panel/users", { username: name.value, password: pw.value, is_admin: adm.checked }); name.value = ""; pw.value = ""; load(); } catch (e) { toast(e.message); }
                } }))));
        load();
    }

    function passwordModal() {
        const cur = h("input", { type: "password", class: "w-full", autocomplete: "current-password" });
        const nw = h("input", { type: "password", class: "w-full", autocomplete: "new-password" });
        const close = modal("Change password", h("div", null,
            h("div", { class: "field" }, h("label", { text: "Current password" }), cur),
            h("div", { class: "field" }, h("label", { text: "New password (10+ characters)" }), nw),
            h("button", { class: "btn btn-primary", text: "Change", onclick: async function () {
                try { await api("POST", "/api/panel/password", { current: cur.value, new: nw.value }); close(); toast("Password changed — sign in again"); setTimeout(function () { location.href = "/login"; }, 1200); }
                catch (e) { toast(e.message); }
            } })));
    }

    // -------------------------------------------------------------- boot
    function route() {
        const m = location.hash.match(/^#\/pin\/([0-9A-Za-z]{6})$/);
        if (m) { S.lastHash = ""; S.tab = null; renderDetail(m[1].toUpperCase()); } else renderHome();
    }

    async function boot() {
        try { S.me = await api("GET", "/api/panel/me"); } catch (e) { return; }
        document.getElementById("who").textContent = S.me.username + (S.me.is_admin ? " (admin)" : "");
        if (S.me.is_admin) {
            const ub = document.getElementById("usersBtn");
            ub.classList.remove("hidden");
            ub.addEventListener("click", usersModal);
        }
        document.getElementById("pwBtn").addEventListener("click", passwordModal);
        document.getElementById("logoutBtn").addEventListener("click", async function () {
            await api("POST", "/api/auth/logout").catch(function () {});
            location.href = "/login";
        });
        window.addEventListener("hashchange", route);
        route();
    }
    boot();
})();
