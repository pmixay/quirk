(function () {
    "use strict";
    const form = document.getElementById("winForm");
    const input = document.getElementById("pin");
    const btn = document.getElementById("goBtn");
    const msg = document.getElementById("msg");
    const done = document.getElementById("done");
    const fileName = document.getElementById("fileName");
    const retry = document.getElementById("retryLink");
    const defaultNote = msg.textContent;
    let timer = null;

    function note(text, kind) {
        msg.textContent = text || defaultNote;
        msg.className = "os-note" + (kind ? " " + kind : "");
    }

    function startDownload(url, name) {
        const a = document.createElement("a");
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
    }

    input.addEventListener("input", function () {
        const clean = input.value.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 6);
        if (clean !== input.value) input.value = clean;
        if (!timer) note("");
    });

    form.addEventListener("submit", async function (e) {
        e.preventDefault();
        const pin = input.value.trim().toUpperCase();
        if (!/^[0-9A-Z]{6}$/.test(pin)) {
            note("The code has 6 characters: digits and capital letters.", "error");
            input.focus();
            return;
        }
        btn.disabled = true;
        note("Checking your code…");
        try {
            const r = await fetch("/api/public/verify", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ pin: pin }),
            });
            const data = await r.json().catch(function () { return {}; });
            if (!r.ok) {
                clearInterval(timer); timer = null;
                note(data.detail || "Something went wrong. Try again.", "error");
                return;
            }
            const url = "/api/download/" + encodeURIComponent(data.pin);
            fileName.textContent = data.filename;
            retry.onclick = function (ev) { ev.preventDefault(); startDownload(url, data.filename); };
            startDownload(url, data.filename);
            done.classList.remove("hidden");
            clearInterval(timer);
            let left = data.expires_in;
            const tick = function () {
                const m = Math.floor(left / 60), s = left % 60;
                if (left > 0) note("Code accepted, valid for " + m + ":" + String(s).padStart(2, "0"), "ok");
                else { note("The code has expired. Ask your moderator for a new one.", "error"); done.classList.add("hidden"); clearInterval(timer); timer = null; }
                left -= 1;
            };
            tick();
            timer = setInterval(tick, 1000);
        } catch (err) {
            note("Network error. Try again.", "error");
        } finally {
            btn.disabled = false;
        }
    });

    // A download link from the moderator (/?code=ABC123) fills the code and
    // starts the download; the code is then removed from the address bar so a
    // reload does not download again.
    const fromLink = (new URLSearchParams(location.search).get("code") || "").toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 6);
    if (fromLink) {
        history.replaceState(null, "", location.pathname);
        input.value = fromLink;
        if (fromLink.length === 6) form.requestSubmit();
    }
    input.focus();
})();
