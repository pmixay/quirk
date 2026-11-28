(function () {
    "use strict";
    const form = document.getElementById("winForm");
    const input = document.getElementById("pin");
    const btn = document.getElementById("goBtn");
    const msg = document.getElementById("msg");
    const after = document.getElementById("after");
    const fileName = document.getElementById("fileName");
    const retry = document.getElementById("retryLink");
    let timer = null;

    function setMsg(text, kind) {
        msg.textContent = text || "";
        msg.className = "msg" + (kind ? " " + kind : "");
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
        setMsg("");
    });

    form.addEventListener("submit", async function (e) {
        e.preventDefault();
        const pin = input.value.trim().toUpperCase();
        if (!/^[0-9A-Z]{6}$/.test(pin)) {
            setMsg("The code is 6 characters: digits and capital letters.", "error");
            input.focus();
            return;
        }
        btn.disabled = true;
        setMsg("Checking…");
        try {
            const r = await fetch("/api/public/verify", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ pin: pin }),
            });
            const data = await r.json().catch(function () { return {}; });
            if (!r.ok) {
                setMsg(data.detail || "Something went wrong. Try again.", "error");
                return;
            }
            const url = "/download/" + encodeURIComponent(data.pin);
            fileName.textContent = data.filename;
            retry.onclick = function (ev) { ev.preventDefault(); startDownload(url, data.filename); };
            startDownload(url, data.filename);
            after.classList.remove("hidden");
            clearInterval(timer);
            let left = data.expires_in;
            const tick = function () {
                const m = Math.floor(left / 60), s = left % 60;
                if (left > 0) setMsg("Code accepted — valid for " + m + ":" + String(s).padStart(2, "0"), "ok");
                else { setMsg("The code has expired. Ask your moderator for a new one.", "error"); after.classList.add("hidden"); clearInterval(timer); }
                left -= 1;
            };
            tick();
            timer = setInterval(tick, 1000);
        } catch (err) {
            setMsg("Network error. Try again.", "error");
        } finally {
            btn.disabled = false;
        }
    });

    input.focus();
})();
