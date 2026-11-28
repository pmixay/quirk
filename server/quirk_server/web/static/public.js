(function () {
    "use strict";
    const form = document.getElementById("pinForm");
    const input = document.getElementById("pin");
    const btn = document.getElementById("verifyBtn");
    const msg = document.getElementById("msg");
    const dl = document.getElementById("download");
    const dlBtn = document.getElementById("downloadBtn");
    let timer = null;

    function setMsg(text, kind) {
        msg.textContent = text || "";
        msg.className = "msg" + (kind ? " " + kind : "");
    }

    input.addEventListener("input", function () {
        const clean = input.value.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 6);
        if (clean !== input.value) input.value = clean;
        if (!dl.classList.contains("hidden")) {
            dl.classList.add("hidden");
            form.classList.remove("hidden");
            clearInterval(timer);
        }
        setMsg("");
    });

    form.addEventListener("submit", async function (e) {
        e.preventDefault();
        const pin = input.value.trim().toUpperCase();
        if (!/^[0-9A-Z]{6}$/.test(pin)) {
            setMsg("A PIN is 6 characters: digits and capital letters.", "error");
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
            dlBtn.href = "/download/" + encodeURIComponent(data.pin);
            dlBtn.setAttribute("download", data.filename);
            dlBtn.textContent = "Download " + data.filename;
            form.classList.add("hidden");
            dl.classList.remove("hidden");
            let left = data.expires_in;
            const tick = function () {
                const m = Math.floor(left / 60), s = left % 60;
                setMsg(left > 0 ? "PIN valid — expires in " + m + ":" + String(s).padStart(2, "0") : "PIN expired.", left > 0 ? "ok" : "error");
                if (left <= 0) { clearInterval(timer); dl.classList.add("hidden"); form.classList.remove("hidden"); }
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
