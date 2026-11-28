(function () {
    "use strict";
    const form = document.getElementById("loginForm");
    const msg = document.getElementById("msg");
    form.addEventListener("submit", async function (e) {
        e.preventDefault();
        msg.textContent = "";
        const r = await fetch("/api/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username: document.getElementById("username").value,
                password: document.getElementById("password").value,
                remember: document.getElementById("remember").checked,
            }),
        }).catch(function () { return null; });
        if (!r) { msg.textContent = "Network error."; return; }
        if (r.ok) { location.href = "/panel"; return; }
        const data = await r.json().catch(function () { return {}; });
        msg.textContent = data.detail || "Sign in failed.";
    });
    document.getElementById("username").focus();
})();
