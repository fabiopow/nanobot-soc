async function loadHealthcheck() {
    try {
        const res = await fetch("/api/healthcheck");
        const data = await res.json();

        const container = document.getElementById("hc-container");
        container.innerHTML = "";

        for (const [key, val] of Object.entries(data)) {
            if (key === "timestamp") continue;

            const status = val.status;
            const detail = typeof val.detail === "object" ? JSON.stringify(val.detail) : val.detail;

            const card = document.createElement("div");
            card.className = `hc-card hc-${status.toLowerCase()}`;
            card.innerHTML = `
                <h3>${key.toUpperCase()}</h3>
                <p><b>Status:</b> ${status}</p>
                <p><b>Detail:</b> ${detail}</p>
            `;
            container.appendChild(card);
        }
    } catch (err) {
        console.error("Healthcheck error:", err);
    }
}

setInterval(loadHealthcheck, 5000);
loadHealthcheck();
