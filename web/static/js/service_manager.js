let healthMap = {};

async function loadServices() {
    const services = ["nanobot", "dashboard", "soc", "xdr", "webhook"];
    const container = document.getElementById("svc-grid");

    try {
        const hcRes = await fetch('/api/services/global_health');
        healthMap = await hcRes.json();
    } catch (e) { console.error("Errore healthcheck:", e); }

    if (container.children.length === 0 || container.querySelector('.loading')) {
        container.innerHTML = "<p class='loading'>Caricamento servizi...</p>";
    }

    for (const svc of services) {
        try {
            const [statusRes, uptimeRes, usageRes] = await Promise.all([
                fetch(`/api/services/status/${svc}`),
                fetch(`/api/services/uptime/${svc}`),
                fetch(`/api/services/usage/${svc}`)
            ]);

            const status = await statusRes.json();
            const uptime = await uptimeRes.json();
            const usage = await usageRes.json();

            const statusClass = `svc-${status.status.toLowerCase()}`;
            const hcStatus = healthMap[svc] || status.status;

            const oldCard = document.getElementById(`svc-card-${svc}`);
            if (oldCard) oldCard.remove();

            const card = document.createElement("div");
            card.id = `svc-card-${svc}`;
            card.className = `svc-card ${statusClass}`;
            card.innerHTML = `
                <h3>${svc.toUpperCase()} <span class="hc-badge">${hcStatus}</span></h3>
                <p><b>Systemd:</b> ${status.detail}</p>
                <p><b>Uptime:</b> <span style="font-size:0.85em">${uptime.detail.replace('W', 'Sett. ').replace('d', 'g ').replace('h', 'h ').replace('min', 'm ')}</span></p>
                <p><b>CPU:</b> ${usage.cpu}s | <b>RAM:</b> ${usage.mem}</p>
                <div class="svc-actions">
                    <button class="btn-restart" onclick="restartService('${svc}', this)">🔄 Restart</button>
                    <button class="btn-logs" onclick="viewLogs('${svc}')">📜 Logs</button>
                </div>
            `;
            container.appendChild(card);
        } catch (err) {
            console.error(`Errore caricamento ${svc}:`, err);
        }
    }
}

async function restartService(name, btnElement) {
    if (!confirm(`⚠️ Sei sicuro di voler riavviare il servizio '${name}'?`)) return;
    const originalText = btnElement.innerText;
    btnElement.innerText = "⏳ Riavvio...";
    btnElement.disabled = true;
    try {
        await fetch(`/api/services/restart/${name}`, { method: "POST" });
        btnElement.innerText = "✅ Riavviato";
        setTimeout(() => {
            btnElement.innerText = originalText;
            btnElement.disabled = false;
            loadServices();
        }, 2000);
    } catch (err) {
        btnElement.innerText = "❌ Errore";
        btnElement.disabled = false;
    }
}

async function viewLogs(name) {
    const modal = document.getElementById("log-modal");
    const title = document.getElementById("log-modal-title");
    const body = document.getElementById("log-modal-body");
    
    title.innerText = `📜 Log di: ${name.toUpperCase()}`;
    body.textContent = "⏳ Caricamento log in corso...";
    modal.style.display = "flex";

    try {
        const res = await fetch(`/api/services/logs/${name}`);
        const data = await res.json();
        body.textContent = data.detail || "Nessun log disponibile.";
    } catch (err) {
        body.textContent = "❌ Errore di rete nel recupero dei log.";
    }
}

function closeLogModal() {
    document.getElementById("log-modal").style.display = "none";
}

async function restartPipeline(btnElement) {
    if (!confirm("⚠️ Sei sicuro di voler riavviare l'intera pipeline?")) return;
    const originalText = btnElement.innerText;
    btnElement.innerText = "⏳ Riavvio Pipeline in corso...";
    btnElement.disabled = true;
    try {
        const res = await fetch("/api/services/restart_pipeline", { method: "POST" });
        const data = await res.json();
        if (data.status === "OK") {
            btnElement.innerText = "✅ Pipeline Riavviata";
            setTimeout(() => {
                btnElement.innerText = originalText;
                btnElement.disabled = false;
                loadServices();
            }, 3000);
        } else {
            alert("Errore: " + data.detail);
            btnElement.innerText = originalText;
            btnElement.disabled = false;
        }
    } catch (err) {
        alert("Errore di rete.");
        btnElement.innerText = originalText;
        btnElement.disabled = false;
    }
}

window.onclick = function(event) {
    const modal = document.getElementById("log-modal");
    if (event.target == modal) closeLogModal();
}

loadServices();
setInterval(loadServices, 15000);
