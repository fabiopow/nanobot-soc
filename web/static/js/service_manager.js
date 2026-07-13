async function loadServices() {
    const services = ["nanobot", "dashboard", "soc", "xdr", "webhook"];
    const container = document.getElementById("svc-grid");
    
    // Mostra loading solo la prima volta
    if (container.children.length === 0) {
        container.innerHTML = "<p>Caricamento servizi...</p>";
    }

    for (const svc of services) {
        try {
            const res = await fetch(`/api/services/status/${svc}`);
            const data = await res.json();

            // Rimuovi card vecchia se esiste
            const oldCard = document.getElementById(`svc-card-${svc}`);
            if (oldCard) oldCard.remove();

            const card = document.createElement("div");
            card.id = `svc-card-${svc}`;
            card.className = `svc-card svc-${data.status.toLowerCase()}`;
            card.innerHTML = `
                <h3>${svc.toUpperCase()}</h3>
                <p><b>Status:</b> ${data.status}</p>
                <p><b>Detail:</b> ${data.detail}</p>
                <button onclick="restartService('${svc}', this)">🔄 Restart</button>
            `;
            container.appendChild(card);
        } catch (err) {
            console.error(`Errore caricamento ${svc}:`, err);
        }
    }
}

async function restartService(name, btnElement) {
    const originalText = btnElement.innerText;
    btnElement.innerText = "⏳ Riavvio...";
    btnElement.disabled = true;

    try {
        await fetch(`/api/services/restart/${name}`, { method: "POST" });
        btnElement.innerText = "✅ Riavviato";
        setTimeout(() => {
            btnElement.innerText = originalText;
            btnElement.disabled = false;
            loadServices(); // Ricarica lo stato
        }, 2000);
    } catch (err) {
        btnElement.innerText = "❌ Errore";
        btnElement.disabled = false;
        console.error("Errore restart:", err);
    }
}

// Caricamento iniziale e refresh ogni 10 secondi
loadServices();
setInterval(loadServices, 10000);
