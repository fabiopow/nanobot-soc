console.log("🚀 [DEBUG] File ja3_alerts_v3.js CARICATO DAL BROWSER!");

async function loadAlerts() {
    const containerId = "alerts-container";
    console.log("🔍 [DEBUG] Cerco il contenitore con ID:", containerId);
    const container = document.getElementById(containerId);

    if (!container) {
        console.error("❌ [DEBUG] ERRORE: Contenitore '" + containerId + "' NON TROVATO nell'HTML!");
        alert("ERRORE: Il contenitore '" + containerId + "' non esiste nella pagina HTML.");
        return;
    }

    container.innerHTML = "<p class='loading'>🔄 Caricamento allarmi in corso...</p>";

    try {
        console.log("🚀 [DEBUG] Inizio fetch /api/ja3/alerts");
        const res = await fetch("/api/ja3/alerts");
        console.log("✅ [DEBUG] Fetch completato, status HTTP:", res.status);

        if (!res.ok) {
            throw new Error("Errore HTTP: " + res.status);
        }

        const data = await res.json();
        console.log("📦 [DEBUG] Dati ricevuti:", data);

        if (!data.alerts || data.alerts.length === 0) {
            container.innerHTML = "<p>✅ Nessun allarme attivo al momento.</p>";
            return;
        }

        container.innerHTML = ""; // Pulisce il messaggio di caricamento

        data.alerts.forEach(a => {
            const tags = a.ja3_tags && a.ja3_tags.length > 0 ? a.ja3_tags.join(', ') : 'Nessun tag';
            const mitre = a.mitre_techniques && a.mitre_techniques.length > 0 ? a.mitre_techniques.join(', ') : 'N/A';

            const card = document.createElement("div");
            card.className = "alert-card"; // Classe base, lo stile lo gestisce il CSS

            // === BLOCCO BASE ===
            card.innerHTML = `
                <div class="alert-header">
                    <h3>${a.ja3_description || 'Unknown Threat'}</h3>
                    <span class="badge">${a.ja3_threat_level || 'UNKNOWN'}</span>
                </div>
                <div class="alert-body">
                    <p><b>Source:</b> ${a.source ? a.source.ip : 'N/A'}:${a.source ? a.source.port : 'N/A'}</p>
                    <p><b>Destination:</b> ${a.destination ? a.destination.ip : 'N/A'}:${a.destination ? a.destination.port : 'N/A'}</p>
                    <p><b>JA3:</b> <code>${a.ja3 || 'N/A'}</code></p>
                    <p><b>SNI:</b> ${a.tls ? a.tls.sni : 'N/A'}</p>
                    <p><b>Tags:</b> ${tags}</p>
                    <p><b>MITRE ATT&CK:</b> <span class="badge-mitre">${mitre}</span></p>
                    <p><b>Timestamp:</b> ${a['@timestamp'] || 'N/A'}</p>
                </div>
            `;

            // === BLOCCO PERSONA ENGINE ===
            let personaHTML = "";

            if (a.persona_process) {
                personaHTML += `<p><b>Persona Process:</b> ${a.persona_process}</p>`;
            }

            if (a.persona_status) {
                personaHTML += `<p><b>Persona Status:</b> ${a.persona_status}</p>`;
            }

            if (a.persona_risk_score !== undefined) {
                personaHTML += `<p><b>Risk Score:</b> ${a.persona_risk_score}</p>`;
            }

            if (a.persona_dns_ratio !== undefined) {
                personaHTML += `<p><b>DNS Ratio:</b> ${a.persona_dns_ratio}</p>`;
            }

            if (a.persona_behavior_tags && a.persona_behavior_tags.length > 0) {
                personaHTML += `<p><b>Behavior Tags:</b> ${a.persona_behavior_tags.join(", ")}</p>`;
            }

            if (personaHTML !== "") {
                card.innerHTML += `
                    <div class="alert-persona">
                        <h4>Persona Engine</h4>
                        ${personaHTML}
                    </div>
                `;
            }

            container.appendChild(card);
        });

        console.log("✅ [DEBUG] Rendering completato con successo!");

    } catch (err) {
        console.error("❌ [DEBUG] ERRORE FATALE nel caricamento:", err);
        container.innerHTML = `<p class="error" style="color:red;">❌ Errore nel caricamento: ${err.message}</p>`;
        alert("ERRORE JS: " + err.message);
    }
}

// Esegui al caricamento
document.addEventListener("DOMContentLoaded", function() {
    console.log("🟢 [DEBUG] DOMContentLoaded, avvio loadAlerts()");
    loadAlerts();
});

// Aggiorna ogni 15 secondi
setInterval(loadAlerts, 15000);
