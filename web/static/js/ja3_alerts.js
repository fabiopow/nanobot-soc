async function loadAlerts() {
    const container = document.getElementById("ja3-alerts-container");
    
    try {
        const res = await fetch("/api/ja3/alerts");
        const data = await res.json();
        const alerts = data.alerts || [];

        container.innerHTML = "";

        if (!alerts.length) {
            container.innerHTML = "<p style='color: #2ecc71;'>✅ Nessun allarme JA3 recente. Il sistema è sicuro.</p>";
            return;
        }

        // Mostra gli allarmi più recenti per primi
        alerts.reverse().forEach(a => {
            const card = document.createElement("div");
            card.className = "alert-card ja3-alert";
            
            const src = a.source ? `${a.source.ip}:${a.source.port}` : "N/A";
            const dst = a.destination ? `${a.destination.ip}:${a.destination.port}` : "N/A";
            const tags = a.ja3_tags && a.ja3_tags.length > 0 ? a.ja3_tags.join(", ") : "Nessun tag";

            card.innerHTML = `
                <div class="alert-header">
                    <h3>🚨 ${a.ja3_family || 'Unknown Threat'}</h3>
                    <span class="alert-time">${a['@timestamp'] || a.timestamp}</span>
                </div>
                <div class="alert-body">
                    <p><b>Status:</b> <span class="badge-${(a.ja3_threat_level || 'UNKNOWN').toLowerCase()}">${a.ja3_threat_level || 'UNKNOWN'}</span></p>
                    <p><b>Source:</b> ${src}</p>
                    <p><b>Destination:</b> ${dst}</p>
                    <p><b>JA3 Hash:</b> <code>${a.ja3 || 'N/A'}</code></p>
                    <p><b>SNI:</b> ${a.tls ? a.tls.sni : 'N/A'}</p>
                    <p><b>Tags:</b> ${tags}</p>
                    <p><b>MITRE ATT&CK:</b> <span class="badge-mitre">${mitre}</span></p>
                </div>
            `;
            container.appendChild(card);
        });
    } catch (err) {
        container.innerHTML = `<p style='color: #e74c3c;'>❌ Errore nel caricamento degli allarmi: ${err}</p>`;
    }
}

loadAlerts();
setInterval(loadAlerts, 10000); // Aggiorna ogni 10 secondi
