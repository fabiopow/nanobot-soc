async function loadAlerts() {
    const container = document.getElementById("alerts-container");
    
    if (!container) {
        console.error("Container alerts-container non trovato");
        return;
    }
    
    container.innerHTML = "<p class='loading'>Caricamento allarmi...</p>";
    
    try {
        console.log("🚀 [DEBUG] Inizio fetch /api/ja3/alerts");
        const res = await fetch("/api/ja3/alerts");
        console.log("✅ [DEBUG] Fetch completato, status:", res.status);
        const data = await res.json();
        
        if (!data.alerts || data.alerts.length === 0) {
            container.innerHTML = "<p>Nessun allarme attivo.</p>";
            return;
        }
        
        container.innerHTML = "";
        
        data.alerts.forEach(a => {
            const tags = a.ja3_tags && a.ja3_tags.length > 0 ? a.ja3_tags.join(', ') : 'Nessun tag';
            const mitre = a.mitre_techniques && a.mitre_techniques.length > 0 ? a.mitre_techniques.join(', ') : 'N/A';
            
            const card = document.createElement("div");
            card.className = `alert-card alert-${a.ja3_threat_level ? a.ja3_threat_level.toLowerCase() : 'unknown'}`;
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
            container.appendChild(card);
        });
        
    } catch (err) {
        console.error("❌ [DEBUG] ERRORE FATALE:", err);
        console.error("Errore caricamento allarmi:", err);
        container.innerHTML = `<p class="error">❌ Errore nel caricamento degli allarmi: ${err.message}</p>`;
    }
}

loadAlerts();
setInterval(loadAlerts, 10000);
