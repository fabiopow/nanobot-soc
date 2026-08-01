let currentPage = 1;
const perPage = 20;

async function loadAlerts(page = 1) {
    currentPage = page;
    const containerId = "alerts-container";
    const container = document.getElementById(containerId);

    if (!container) {
        console.error("❌ [DEBUG] Contenitore non trovato!");
        return;
    }

    container.innerHTML = "<p class='loading'>🔄 Caricamento allarmi in corso...</p>";

    try {
        const res = await fetch(`/api/ja3/alerts?page=${currentPage}&per_page=${perPage}`);
        if (!res.ok) throw new Error("Errore HTTP: " + res.status);

        const data = await res.json();

        if (!data.alerts || data.alerts.length === 0) {
            container.innerHTML = "<p>✅ Nessun allarme attivo al momento.</p>";
            return;
        }

        let html = "";
        data.alerts.forEach(a => {
            const tags = a.ja3_tags && a.ja3_tags.length > 0 ? a.ja3_tags.join(', ') : 'Nessun tag';
            const mitre = a.mitre_techniques && a.mitre_techniques.length > 0 ? a.mitre_techniques.join(', ') : 'N/A';

            let personaHTML = "";
            if (a.persona_process) personaHTML += `<p><b>Persona Process:</b> ${a.persona_process}</p>`;
            if (a.persona_status) personaHTML += `<p><b>Persona Status:</b> ${a.persona_status}</p>`;
            if (a.persona_risk_score !== undefined) personaHTML += `<p><b>Risk Score:</b> ${a.persona_risk_score}</p>`;
            if (a.persona_dns_ratio !== undefined) personaHTML += `<p><b>DNS Ratio:</b> ${a.persona_dns_ratio}</p>`;
            if (a.persona_behavior_tags && a.persona_behavior_tags.length > 0) {
                personaHTML += `<p><b>Behavior Tags:</b> ${a.persona_behavior_tags.join(", ")}</p>`;
            }

            html += `
                <div class="alert-card">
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
                    ${personaHTML !== "" ? `<div class="alert-persona"><h4>👤 Persona Engine</h4>${personaHTML}</div>` : ""}
                </div>
            `;
        });

        // Controlli di paginazione
        let paginationHTML = `<div style="display: flex; justify-content: center; align-items: center; gap: 15px; margin-top: 25px; padding: 15px; background: #161b22; border-radius: 8px; border: 1px solid #30363d;">`;
        
        if (data.page > 1) {
            paginationHTML += `<button onclick="loadAlerts(${data.page - 1})" style="padding: 8px 16px; background: #238636; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; transition: background 0.2s;" onmouseover="this.style.background='#2ea043'" onmouseout="this.style.background='#238636'">← Precedente</button>`;
        }
        
        paginationHTML += `<span style="color: #c9d1d9; font-weight: bold;">Pagina ${data.page} di ${data.total_pages} (Totale: ${data.total} alert)</span>`;
        
        if (data.page < data.total_pages) {
            paginationHTML += `<button onclick="loadAlerts(${data.page + 1})" style="padding: 8px 16px; background: #238636; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: bold; transition: background 0.2s;" onmouseover="this.style.background='#2ea043'" onmouseout="this.style.background='#238636'">Successiva →</button>`;
        }
        
        paginationHTML += `</div>`;

        container.innerHTML = html + paginationHTML;

    } catch (err) {
        console.error("❌ [DEBUG] ERRORE FATALE:", err);
        container.innerHTML = `<p class="error" style="color:#f85149;">❌ Errore nel caricamento: ${err.message}</p>`;
    }
}

document.addEventListener("DOMContentLoaded", function() {
    loadAlerts(1);
});

// Auto-refresh ogni 30 secondi sulla pagina corrente (così non ti riporta a pagina 1 se stai leggendo)
setInterval(() => loadAlerts(currentPage), 30000);
