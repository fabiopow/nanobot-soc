// ============================================================
// HONEYPORTS FASE 4 - Real-Time SSE + Notifications
// ============================================================

let honeyportsSSE = null;

function initHoneyportsSSE() {
    if (honeyportsSSE) {
        honeyportsSSE.close();
    }

    honeyportsSSE = new EventSource('/api/deception/honeyports/sse');

    honeyportsSSE.onmessage = function(event) {
        try {
            const hit = JSON.parse(event.data);
            console.log('[FASE 4] New hit:', hit);

            // Mostra notifica popup
            showHitNotification(hit);

            // Aggiungi riga alla tabella
            prependHitToTable(hit);

            // Aggiorna contatori
            setTimeout(updateHoneyportCounters, 1000);

        } catch (e) {
            console.error('[FASE 4] SSE parse error:', e);
        }
    };

    honeyportsSSE.onerror = function(error) {
        console.log('[FASE 4] SSE disconnesso, riconnessione in 5s');
        // Reconnect dopo 5 secondi
        setTimeout(initHoneyportsSSE, 5000);
    };
}

function showHitNotification(hit) {
    const notification = document.createElement('div');
    notification.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        background: #161b22;
        border: 2px solid #f85149;
        border-radius: 8px;
        padding: 16px;
        z-index: 10000;
        box-shadow: 0 4px 12px rgba(0,0,0,0.5);
        max-width: 400px;
        animation: slideIn 0.3s ease-out;
    `;

    notification.innerHTML = `
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
            <span style="color: #f85149; font-weight: 600;">🚨 NUOVO HIT HONEYPOT</span>
            <button onclick="this.parentElement.parentElement.remove()" style="background: none; border: none; color: #9ca3af; cursor: pointer; font-size: 1.2em;">×</button>
        </div>
        <div style="color: #e5e7eb; font-size: 0.9em;">
            <div><strong>IP:</strong> <code style="color:#00d4ff;">${hit.source_ip}</code></div>
            <div><strong>Porta:</strong> :${hit.dest_port} (${hit.protocol || 'Unknown'})</div>
            <div><strong>MITRE:</strong> <span data-mitre-technique="${hit.mitre_technique}" onclick="event.stopPropagation();openMitreDrilldown('${hit.mitre_technique}')" style="background:rgba(59,130,246,0.2);padding:2px 6px;border-radius:4px;cursor:pointer;transition:all 0.2s;">${hit.mitre_technique || 'N/A'}</span></div>
            <div style="font-size: 0.8em; color: #6b7280; margin-top: 4px;">${hit.timestamp}</div>
        </div>
    `;

    document.body.appendChild(notification);

    // Auto-remove dopo 10 secondi
    setTimeout(() => {
        if (notification.parentElement) {
            notification.remove();
        }
    }, 10000);
}

function prependHitToTable(hit) {
    const tbody = document.getElementById('honey-hits-tbody');
    if (!tbody) return;

    const ts = hit.timestamp ? hit.timestamp.substring(11, 19) : '';
    const pivot = hit.auto_pivot ? '<span style="color:#f85149;font-weight:bold;">PIVOT</span>' : '-';

    const row = document.createElement('tr');
    row.style.cssText = 'border-bottom: 1px solid #30363d; background: rgba(248, 81, 73, 0.1);';
    row.innerHTML = `
        <td style="padding:6px 8px;font-size:0.85em;">${ts}</td>
        <td style="padding:6px 8px;"><code style="color:#00d4ff;">${hit.source_ip}</code> <span id="rep-badge-${hit.id}" style="display:inline-block;"></span></td>
        <td style="padding:6px 8px;text-align:center;">:${hit.dest_port}</td>
        <td style="padding:6px 8px;text-align:center;">${hit.protocol || '-'}</td>
        <td style="padding:6px 8px;text-align:center;"><span data-mitre-technique="${hit.mitre_technique}" style="background:rgba(59,130,246,0.2);padding:2px 6px;border-radius:4px;font-size:0.75em;cursor:pointer;transition:all 0.2s;" onclick="event.stopPropagation();openMitreDrilldown(this.getAttribute('data-mitre-technique'))">${hit.mitre_technique || '-'}</span></td>
        <td style="padding:6px 8px;text-align:center;">${pivot}</td>
    `;

    // Inserisci in cima alla tabella
    tbody.insertBefore(row, tbody.firstChild);

    // FASE 11: Riempi il badge reputation per il nuovo hit
    setTimeout(() => {
        const badgeEl = row.querySelector('[id^="rep-badge-"]');
        if (badgeEl && hit.source_ip) {
            getReputationBadge(hit.source_ip, function(rep) {
                if (rep) {
                    badgeEl.innerHTML = renderReputationBadge(rep);
                }
            });
        }
    }, 100);

    // Rimuovi lo stile highlight dopo 3 secondi
    setTimeout(() => {
        row.style.background = '';
    }, 3000);
}

function updateHoneyportCounters() {
    fetch('/api/deception/honeyports/hits?limit=1')
        .then(r => r.json())
        .then(data => {
            const totalEl = document.getElementById('honey-total-hits');
            const uniqueEl = document.getElementById('honey-unique-ips');
            if (totalEl && data.total !== undefined) totalEl.textContent = data.total;
            if (uniqueEl && data.unique_ips !== undefined) uniqueEl.textContent = data.unique_ips;
        })
        .catch(e => console.error('[FASE 4] Counter update error:', e));
}

// Avvia SSE quando la pagina è pronta
document.addEventListener('DOMContentLoaded', function() {
    // Avvia SSE dopo 3 secondi (dopo che la dashboard si è caricata)
    setTimeout(initHoneyportsSSE, 3000);
});
