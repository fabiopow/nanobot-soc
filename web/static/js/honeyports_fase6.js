// ============================================================
// HONEYPORTS FASE 6 - Attacker Path Graph (Timeline IP)
// ============================================================

// Funzione per formattare la durata in modo leggibile
function formatDuration(seconds) {
    if (!seconds || seconds <= 0) return '0s';
    var days = Math.floor(seconds / 86400);
    var hours = Math.floor((seconds % 86400) / 3600);
    var mins = Math.floor((seconds % 3600) / 60);
    var secs = seconds % 60;
    
    var parts = [];
    if (days > 0) parts.push(days + 'g');
    if (hours > 0) parts.push(hours + 'h');
    if (mins > 0) parts.push(mins + 'm');
    if (secs > 0 && days === 0) parts.push(secs + 's');
    
    return parts.join(' ');
}

// Funzione per formattare il timestamp
function formatTimestamp(ts) {
    try {
        var cleanTs = ts.replace(' ', 'T');
        if (cleanTs.includes('.')) cleanTs = cleanTs.split('.')[0];
        var d = new Date(cleanTs);
        if (isNaN(d.getTime())) return ts;
        return d.toLocaleString('it-IT', {
            day: '2-digit', month: '2-digit',
            hour: '2-digit', minute: '2-digit', second: '2-digit'
        });
    } catch (e) {
        return ts;
    }
}

// Colore per tipo di evento
function getEventColor(type, mitre) {
    if (type === 'canary') return '#f85149';  // rosso (allarme)
    // Honeyport: colore basato su MITRE
    if (mitre && mitre.startsWith('T1078')) return '#f59e0b';  // Valid Accounts
    if (mitre && mitre.startsWith('T1021')) return '#3b82f6';  // Remote Services
    if (mitre && mitre.startsWith('T1505')) return '#a855f7';  // Server Software
    return '#10b981';  // verde default
}

// Mostra la timeline per un IP specifico
function showIpTimeline(ip) {
    console.log('[FASE 6] Apertura timeline per IP:', ip);
    
    // Assicurati che la modal esista nel DOM
    var modal = document.getElementById('attacker-path-modal');
    if (!modal) {
        createTimelineModal();
        modal = document.getElementById('attacker-path-modal');
    }
    
    // Mostra la modal
    modal.style.display = 'flex';
    document.getElementById('timeline-ip').textContent = ip;
    document.getElementById('timeline-content').innerHTML = 
        '<div style="text-align:center; padding: 40px; color: #9ca3af;">⏳ Caricamento timeline...</div>';
    
    // Fetch dei dati
    fetch('/api/deception/attacker-path/' + encodeURIComponent(ip))
        .then(function(r) { return r.json(); })
        .then(function(data) {
            renderTimeline(data);
        })
        .catch(function(err) {
            console.error('[FASE 6] Errore fetch:', err);
            document.getElementById('timeline-content').innerHTML = 
                '<div style="text-align:center; padding: 40px; color: #f85149;">❌ Errore: ' + err.message + '</div>';
        });
}

// Crea la modal nel DOM
function createTimelineModal() {
    var modalHtml = '<div id="attacker-path-modal" style="display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.7); z-index:10000; justify-content:center; align-items:center;">';
    modalHtml += '<div style="background:#1f2937; border-radius:8px; width:90%; max-width:700px; max-height:85vh; display:flex; flex-direction:column; box-shadow:0 10px 40px rgba(0,0,0,0.5);">';
    
    // Header
    modalHtml += '<div style="padding:16px 20px; border-bottom:1px solid #374151; display:flex; justify-content:space-between; align-items:center;">';
    modalHtml += '<div>';
    modalHtml += '<h3 style="margin:0; color:#e5e7eb; font-size:1.1em;">🎯 Attacker Path Graph</h3>';
    modalHtml += '<div style="color:#9ca3af; font-size:0.85em; margin-top:2px;">IP: <span id="timeline-ip" style="color:#3b82f6; font-weight:600;"></span></div>';
    modalHtml += '</div>';
    modalHtml += '<button onclick="closeTimelineModal()" style="background:none; border:none; color:#9ca3af; font-size:1.5em; cursor:pointer; line-height:1;">✕</button>';
    modalHtml += '</div>';
    
    // Contenuto scrollabile
    modalHtml += '<div id="timeline-content" style="padding:20px; overflow-y:auto; flex:1;"></div>';
    
    modalHtml += '</div>';
    modalHtml += '</div>';
    
    document.body.insertAdjacentHTML('beforeend', modalHtml);
}

// Renderizza la timeline
function renderTimeline(data) {
    var container = document.getElementById('timeline-content');
    
    if (!data.events || data.events.length === 0) {
        container.innerHTML = '<div style="text-align:center; padding:40px; color:#9ca3af;">Nessun evento trovato per questo IP</div>';
        return;
    }
    
    // Header con statistiche
    var html = '<div style="background:rgba(59,130,246,0.1); border:1px solid rgba(59,130,246,0.3); border-radius:6px; padding:12px; margin-bottom:20px;">';
    html += '<div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(120px, 1fr)); gap:12px;">';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">Totale Eventi</div><div style="color:#e5e7eb; font-size:1.3em; font-weight:700;">' + data.total_events + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">🚪 Honeyport</div><div style="color:#e5e7eb; font-size:1.3em; font-weight:700;">' + data.honeyport_hits + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">🐤 Canary</div><div style="color:#e5e7eb; font-size:1.3em; font-weight:700;">' + data.canary_hits + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">⏱️ Durata</div><div style="color:#e5e7eb; font-size:1.3em; font-weight:700;">' + formatDuration(data.duration_seconds) + '</div></div>';
    html += '</div>';
    
    // Tecniche MITRE
    if (data.mitre_techniques && data.mitre_techniques.length > 0) {
        html += '<div style="margin-top:10px; padding-top:10px; border-top:1px solid rgba(255,255,255,0.1);">';
        html += '<div style="color:#6b7280; font-size:0.75em; margin-bottom:4px;">🎯 Tecniche MITRE</div>';
        html += '<div style="display:flex; flex-wrap:wrap; gap:6px;">';
        data.mitre_techniques.forEach(function(t) {
            html += '<span style="background:rgba(248,81,73,0.2); color:#f85149; padding:2px 8px; border-radius:4px; font-size:0.75em; font-family:monospace;">' + t + '</span>';
        });
        html += '</div></div>';
    }
    
    html += '</div>';
    
    // Timeline verticale
    html += '<div style="position:relative; padding-left:30px;">';
    html += '<div style="position:absolute; left:12px; top:10px; bottom:10px; width:2px; background:linear-gradient(to bottom, #3b82f6, #f85149);"></div>';
    
    data.events.forEach(function(event, idx) {
        var color = getEventColor(event.type, event.mitre_technique);
        var isFirst = idx === 0;
        var isLast = idx === data.events.length - 1;
        
        html += '<div style="position:relative; margin-bottom:16px; ' + (isFirst ? '' : '') + '">';
        
        // Pallino sulla linea
        html += '<div style="position:absolute; left:-24px; top:6px; width:12px; height:12px; border-radius:50%; background:' + color + '; border:2px solid #1f2937;"></div>';
        
        // Card evento
        var borderLeft = event.type === 'canary' ? '3px solid #f85149' : '3px solid ' + color;
        var bg = event.type === 'canary' ? 'rgba(248,81,73,0.1)' : 'rgba(255,255,255,0.03)';
        
        html += '<div style="background:' + bg + '; border-left:' + borderLeft + '; border-radius:4px; padding:10px 12px;">';
        
        // Riga 1: timestamp + tipo
        html += '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">';
        html += '<span style="color:#9ca3af; font-size:0.75em; font-family:monospace;">' + formatTimestamp(event.timestamp) + '</span>';
        html += '<span style="font-size:0.8em; color:' + color + '; font-weight:600;">' + event.icon + ' ' + event.type.toUpperCase() + '</span>';
        html += '</div>';
        
        // Riga 2: descrizione
        html += '<div style="color:#e5e7eb; font-size:0.9em; margin-bottom:6px;">' + event.description + '</div>';
        
        // Riga 3: dettagli
        html += '<div style="display:flex; flex-wrap:wrap; gap:8px; font-size:0.75em;">';
        
        if (event.type === 'honeyport') {
            html += '<span style="color:#6b7280;">Porta: <span style="color:#3b82f6;">:' + event.dest_port + '</span></span>';
            if (event.protocol) html += '<span style="color:#6b7280;">Proto: <span style="color:#e5e7eb;">' + event.protocol + '</span></span>';
        } else {
            if (event.token_type) html += '<span style="color:#6b7280;">Token: <span style="color:#e5e7eb;">' + event.token_type + '</span></span>';
            if (event.validation_endpoint) html += '<span style="color:#6b7280;">Endpoint: <span style="color:#e5e7eb; font-family:monospace;">' + event.validation_endpoint + '</span></span>';
        }
        
        if (event.mitre_technique && event.mitre_technique !== 'N/A') {
            html += '<span data-mitre-technique="' + event.mitre_technique + '" onclick="event.stopPropagation();openMitreDrilldown(\'' + event.mitre_technique + '\')" style="background:rgba(248,81,73,0.15); color:#f85149; padding:1px 6px; border-radius:3px; font-family:monospace;cursor:pointer;transition:all 0.2s;" onmouseover="this.style.transform=\'scale(1.1)\'" onmouseout="this.style.transform=\'scale(1)\'">' + event.mitre_technique + '</span>';
        }
        
        html += '</div>';
        html += '</div>';
        html += '</div>';
    });
    
    html += '</div>';
    
    // Pulsante chiusura in fondo
    html += '<div style="margin-top:20px; text-align:center;">';
    html += '<button onclick="closeTimelineModal()" style="background:#374151; color:#e5e7eb; border:none; padding:8px 24px; border-radius:4px; cursor:pointer;">Chiudi</button>';
    html += '</div>';
    
    container.innerHTML = html;
}

// Chiudi la modal
function closeTimelineModal() {
    var modal = document.getElementById('attacker-path-modal');
    if (modal) modal.style.display = 'none';
}

// Chiudi con ESC
document.addEventListener('keydown', function(e) {
    if (e.key === 'Escape') closeTimelineModal();
});

// Chiudi cliccando fuori
document.addEventListener('click', function(e) {
    var modal = document.getElementById('attacker-path-modal');
    if (modal && e.target === modal) closeTimelineModal();
});

console.log('[FASE 6] Attacker Path Graph caricato');
