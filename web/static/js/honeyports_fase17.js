// ============================================================
// HONEYPORTS FASE 17 - SOAR UI (Security Orchestration)
// ============================================================

var soarStatus = null;

function initSOAR() {
    console.log('[FASE 17] SOAR inizializzato');
    loadSOARStatus();
}

function loadSOARStatus() {
    fetch('/api/soar/status')
        .then(r => r.json())
        .then(data => {
            soarStatus = data;
            renderSOARPanel(data);
        })
        .catch(err => {
            console.error('[FASE 17] Errore load status:', err);
        });
}

function renderSOARPanel(data) {
    var panel = document.getElementById('soar-panel-content');
    if (!panel) return;
    
    var html = '';
    
    // Stats
    html += '<div style="display:grid; grid-template-columns:repeat(4, 1fr); gap:10px; margin-bottom:16px;">';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Stato</div>';
    html += '<div style="color:' + (data.enabled ? '#10b981' : '#ef4444') + '; font-size:1.2em; font-weight:700;">' + (data.enabled ? '✅ ATTIVO' : '❌ DISATTIVO') + '</div>';
    html += '</div>';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Ban Attivi</div>';
    html += '<div style="color:#ef4444; font-size:1.5em; font-weight:700;">' + data.active_bans + '</div>';
    html += '</div>';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Whitelist</div>';
    html += '<div style="color:#10b981; font-size:1.5em; font-weight:700;">' + data.whitelist_count + '</div>';
    html += '</div>';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Azioni Totali</div>';
    html += '<div style="color:#3b82f6; font-size:1.5em; font-weight:700;">' + data.total_actions + '</div>';
    html += '</div>';
    html += '</div>';
    
    // Configurazione rapida
    html += '<div style="background:#1f2937; padding:16px; border-radius:6px; margin-bottom:16px;">';
    html += '<h4 style="color:#e5e7eb; margin:0 0 12px 0;">⚙️ Configurazione</h4>';
    
    // Toggle enabled
    html += '<div style="display:flex; align-items:center; gap:12px; margin-bottom:12px;">';
    html += '<label style="color:#9ca3af; font-size:0.9em; flex:1;">Auto-ban abilitato:</label>';
    html += '<input type="checkbox" id="soar-enabled" ' + (data.enabled ? 'checked' : '') + ' onchange="updateSOARConfig({enabled: this.checked})" style="width:20px; height:20px; cursor:pointer;">';
    html += '</div>';
    
    // Threshold
    html += '<div style="display:flex; align-items:center; gap:12px; margin-bottom:12px;">';
    html += '<label style="color:#9ca3af; font-size:0.9em; flex:1;">Soglia threat score per auto-ban:</label>';
    html += '<input type="number" id="soar-threshold" value="' + data.auto_ban_threshold + '" min="0" max="100" style="background:#374151; color:#e5e7eb; border:1px solid #4b5563; padding:6px; border-radius:4px; width:80px;">';
    html += '<button onclick="updateSOARConfig({auto_ban_threshold: parseInt(document.getElementById(\'soar-threshold\').value)})" style="background:#3b82f6; color:white; border:none; padding:6px 12px; border-radius:4px; cursor:pointer; font-size:0.85em;">Salva</button>';
    html += '</div>';
    
    // Durata ban
    html += '<div style="display:flex; align-items:center; gap:12px;">';
    html += '<label style="color:#9ca3af; font-size:0.9em; flex:1;">Durata ban (ore):</label>';
    html += '<input type="number" id="soar-duration" value="' + data.ban_duration_hours + '" min="1" max="8760" style="background:#374151; color:#e5e7eb; border:1px solid #4b5563; padding:6px; border-radius:4px; width:80px;">';
    html += '<button onclick="updateSOARConfig({ban_duration_hours: parseInt(document.getElementById(\'soar-duration\').value)})" style="background:#3b82f6; color:white; border:none; padding:6px 12px; border-radius:4px; cursor:pointer; font-size:0.85em;">Salva</button>';
    html += '</div>';
    
    html += '</div>';
    
    // Lista ban attivi
    if (data.bans && data.bans.length > 0) {
        html += '<div style="background:#1f2937; padding:16px; border-radius:6px; margin-bottom:16px;">';
        html += '<h4 style="color:#e5e7eb; margin:0 0 12px 0;">🚫 IP Bannati (' + data.bans.length + ')</h4>';
        html += '<div style="max-height:300px; overflow-y:auto;">';
        
        data.bans.forEach(function(ban) {
            html += '<div style="background:#374151; padding:10px; border-radius:4px; margin-bottom:8px; display:flex; justify-content:space-between; align-items:center;">';
            html += '<div>';
            html += '<div style="color:#e5e7eb; font-family:monospace; font-weight:600;">' + ban.ip + '</div>';
            html += '<div style="color:#9ca3af; font-size:0.8em; margin-top:4px;">' + ban.reason + '</div>';
            html += '<div style="color:#6b7280; font-size:0.75em; margin-top:2px;">Bannato: ' + new Date(ban.banned_at).toLocaleString() + '</div>';
            html += '</div>';
            html += '<button onclick="unbanIP(\'' + ban.ip + '\')" style="background:#ef4444; color:white; border:none; padding:6px 12px; border-radius:4px; cursor:pointer; font-size:0.85em;">Unban</button>';
            html += '</div>';
        });
        
        html += '</div></div>';
    }
    
    // Whitelist
    if (data.whitelist && data.whitelist.length > 0) {
        html += '<div style="background:#1f2937; padding:16px; border-radius:6px; margin-bottom:16px;">';
        html += '<h4 style="color:#e5e7eb; margin:0 0 12px 0;">✅ Whitelist (' + data.whitelist.length + ')</h4>';
        html += '<div style="max-height:200px; overflow-y:auto;">';
        
        data.whitelist.forEach(function(w) {
            html += '<div style="background:#374151; padding:10px; border-radius:4px; margin-bottom:8px; display:flex; justify-content:space-between; align-items:center;">';
            html += '<div>';
            html += '<div style="color:#e5e7eb; font-family:monospace; font-weight:600;">' + w.ip + '</div>';
            if (w.reason) {
                html += '<div style="color:#9ca3af; font-size:0.8em; margin-top:4px;">' + w.reason + '</div>';
            }
            html += '</div>';
            html += '<button onclick="removeFromWhitelist(\'' + w.ip + '\')" style="background:#f59e0b; color:white; border:none; padding:6px 12px; border-radius:4px; cursor:pointer; font-size:0.85em;">Rimuovi</button>';
            html += '</div>';
        });
        
        html += '</div></div>';
    }
    
    // Aggiungi IP manuale
    html += '<div style="background:#1f2937; padding:16px; border-radius:6px;">';
    html += '<h4 style="color:#e5e7eb; margin:0 0 12px 0;">➕ Azioni Manuali</h4>';
    
    // Ban manuale
    html += '<div style="display:flex; gap:8px; margin-bottom:12px;">';
    html += '<input type="text" id="manual-ban-ip" placeholder="IP da bannare (es. 1.2.3.4)" style="flex:1; background:#374151; color:#e5e7eb; border:1px solid #4b5563; padding:8px; border-radius:4px;">';
    html += '<input type="text" id="manual-ban-reason" placeholder="Motivo (opzionale)" style="flex:1; background:#374151; color:#e5e7eb; border:1px solid #4b5563; padding:8px; border-radius:4px;">';
    html += '<button onclick="banIPManual()" style="background:#ef4444; color:white; border:none; padding:8px 16px; border-radius:4px; cursor:pointer; font-weight:600;">🚫 Ban</button>';
    html += '</div>';
    
    // Whitelist manuale
    html += '<div style="display:flex; gap:8px;">';
    html += '<input type="text" id="manual-whitelist-ip" placeholder="IP da whitelistare (es. 192.168.1.1)" style="flex:1; background:#374151; color:#e5e7eb; border:1px solid #4b5563; padding:8px; border-radius:4px;">';
    html += '<input type="text" id="manual-whitelist-reason" placeholder="Motivo (opzionale)" style="flex:1; background:#374151; color:#e5e7eb; border:1px solid #4b5563; padding:8px; border-radius:4px;">';
    html += '<button onclick="addToWhitelistManual()" style="background:#10b981; color:white; border:none; padding:8px 16px; border-radius:4px; cursor:pointer; font-weight:600;">✅ Whitelist</button>';
    html += '</div>';
    
    html += '</div>';
    
    panel.innerHTML = html;
}

function updateSOARConfig(updates) {
    fetch('/api/soar/config', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(updates)
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showExportToast('✅ Configurazione aggiornata');
            loadSOARStatus();
        } else {
            showExportToast('❌ Errore: ' + (data.error || 'Sconosciuto'));
        }
    });
}

function banIPManual() {
    var ip = document.getElementById('manual-ban-ip').value.trim();
    var reason = document.getElementById('manual-ban-reason').value.trim() || 'Ban manuale';
    
    if (!ip) {
        showExportToast('❌ IP richiesto');
        return;
    }
    
    fetch('/api/soar/ban-ip', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ip: ip, reason: reason})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showExportToast('✅ IP ' + ip + ' bannato');
            document.getElementById('manual-ban-ip').value = '';
            document.getElementById('manual-ban-reason').value = '';
            loadSOARStatus();
        } else {
            showExportToast('❌ Errore: ' + data.message);
        }
    });
}

function unbanIP(ip) {
    if (!confirm('Sbannare IP ' + ip + '?')) return;
    
    fetch('/api/soar/unban-ip', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ip: ip})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showExportToast('✅ IP ' + ip + ' sbannato');
            loadSOARStatus();
        } else {
            showExportToast('❌ Errore: ' + data.message);
        }
    });
}

function addToWhitelistManual() {
    var ip = document.getElementById('manual-whitelist-ip').value.trim();
    var reason = document.getElementById('manual-whitelist-reason').value.trim();
    
    if (!ip) {
        showExportToast('❌ IP richiesto');
        return;
    }
    
    fetch('/api/soar/whitelist-add', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ip: ip, reason: reason})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showExportToast('✅ IP ' + ip + ' aggiunto a whitelist');
            document.getElementById('manual-whitelist-ip').value = '';
            document.getElementById('manual-whitelist-reason').value = '';
            loadSOARStatus();
        } else {
            showExportToast('❌ Errore: ' + data.message);
        }
    });
}

function removeFromWhitelist(ip) {
    if (!confirm('Rimuovere IP ' + ip + ' da whitelist?')) return;
    
    fetch('/api/soar/whitelist-remove', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ip: ip})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            showExportToast('✅ IP ' + ip + ' rimosso da whitelist');
            loadSOARStatus();
        } else {
            showExportToast('❌ Errore: ' + data.message);
        }
    });
}

// Espongo funzioni globalmente
window.loadSOARStatus = loadSOARStatus;
window.updateSOARConfig = updateSOARConfig;
window.banIPManual = banIPManual;
window.unbanIP = unbanIP;
window.addToWhitelistManual = addToWhitelistManual;
window.removeFromWhitelist = removeFromWhitelist;


function setupSOARButtons() {
    console.log('[FASE 17] Setup event listener SOAR');
    
    setTimeout(function() {
        var btnReload = document.getElementById('btn-reload-soar');
        if (btnReload && !btnReload.dataset.listenerAttached) {
            btnReload.addEventListener('click', function() {
                console.log('[FASE 17] Click su Reload SOAR');
                loadSOARStatus();
                if (typeof showExportToast === 'function') {
                    showExportToast('🔄 SOAR ricaricato');
                }
            });
            btnReload.dataset.listenerAttached = 'true';
            console.log('[FASE 17] ✅ Event listener Reload SOAR attaccato');
        } else if (!btnReload) {
            console.warn('[FASE 17] ⚠️ Pulsante btn-reload-soar non trovato');
        }
    }, 500);
}

// Avvio
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() { initSOAR(); setupSOARButtons(); });
} else {
    initSOAR();
    setupSOARButtons();
}

console.log('[FASE 17] SOAR caricato');
