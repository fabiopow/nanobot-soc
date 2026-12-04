// ============================================================
// HONEYPORTS FASE 3 - Auto-Pivot Alert + Listener Control
// File ESTERNO - nessun problema di escape Python
// ============================================================

function checkAutoPivots() {
    var alertSection = document.getElementById('pivot-alert-section');
    var alertList = document.getElementById('pivot-alerts-list');
    var pivotCountEl = document.getElementById('honey-pivot-count');
    
    if (!alertSection || !alertList) {
        console.warn('[FASE 3] Pivot alert section not found');
        return;
    }
    
    fetch('/api/deception/honeyports/hits?limit=100')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var events = (data && data.events) ? data.events : [];
            if (events.length === 0) {
                alertSection.style.display = 'none';
                if (pivotCountEl) pivotCountEl.textContent = '0';
                return;
            }
            
            var uniqueIps = [];
            events.forEach(function(e) {
                if (uniqueIps.indexOf(e.source_ip) === -1) {
                    uniqueIps.push(e.source_ip);
                }
            });
            
            console.log('[FASE 3] Checking', uniqueIps.length, 'unique IPs');
            
            var ipsToCheck = uniqueIps.slice(0, 10);
            var pivotAlerts = [];
            var checked = 0;
            
            if (ipsToCheck.length === 0) {
                alertSection.style.display = 'none';
                if (pivotCountEl) pivotCountEl.textContent = '0';
                return;
            }
            
            ipsToCheck.forEach(function(ip) {
                fetch('/api/deception/honeyports/pivot/' + ip)
                    .then(function(r) { return r.json(); })
                    .then(function(pivotData) {
                        checked++;
                        if (pivotData.pivot_detected) {
                            pivotAlerts.push(pivotData);
                        }
                        if (checked === ipsToCheck.length) {
                            renderPivotAlerts(pivotAlerts);
                        }
                    })
                    .catch(function(err) {
                        console.error('[FASE 3] Error for', ip, err);
                        checked++;
                        if (checked === ipsToCheck.length) {
                            renderPivotAlerts(pivotAlerts);
                        }
                    });
            });
        })
        .catch(function(e) {
            console.error('[FASE 3] Error:', e);
            alertSection.style.display = 'none';
        });
}

function renderPivotAlerts(alerts) {
    var alertSection = document.getElementById('pivot-alert-section');
    var alertList = document.getElementById('pivot-alerts-list');
    var pivotCountEl = document.getElementById('honey-pivot-count');
    
    if (pivotCountEl) pivotCountEl.textContent = alerts.length;
    
    if (alerts.length === 0) {
        alertSection.style.display = 'none';
        return;
    }
    
    alertSection.style.display = 'block';
    var html = '';
    
    alerts.forEach(function(alert) {
        var sevColor = (alert.severity === 'CRITICAL') ? '#dc2626' : '#f59e0b';
        var mitreList = (alert.canary_mitre && alert.canary_mitre.length > 0) 
            ? alert.canary_mitre.join(', ') 
            : '-';
        var portsList = (alert.honeyport_ports && alert.honeyport_ports.length > 0) 
            ? ':' + alert.honeyport_ports.join(', :') 
            : '-';
        
        html += '<div style="padding: 12px; background: rgba(248, 81, 73, 0.15); border-radius: 6px; margin-bottom: 8px; border: 1px solid rgba(248, 81, 73, 0.3);">';
        html += '<div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">';
        html += '<span style="color: #f85149; font-weight: 600; font-size: 1.1em;">🚨 ' + alert.ip + '</span>';
        html += '<span style="background: ' + sevColor + '; color: white; padding: 4px 8px; border-radius: 4px; font-size: 0.75em;">' + alert.severity + '</span>';
        html += '</div>';
        html += '<div style="color: #9ca3af; font-size: 0.85em; margin-bottom: 4px;">';
        html += '🚪 Honeyport: ' + alert.honeyport_hits + ' hits (' + portsList + ')';
        html += '</div>';
        html += '<div style="color: #9ca3af; font-size: 0.85em; margin-bottom: 8px;">';
        html += '🐤 Canary: ' + alert.canary_hits + ' hits (MITRE: ' + mitreList + ')';
        html += '</div>';
        html += '<div style="display: flex; gap: 8px;">';
        html += '<button onclick="banIpPivot(\'' + alert.ip + '\')" style="background: #f85149; color: white; border: none; padding: 6px 12px; border-radius: 4px; cursor: pointer; font-size: 0.85em;">🔨 BAN ORA</button>';
        html += '<button onclick="showIpTimeline(\'' + alert.ip + '\')" style="background: #3b82f6; color: white; border: none; padding: 6px 12px; border-radius: 4px; cursor: pointer; font-size: 0.85em;">📊 Timeline</button>';
        html += '</div>';
        html += '</div>';
    });
    
    alertList.innerHTML = html;
}

function banIpPivot(ip) {
    if (!confirm('Bannare IP ' + ip + ' per AUTO-PIVOT?')) return;
    
    fetch('/api/ban_ip/' + ip, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            reason: 'AUTO-PIVOT: Honeyport + Canary hit detected (FASE 3)'
        })
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.status === 'success') {
            alert('✅ IP ' + ip + ' bannato');
            checkAutoPivots();
        } else {
            alert('❌ Errore: ' + (data.message || 'unknown'));
        }
    })
    .catch(function(err) {
        alert('❌ Errore: ' + err.message);
    });
}

function showIpTimeline(ip) {
    alert('Timeline per ' + ip + ' (FASE 4 - Attacker Path Graph)');
}

// Hook su loadHoneyPorts esistente
var _origLoadHoneyPorts = window.loadHoneyPorts;
window.loadHoneyPorts = function() {
    if (typeof _origLoadHoneyPorts === 'function') {
        try { _origLoadHoneyPorts(); } catch(e) {}
    }
    setTimeout(checkAutoPivots, 1500);
};

// Auto-start
setTimeout(checkAutoPivots, 3000);
