// ============================================================
// HONEYPORTS FASE 2 - Listener Status + MITRE Distribution
// File ESTERNO - nessun problema di escape Python
// ============================================================

function loadFase2Data() {
    // 1. Listeners Status
    fetch('/api/deception/honeyports/listeners')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var container = document.getElementById('listeners-status');
            var countEl = document.getElementById('honey-listeners-active');
            if (!container) return;
            
            var listeners = (data && data.listeners) ? data.listeners : [];
            if (listeners.length === 0) {
                container.innerHTML = '<div class="empty-state">Nessun listener</div>';
                if (countEl) countEl.textContent = '0';
                return;
            }
            
            var html = '<div style="display: flex; flex-wrap: wrap; gap: 8px;">';
            var activeCount = 0;
            listeners.forEach(function(l) {
                var isActive = l.active === true;
                if (isActive) activeCount++;
                var icon = isActive ? '🟢' : '🟡';
                var color = isActive ? '#10b981' : '#f59e0b';
                html += '<div style="padding: 8px 12px; background: rgba(255,255,255,0.05); border-radius: 6px; border-left: 3px solid ' + color + ';">';
                html += '<div style="font-size: 0.85em; color: #e5e7eb;">' + icon + ' :' + l.port + '</div>';
                html += '<div style="font-size: 0.75em; color: #6b7280;">' + l.protocol + '</div>';
                html += '</div>';
            });
            html += '</div>';
            container.innerHTML = html;
            if (countEl) countEl.textContent = activeCount || listeners.length;
        }).catch(function(e) { console.error('[FASE 2] Listeners error:', e); });
    
    // 2. MITRE Distribution
    fetch('/api/deception/honeyports/mitre-stats')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var container = document.getElementById('mitre-distribution');
            if (!container) return;
            
            var techniques = (data && data.techniques) ? data.techniques : [];
            if (techniques.length === 0) {
                container.innerHTML = '<div class="empty-state">Nessun hit registrato</div>';
                return;
            }
            
            var html = '';
            var max = Math.max.apply(null, techniques.map(function(t) { return t.hits; }));
            var colors = ['#3b82f6', '#f59e0b', '#10b981', '#f85149', '#a855f7'];
            
            techniques.forEach(function(t, i) {
                var pct = (t.hits / max) * 100;
                html += '<div style="margin-bottom: 12px;">';
                html += '<div style="display:flex;justify-content:space-between;margin-bottom:4px;">';
                html += '<span data-mitre-technique="' + t.technique + '" onclick="event.stopPropagation();openMitreDrilldown(\'' + t.technique + '\')" style="font-size:0.85em;color:#e5e7eb;cursor:pointer;transition:all 0.2s;padding:2px 6px;border-radius:4px;" onmouseover="this.style.background=\'rgba(59,130,246,0.2)\'" onmouseout="this.style.background=\'transparent\'">' + t.technique + ' <span style="color:#6b7280;">(' + t.protocol + ')</span></span>';
                html += '<span style="font-size:0.85em;color:#9ca3af;">' + t.hits + ' hits</span>';
                html += '</div>';
                html += '<div style="background:rgba(255,255,255,0.1);border-radius:4px;height:8px;overflow:hidden;">';
                html += '<div style="width:' + pct + '%;height:100%;background:' + colors[i % 5] + ';"></div>';
                html += '</div>';
                html += '<div style="font-size:0.7em;color:#6b7280;margin-top:2px;">' + t.name + '</div>';
                html += '</div>';
            });
            container.innerHTML = html;
        }).catch(function(e) { console.error('[FASE 2] MITRE error:', e); });
}

// Hook su loadHoneyPorts esistente per eseguire FASE 2
var _origLoadHP = window.loadHoneyPorts;
window.loadHoneyPorts = function() {
    if (typeof _origLoadHP === 'function') {
        try { _origLoadHP(); } catch(e) {}
    }
    setTimeout(loadFase2Data, 500);
};

// Auto-start dopo 2s
setTimeout(loadFase2Data, 2000);
