// ============================================================
// HONEYPORTS FASE 5 - Listener Control (toggle ON/OFF)
// ============================================================

// Sovrascrive il rendering del Listener Status per aggiungere pulsanti toggle
function loadListenersWithControls() {
    fetch('/api/deception/honeyports/listeners')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var container = document.getElementById('listeners-status');
            var countEl = document.getElementById('honey-listeners-active');
            if (!container) return;

            var listeners = (data && data.listeners) ? data.listeners : [];
            if (listeners.length === 0) {
                container.innerHTML = '<div class="empty-state">Nessun listener configurato</div>';
                if (countEl) countEl.textContent = '0';
                return;
            }

            var html = '<div style="display: flex; flex-wrap: wrap; gap: 8px;">';
            var activeCount = 0;

            listeners.forEach(function(l) {
                var isActive = l.active === true;
                if (isActive) activeCount++;

                var borderColor = isActive ? '#10b981' : '#f85149';
                var bgColor = isActive ? 'rgba(16, 185, 129, 0.1)' : 'rgba(248, 81, 73, 0.1)';
                var btnColor = isActive ? '#f85149' : '#10b981';
                var btnText = isActive ? '⏹ STOP' : '▶ START';
                var statusIcon = isActive ? '🟢' : '🔴';

                html += '<div style="padding: 10px 12px; background: ' + bgColor + '; border-radius: 6px; border-left: 3px solid ' + borderColor + '; min-width: 130px;">';
                html += '<div style="font-size: 0.9em; color: #e5e7eb; font-weight: 600;">' + statusIcon + ' :' + l.port + '</div>';
                html += '<div style="font-size: 0.75em; color: #6b7280; margin-bottom: 6px;">' + l.protocol + ' (' + l.mitre + ')</div>';
                html += '<button id="toggle-btn-' + l.port + '" onclick="toggleListener(' + l.port + ')" style="background: ' + btnColor + '; color: white; border: none; padding: 4px 10px; border-radius: 4px; cursor: pointer; font-size: 0.75em; width: 100%; font-weight: 600;">' + btnText + '</button>';
                html += '</div>';
            });

            html += '</div>';
            container.innerHTML = html;
            if (countEl) countEl.textContent = activeCount;
        })
        .catch(function(e) {
            console.error('[FASE 5] Load listeners error:', e);
        });
}

function toggleListener(port) {
    var btn = document.getElementById('toggle-btn-' + port);
    if (!btn) return;

    // Disabilita il bottone durante la chiamata
    var originalText = btn.textContent;
    btn.disabled = true;
    btn.textContent = '⏳ ...';
    btn.style.opacity = '0.6';

    fetch('/api/deception/honeyports/toggle/' + port, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'toggle' })
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.success) {
            console.log('[FASE 5] Toggle OK:', data);
            // Refresh UI dopo 500ms per dare tempo al thread di fermarsi/avviarsi
            setTimeout(loadListenersWithControls, 500);
        } else {
            alert('❌ Errore: ' + (data.message || 'unknown'));
            btn.disabled = false;
            btn.textContent = originalText;
            btn.style.opacity = '1';
        }
    })
    .catch(function(err) {
        alert('❌ Errore: ' + err.message);
        btn.disabled = false;
        btn.textContent = originalText;
        btn.style.opacity = '1';
    });
}

// Hook: dopo che FASE 2 carica, sostituiamo con la versione toggle
var _origLoadFase2 = window.loadFase2Data;
window.loadFase2Data = function() {
    // Chiamiamo SOLO la parte MITRE di FASE 2 (non più listener)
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
                html += '<span style="font-size:0.85em;color:#e5e7eb;">' + t.technique + ' <span style="color:#6b7280;">(' + t.protocol + ')</span></span>';
                html += '<span style="font-size:0.85em;color:#9ca3af;">' + t.hits + ' hits</span>';
                html += '</div>';
                html += '<div style="background:rgba(255,255,255,0.1);border-radius:4px;height:8px;overflow:hidden;">';
                html += '<div style="width:' + pct + '%;height:100%;background:' + colors[i % 5] + ';"></div>';
                html += '</div>';
                html += '<div style="font-size:0.7em;color:#6b7280;margin-top:2px;">' + t.name + '</div>';
                html += '</div>';
            });
            container.innerHTML = html;
        });

    // E carichiamo i listener con i pulsanti toggle
    loadListenersWithControls();
};

console.log('[FASE 5] Listener Control caricato');
