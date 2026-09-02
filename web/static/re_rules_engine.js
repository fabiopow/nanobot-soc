// Rules Engine JavaScript - FASE 34.2
console.log('[RE] Script file loaded');

function reTabSwitch(t) {
    console.log('[RE] Switch tab:', t);
    document.querySelectorAll('.re-tab').forEach(function(b) {
        b.style.background = '#21262d';
        b.style.color = '#8b949e';
    });
    var btn = document.querySelector('[data-tab="' + t + '"]');
    if (btn) {
        btn.style.background = '#00d4ff';
        btn.style.color = 'black';
    }
    document.querySelectorAll('.re-tab-content').forEach(function(c) {
        c.style.display = 'none';
    });
    var content = document.getElementById('re-tab-' + t);
    if (content) {
        content.style.display = 'block';
    }
}

async function reLoadStats() {
    try {
        var r = await fetch('/api/rules-engine/stats');
        var d = await r.json();
        document.getElementById('re-yara-count').textContent = 'YARA: ' + (d.yara_rules_count || 0);
        document.getElementById('re-sigma-count').textContent = 'Sigma: ' + (d.sigma_rules_count || 0);
        document.getElementById('re-ioc-count').textContent = 'IOCs: ' + (d.iocs_count || 0);
    } catch(e) {
        console.error('[RE] Stats error:', e);
    }
}

async function reRunScan() {
    console.log('[RE] Scan started');
    var type = document.getElementById('re-scan-type').value;
    var target = document.getElementById('re-scan-target').value;
    var text = document.getElementById('re-scan-text').value;
    var hours = parseInt(document.getElementById('re-scan-hours').value);
    
    var results = document.getElementById('re-scan-results');
    results.innerHTML = '<div style="text-align:center;padding:30px;color:#58a6ff">Scanning...</div>';
    
    try {
        var r = await fetch('/api/rules-engine/scan', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({type: type, target: target, text: text, hours: hours})
        });
        var d = await r.json();
        
        if (d.error) {
            results.innerHTML = '<div style="color:#f85149">' + d.error + '</div>';
            return;
        }
        
        var sc = d.severity === 'critical' ? '#f85149' : d.severity === 'high' ? '#da3633' : d.severity === 'medium' ? '#d29922' : '#238636';
        
        var h = '<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:15px">';
        h += '<div style="background:#161b22;padding:10px;border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:bold;color:' + (d.matched ? '#f85149' : '#238636') + '">' + (d.matched ? '🚨 MATCH' : '✅ CLEAN') + '</div><div style="font-size:9px;color:#8b949e">STATUS</div></div>';
        h += '<div style="background:#161b22;padding:10px;border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:bold;color:white">' + d.matches_count + '</div><div style="font-size:9px;color:#8b949e">MATCHES</div></div>';
        h += '<div style="background:#161b22;padding:10px;border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:bold;color:' + sc + '">' + d.severity.toUpperCase() + '</div><div style="font-size:9px;color:#8b949e">SEVERITY</div></div>';
        h += '<div style="background:#161b22;padding:10px;border-radius:6px;text-align:center"><div style="font-size:18px;font-weight:bold;color:white">' + d.execution_time_ms.toFixed(0) + 'ms</div><div style="font-size:9px;color:#8b949e">TIME</div></div></div>';
        
        h += '<div style="font-size:11px;color:#8b949e;margin-bottom:10px">' + d.description + '</div>';
        
        if (d.mitre_techniques && d.mitre_techniques.length) {
            h += '<div style="margin-bottom:10px">';
            d.mitre_techniques.forEach(function(t) {
                h += '<span style="background:#a371f722;color:#a371f7;padding:2px 6px;border-radius:3px;font-size:10px;margin-right:4px">' + t + '</span>';
            });
            h += '</div>';
        }
        
        if (d.matches && d.matches.length) {
            h += '<div style="max-height:200px;overflow-y:auto">';
            d.matches.slice(0, 10).forEach(function(m) {
                var n = m.rule || m.title || (m.ioc ? m.ioc.type + ': ' + m.ioc.value : 'match');
                var s = m.severity || m.level || (m.ioc ? m.ioc.severity : 'low');
                h += '<div style="background:#161b22;border-left:3px solid ' + (s === 'critical' || s === 'high' ? '#da3633' : '#d29922') + ';padding:8px;border-radius:4px;margin-bottom:5px;font-size:11px">';
                h += '<strong style="color:#c9d1d9">' + n + '</strong> <span class="re-sev re-sev-' + s + '">' + s + '</span>';
                if (m.description) h += '<div style="color:#8b949e;font-size:10px">' + m.description + '</div>';
                h += '</div>';
            });
            h += '</div>';
        }
        
        results.innerHTML = h;
        reLoadStats();
    } catch(e) {
        results.innerHTML = '<div style="color:#f85149">Error: ' + e.message + '</div>';
    }
}

async function reLoadYara() {
    try {
        var r = await fetch('/api/rules-engine/yara/rules');
        var d = await r.json();
        var rules = d.rules || [];
        var el = document.getElementById('re-yara-list');
        if (!rules.length) {
            el.innerHTML = '<div style="text-align:center;color:#8b949e">No YARA rules</div>';
            return;
        }
        var h = '';
        rules.forEach(function(r) {
            h += '<div style="background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;margin-bottom:8px">';
            h += '<div style="display:flex;justify-content:space-between"><span style="color:#a371f7;font-weight:bold;font-size:12px">' + r.name + '</span><span class="re-sev re-sev-' + r.severity + '">' + r.severity + '</span></div>';
            h += '<div style="font-size:11px;color:#c9d1d9;margin-top:4px">' + r.description + '</div>';
            h += '<div style="font-size:10px;color:#8b949e;margin-top:3px">MITRE: ' + (r.mitre_techniques || []).join(', ') + '</div></div>';
        });
        el.innerHTML = h;
    } catch(e) {}
}

async function reLoadSigma() {
    try {
        var r = await fetch('/api/rules-engine/sigma/rules');
        var d = await r.json();
        var rules = d.rules || [];
        var el = document.getElementById('re-sigma-list');
        if (!rules.length) {
            el.innerHTML = '<div style="text-align:center;color:#8b949e">No Sigma rules</div>';
            return;
        }
        var h = '';
        rules.forEach(function(r) {
            h += '<div style="background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:10px;margin-bottom:8px">';
            h += '<div style="display:flex;justify-content:space-between"><span style="color:#d29922;font-weight:bold;font-size:12px">' + r.title + '</span><span class="re-sev re-sev-' + r.level + '">' + r.level + '</span></div>';
            h += '<div style="font-size:11px;color:#c9d1d9;margin-top:4px">' + r.description + '</div></div>';
        });
        el.innerHTML = h;
    } catch(e) {}
}

async function reLoadIocs() {
    try {
        var r = await fetch('/api/rules-engine/iocs');
        var d = await r.json();
        var iocs = d.iocs || [];
        var el = document.getElementById('re-iocs-list');
        if (!iocs.length) {
            el.innerHTML = '<div style="text-align:center;color:#8b949e">No IOCs</div>';
            return;
        }
        var h = '';
        iocs.forEach(function(i) {
            h += '<div style="background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:8px;margin-bottom:6px;display:grid;grid-template-columns:70px 1fr 80px 120px 30px;gap:8px;align-items:center;font-size:11px">';
            h += '<span style="color:#3fb950;font-weight:bold;text-transform:uppercase">' + i.type + '</span>';
            h += '<code style="color:#c9d1d9">' + i.value + '</code>';
            h += '<span class="re-sev re-sev-' + i.severity + '">' + i.severity + '</span>';
            h += '<span style="color:#8b949e">' + i.source + '</span>';
            h += '<button onclick="reDeleteIoc(\'' + i.ioc_id + '\')" style="background:none;border:none;color:#f85149;cursor:pointer">x</button></div>';
        });
        el.innerHTML = h;
    } catch(e) {}
}

async function reLoadHistory() {
    try {
        var r = await fetch('/api/rules-engine/history?limit=10');
        var d = await r.json();
        var hist = d.history || [];
        var el = document.getElementById('re-history-list');
        if (!hist.length) {
            el.innerHTML = '<div style="text-align:center;color:#8b949e">No history</div>';
            return;
        }
        var h = '';
        hist.forEach(function(hi) {
            h += '<div style="background:#0d1117;border-left:3px solid ' + (hi.matched ? '#da3633' : '#238636') + ';border-radius:4px;padding:8px;margin-bottom:6px;font-size:11px;display:grid;grid-template-columns:1fr 80px 60px 80px;gap:8px;align-items:center">';
            h += '<span style="color:#c9d1d9">' + hi.description + '</span>';
            h += '<span style="color:' + (hi.matched ? '#f85149' : '#238636') + '">' + (hi.matched ? '🚨' : '✅') + '</span>';
            h += '<span style="color:#8b949e">' + hi.matches_count + '</span>';
            h += '<span style="color:#8b949e;font-size:10px">' + new Date(hi.timestamp).toLocaleTimeString() + '</span></div>';
        });
        el.innerHTML = h;
    } catch(e) {}
}

function reShowAddIoc() {
    var f = document.getElementById('re-add-ioc-form');
    f.style.display = f.style.display === 'none' ? 'block' : 'none';
}

async function reAddIoc() {
    var t = document.getElementById('re-ioc-type').value;
    var v = document.getElementById('re-ioc-value').value.trim();
    var s = document.getElementById('re-ioc-sev').value;
    var src = document.getElementById('re-ioc-source').value.trim() || 'manual';
    if (!v) return;
    try {
        var r = await fetch('/api/rules-engine/iocs', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({type: t, value: v, severity: s, source: src})
        });
        var d = await r.json();
        if (d.success) {
            document.getElementById('re-ioc-value').value = '';
            document.getElementById('re-add-ioc-form').style.display = 'none';
            reLoadIocs();
            reLoadStats();
        }
    } catch(e) {}
}

async function reDeleteIoc(id) {
    if (!confirm('Delete?')) return;
    try {
        await fetch('/api/rules-engine/iocs/' + id, {method: 'DELETE'});
        reLoadIocs();
        reLoadStats();
    } catch(e) {}
}

// Initialize on load
window.addEventListener('DOMContentLoaded', function() {
    console.log('[RE] Initializing...');
    reLoadStats();
    reLoadYara();
    reLoadSigma();
    reLoadIocs();
    reLoadHistory();
});

console.log('[RE] All functions defined');
