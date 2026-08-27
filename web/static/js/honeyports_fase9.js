// ============================================================
// HONEYPORTS FASE 9 - MITRE Timeline Drill-Down
// ============================================================

var mitreChart = null;

function openMitreDrilldown(technique) {
    console.log('[FASE 9] Aprendo drill-down per:', technique);
    
    var modal = document.getElementById('mitre-drilldown-modal');
    if (!modal) {
        createMitreModal();
        modal = document.getElementById('mitre-drilldown-modal');
    }
    
    modal.style.display = 'flex';
    document.getElementById('mitre-drilldown-title').textContent = '🎯 MITRE Technique: ' + technique;
    document.getElementById('mitre-drilldown-content').innerHTML = 
        '<div style="text-align:center; padding: 40px; color: #9ca3af;">⏳ Caricamento timeline...</div>';
    
    fetch('/api/deception/mitre-timeline/' + encodeURIComponent(technique))
        .then(function(r) { return r.json(); })
        .then(function(data) {
            renderMitreTimeline(data);
        })
        .catch(function(err) {
            console.error('[FASE 9] Errore fetch:', err);
            document.getElementById('mitre-drilldown-content').innerHTML = 
                '<div style="text-align:center; padding: 40px; color: #f85149;">❌ Errore: ' + err.message + '</div>';
        });
}

function createMitreModal() {
    var modalHtml = '<div id="mitre-drilldown-modal" style="display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.7); z-index:10000; justify-content:center; align-items:center;">';
    modalHtml += '<div style="background:#1f2937; border-radius:8px; width:90%; max-width:900px; max-height:85vh; display:flex; flex-direction:column; box-shadow:0 10px 40px rgba(0,0,0,0.5);">';
    
    // Header
    modalHtml += '<div style="padding:16px 20px; border-bottom:1px solid #374151; display:flex; justify-content:space-between; align-items:center;">';
    modalHtml += '<h3 id="mitre-drilldown-title" style="margin:0; color:#e5e7eb; font-size:1.2em;">🎯 MITRE Drill-Down</h3>';
    modalHtml += '<button onclick="closeMitreDrilldown()" style="background:none; border:none; color:#9ca3af; font-size:1.5em; cursor:pointer; line-height:1;">✕</button>';
    modalHtml += '</div>';
    
    // Contenuto scrollabile
    modalHtml += '<div id="mitre-drilldown-content" style="padding:20px; overflow-y:auto; flex:1;"></div>';
    
    modalHtml += '</div>';
    modalHtml += '</div>';
    
    document.body.insertAdjacentHTML('beforeend', modalHtml);
}

function renderMitreTimeline(data) {
    var container = document.getElementById('mitre-drilldown-content');
    
    var html = '';
    
    // Header con statistiche
    html += '<div style="background:rgba(59,130,246,0.1); border:1px solid rgba(59,130,246,0.3); border-radius:6px; padding:12px; margin-bottom:20px;">';
    html += '<div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:12px;">';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">Totale Eventi</div><div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + data.total_events + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">IP Unici</div><div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + data.unique_ips + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">Porte Toccate</div><div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + data.ports_touched.length + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">Giorni Attivi</div><div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + Object.keys(data.daily_stats).length + '</div></div>';
    html += '</div>';
    
    // IP unici
    if (data.unique_ips_list && data.unique_ips_list.length > 0) {
        html += '<div style="margin-top:10px; padding-top:10px; border-top:1px solid rgba(255,255,255,0.1);">';
        html += '<div style="color:#6b7280; font-size:0.75em; margin-bottom:4px;">🌐 IP Coinvolti</div>';
        html += '<div style="display:flex; flex-wrap:wrap; gap:6px;">';
        data.unique_ips_list.forEach(function(ip) {
            html += '<span style="background:rgba(139,92,246,0.2); color:#a78bfa; padding:2px 8px; border-radius:4px; font-size:0.75em; font-family:monospace;">' + ip + '</span> <span id="mitre-rep-' + ip.replace(/\./g, '-') + '"></span>';
        });
        html += '</div></div>';
    }
    
    // Porte toccate
    if (data.ports_touched && data.ports_touched.length > 0) {
        html += '<div style="margin-top:10px; padding-top:10px; border-top:1px solid rgba(255,255,255,0.1);">';
        html += '<div style="color:#6b7280; font-size:0.75em; margin-bottom:4px;">🚪 Porte Toccate</div>';
        html += '<div style="display:flex; flex-wrap:wrap; gap:6px;">';
        data.ports_touched.forEach(function(port) {
            html += '<span style="background:rgba(59,130,246,0.2); color:#3b82f6; padding:2px 8px; border-radius:4px; font-size:0.75em; font-family:monospace;">:' + port + '</span>';
        });
        html += '</div></div>';
    }
    
    html += '</div>';
    
    // Grafico Chart.js
    html += '<div style="background:#1a1a1a; border:1px solid #333; border-radius:6px; padding:16px; margin-bottom:20px;">';
    html += '<h4 style="color:#e5e7eb; margin:0 0 12px 0; font-size:1em;">📈 Attacchi per Giorno</h4>';
    html += '<canvas id="mitre-timeline-chart" style="max-height:250px;"></canvas>';
    html += '</div>';
    
    // Timeline eventi
    html += '<div style="background:#1a1a1a; border:1px solid #333; border-radius:6px; padding:16px;">';
    html += '<h4 style="color:#e5e7eb; margin:0 0 12px 0; font-size:1em;">📋 Timeline Eventi</h4>';
    
    html += '<div style="max-height:300px; overflow-y:auto;">';
    
    data.events.forEach(function(event) {
        var borderLeft = event.type === 'canary' ? '3px solid #f85149' : '3px solid #3b82f6';
        var bg = event.type === 'canary' ? 'rgba(248,81,73,0.1)' : 'rgba(255,255,255,0.03)';
        
        html += '<div style="background:' + bg + '; border-left:' + borderLeft + '; border-radius:4px; padding:10px 12px; margin-bottom:8px;">';
        
        // Riga 1: timestamp + tipo
        html += '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">';
        html += '<span style="color:#9ca3af; font-size:0.75em; font-family:monospace;">' + formatTimestamp(event.timestamp) + '</span>';
        html += '<span style="font-size:0.8em; color:' + (event.type === 'canary' ? '#f85149' : '#3b82f6') + '; font-weight:600;">' + event.icon + ' ' + event.type.toUpperCase() + '</span>';
        html += '</div>';
        
        // Riga 2: descrizione
        html += '<div style="color:#e5e7eb; font-size:0.9em; margin-bottom:6px;">' + event.description + '</div>';
        
        // Riga 3: dettagli
        html += '<div style="display:flex; flex-wrap:wrap; gap:8px; font-size:0.75em;">';
        html += '<span style="color:#6b7280;">IP: <span style="color:#e5e7eb; font-family:monospace;">' + event.source_ip + '</span></span>';
        
        if (event.dest_port) {
            html += '<span style="color:#6b7280;">Porta: <span style="color:#3b82f6;">:' + event.dest_port + '</span></span>';
        }
        if (event.protocol) {
            html += '<span style="color:#6b7280;">Proto: <span style="color:#e5e7eb;">' + event.protocol + '</span></span>';
        }
        if (event.token_type) {
            html += '<span style="color:#6b7280;">Token: <span style="color:#e5e7eb;">' + event.token_type + '</span></span>';
        }
        
        html += '</div>';
        html += '</div>';
    });
    
    html += '</div>';
    html += '</div>';
    
    // Pulsante Export CSV
    html += '<div style="margin-top:20px; text-align:center;">';
    html += '<button onclick="exportMitreCSV(\'' + data.technique + '\')" style="background:#10b981; color:white; border:none; padding:10px 24px; border-radius:4px; cursor:pointer; font-weight:600;">📥 Export CSV</button>';
    html += '</div>';
    
    container.innerHTML = html;
    
    // Renderizza grafico Chart.js
    renderMitreChart(data.daily_stats);
    
    // FASE 11: Enrich IP reputation
    if (data.unique_ips_list) {
        data.unique_ips_list.forEach(function(ip) {
            getReputationBadge(ip, function(rep) {
                if (rep) {
                    var el = document.getElementById('mitre-rep-' + ip.replace(/\./g, '-'));
                    if (el) el.innerHTML = renderReputationBadge(rep);
                }
            });
        });
    }
}

function renderMitreChart(dailyStats) {
    var canvas = document.getElementById('mitre-timeline-chart');
    if (!canvas) return;
    
    var labels = Object.keys(dailyStats).sort();
    var values = labels.map(function(date) { return dailyStats[date]; });
    
    if (mitreChart) {
        mitreChart.destroy();
    }
    
    mitreChart = new Chart(canvas, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Attacchi',
                data: values,
                backgroundColor: 'rgba(59, 130, 246, 0.6)',
                borderColor: 'rgba(59, 130, 246, 1)',
                borderWidth: 2,
                borderRadius: 4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: true,
                    labels: { color: '#e5e7eb' }
                },
                tooltip: {
                    backgroundColor: '#1f2937',
                    titleColor: '#e5e7eb',
                    bodyColor: '#e5e7eb',
                    borderColor: '#374151',
                    borderWidth: 1
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { 
                        color: '#9ca3af',
                        stepSize: 1,
                        precision: 0
                    },
                    grid: { color: 'rgba(255,255,255,0.1)' }
                },
                x: {
                    ticks: { 
                        color: '#9ca3af',
                        maxRotation: 45,
                        minRotation: 0
                    },
                    grid: { color: 'rgba(255,255,255,0.05)' }
                }
            }
        }
    });
}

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

function exportMitreCSV(technique) {
    fetch('/api/deception/mitre-timeline/' + encodeURIComponent(technique))
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var csv = 'timestamp,type,source_ip,description\n';
            
            data.events.forEach(function(event) {
                var row = [
                    event.timestamp,
                    event.type,
                    event.source_ip,
                    '"' + event.description.replace(/"/g, '""') + '"'
                ];
                csv += row.join(',') + '\n';
            });
            
            var blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
            var link = document.createElement('a');
            var url = URL.createObjectURL(blob);
            link.setAttribute('href', url);
            link.setAttribute('download', 'mitre_' + technique + '_timeline.csv');
            link.style.visibility = 'hidden';
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
        })
        .catch(function(err) {
            console.error('[FASE 9] Errore export CSV:', err);
            alert('Errore durante l\'export CSV');
        });
}

function closeMitreDrilldown() {
    var modal = document.getElementById('mitre-drilldown-modal');
    if (modal) modal.style.display = 'none';
}

// Chiudi con ESC
document.addEventListener('keydown', function(e) {
    if (e.key === 'Escape') closeMitreDrilldown();
});

// Chiudi cliccando fuori
document.addEventListener('click', function(e) {
    var modal = document.getElementById('mitre-drilldown-modal');
    if (modal && e.target === modal) closeMitreDrilldown();
});

console.log('[FASE 9] MITRE Timeline Drill-Down caricato');
