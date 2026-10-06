// ============================================================
// HONEYPORTS FASE 16 - Cluster Detection UI
// ============================================================

var clusterData = null;
var clusterColors = {};

function initClusterDetection() {
    console.log('[FASE 16] Cluster Detection inizializzato');
    loadClusters();
}

function loadClusters() {
    console.log('[FASE 16] loadClusters chiamato');
    
    fetch('/api/deception/correlation-clusters', { credentials: 'same-origin' })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                clusterData = data;
                renderClusterPanel(data);
                applyClusterColors(data);
            } else {
                console.error('[FASE 16] Errore cluster detection:', data.error);
                document.getElementById('cluster-panel-content').innerHTML = 
                    '<div style="color:#f85149; padding:20px;">❌ Errore: ' + data.error + '</div>';
            }
        })
        .catch(err => {
            console.error('[FASE 16] Errore fetch clusters:', err);
        });
}

function renderClusterPanel(data) {
    var panel = document.getElementById('cluster-panel-content');
    if (!panel) return;
    
    var html = '';
    
    // Stats generali
    html += '<div style="display:grid; grid-template-columns:repeat(3, 1fr); gap:10px; margin-bottom:16px;">';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Total IPs</div>';
    html += '<div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + data.total_ips + '</div>';
    html += '</div>';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Clusters</div>';
    html += '<div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + data.total_clusters + '</div>';
    html += '</div>';
    html += '<div style="background:#1f2937; padding:12px; border-radius:6px; text-align:center;">';
    html += '<div style="color:#6b7280; font-size:0.75em;">Noise (outliers)</div>';
    html += '<div style="color:#e5e7eb; font-size:1.5em; font-weight:700;">' + data.noise_count + '</div>';
    html += '</div>';
    html += '</div>';
    
    // Lista cluster
    if (data.clusters.length === 0) {
        html += '<div style="color:#9ca3af; text-align:center; padding:20px;">Nessun cluster trovato (pattern troppo diversi)</div>';
    } else {
        html += '<div style="display:flex; flex-direction:column; gap:10px;">';
        
        data.clusters.forEach(function(cluster) {
            html += '<div style="background:#1f2937; border-left:4px solid ' + cluster.color + '; padding:12px; border-radius:6px; cursor:pointer; transition:all 0.2s;" onclick="highlightCluster(' + cluster.id + ')" onmouseover="this.style.transform=\'translateX(4px)\'" onmouseout="this.style.transform=\'translateX(0)\'">';
            
            html += '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">';
            html += '<div style="display:flex; align-items:center; gap:8px;">';
            html += '<span style="width:12px; height:12px; border-radius:50%; background:' + cluster.color + '; display:inline-block;"></span>';
            html += '<span style="color:#e5e7eb; font-weight:600;">' + cluster.name + '</span>';
            html += '</div>';
            html += '<span style="color:#6b7280; font-size:0.85em;">' + cluster.size + ' IP</span>';
            html += '</div>';
            
            html += '<div style="display:grid; grid-template-columns:repeat(2, 1fr); gap:8px; font-size:0.8em;">';
            html += '<div><span style="color:#6b7280;">Threat medio:</span> <span style="color:' + (cluster.avg_threat > 50 ? '#f85149' : '#f59e0b') + '; font-weight:600;">' + cluster.avg_threat + '</span></div>';
            html += '<div><span style="color:#6b7280;">Hits totali:</span> <span style="color:#e5e7eb;">' + cluster.total_hits + '</span></div>';
            html += '</div>';
            
            if (cluster.techniques && cluster.techniques.length > 0) {
                html += '<div style="margin-top:8px;">';
                html += '<span style="color:#6b7280; font-size:0.75em;">Tecniche:</span> ';
                cluster.techniques.slice(0, 3).forEach(function(t) {
                    html += '<span style="background:rgba(59,130,246,0.2); color:#3b82f6; padding:2px 6px; border-radius:3px; font-size:0.75em; margin-left:4px;">' + t + '</span>';
                });
                html += '</div>';
            }
            
            if (cluster.countries && cluster.countries.length > 0) {
                html += '<div style="margin-top:6px;">';
                html += '<span style="color:#6b7280; font-size:0.75em;">Paesi:</span> ';
                cluster.countries.slice(0, 3).forEach(function(c) {
                    var code = (cluster.country_codes && cluster.country_codes[c]) ? cluster.country_codes[c] : 'XX';
                    var flag = (typeof getCountryFlag === 'function') ? getCountryFlag(code) : '';
                    html += '<span style="color:#10b981; font-size:0.75em;">' + flag + ' ' + c + '</span> ';
                });
                html += '</div>';
            }
            
            html += '</div>';
        });
        
        html += '</div>';
    }
    
    // Noise IPs
    if (data.noise && data.noise.length > 0) {
        html += '<div style="margin-top:16px; padding:12px; background:#1f2937; border-radius:6px;">';
        html += '<div style="color:#6b7280; font-size:0.85em; margin-bottom:6px;">Noise (outliers - nessun pattern chiaro):</div>';
        html += '<div style="display:flex; flex-wrap:wrap; gap:6px;">';
        data.noise.slice(0, 5).forEach(function(ip) {
            html += '<span style="background:#374151; color:#9ca3af; padding:2px 8px; border-radius:4px; font-size:0.75em; font-family:monospace;">' + ip + '</span>';
        });
        if (data.noise.length > 5) {
            html += '<span style="color:#6b7280; font-size:0.75em;">+' + (data.noise.length - 5) + ' altri</span>';
        }
        html += '</div></div>';
    }
    
    // Bottone reset
    html += '<button id="btn-reset-cluster-highlight" style="width:100%; margin-top:12px; background:#6b7280; color:white; border:none; padding:10px; border-radius:4px; cursor:pointer; font-weight:600;">Reset evidenziazione</button>';
    
    panel.innerHTML = html;
    
    // Aggancio event listener al bottone Reset
    setTimeout(function() {
        var btnReset = document.getElementById('btn-reset-cluster-highlight');
        if (btnReset) {
            btnReset.addEventListener('click', function() {
                console.log('[FASE 16] Click su Reset evidenziazione');
                resetClusterHighlight();
                if (typeof showExportToast === 'function') {
                    showExportToast('Evidenziazione resettata');
                }
            });
            console.log('[FASE 16] Event listener Reset attaccato');
        }
    }, 100);
}

function applyClusterColors(data) {
    if (!graphState || !graphState.nodes) return;
    
    var ipToCluster = {};
    data.clusters.forEach(function(cluster) {
        cluster.ips.forEach(function(ip) {
            ipToCluster[ip] = cluster;
        });
    });
    
    data.clusters.forEach(function(cluster) {
        clusterColors[cluster.id] = cluster.color;
    });
    
    graphState.nodes.forEach(function(node) {
        if (node.type === 'ip') {
            var cluster = ipToCluster[node.label];
            if (cluster) {
                node.cluster_id = cluster.id;
                node.cluster_color = cluster.color;
                node.cluster_highlight = true;
            } else {
                node.cluster_id = null;
                node.cluster_highlight = false;
            }
        }
    });
    
    console.log('[FASE 16] Colori cluster applicati');
}

function highlightCluster(clusterId) {
    console.log('[FASE 16] Evidenzio cluster', clusterId);
    
    if (!clusterData) {
        console.error('[FASE 16] clusterData non disponibile');
        return;
    }
    
    var cluster = clusterData.clusters.find(function(c) { return c.id === clusterId; });
    if (!cluster) return;
    
    var clusterIPs = new Set(cluster.ips);
    
    if (graphState && graphState.g) {
        graphState.g.selectAll('g').each(function(d) {
            if (!d || !d.id) return;
            
            var isClusterMember = false;
            
            if (d.type === 'ip' && clusterIPs.has(d.label)) {
                isClusterMember = true;
            }
            
            d3.select(this)
                .transition()
                .duration(300)
                .style('opacity', isClusterMember ? 1 : 0.15);
        });
        
        graphState.g.selectAll('line').each(function(d) {
            if (!d || !d.source || !d.target) return;
            
            var sourceId = typeof d.source === 'object' ? d.source.id : d.source;
            var targetId = typeof d.target === 'object' ? d.target.id : d.target;
            
            var sourceNode = graphState.nodes.find(function(n) { return n.id === sourceId; });
            var targetNode = graphState.nodes.find(function(n) { return n.id === targetId; });
            
            var isClusterRelated = false;
            
            if (sourceNode && sourceNode.type === 'ip' && clusterIPs.has(sourceNode.label)) {
                isClusterRelated = true;
            }
            if (targetNode && targetNode.type === 'ip' && clusterIPs.has(targetNode.label)) {
                isClusterRelated = true;
            }
            
            d3.select(this)
                .transition()
                .duration(300)
                .style('opacity', isClusterRelated ? 0.8 : 0.05);
        });
    }
    
    if (typeof showExportToast === 'function') {
        showExportToast('Cluster ' + (clusterId + 1) + ' evidenziato (' + cluster.size + ' IP)');
    }
}

function resetClusterHighlight() {
    console.log('[FASE 16] Reset evidenziazione cluster');
    
    if (!graphState || !graphState.g) {
        console.error('[FASE 16] graphState.g non disponibile');
        return;
    }
    
    // Reset nodi
    graphState.g.selectAll('g')
        .interrupt()
        .transition()
        .duration(300)
        .style('opacity', 1);
    
    // Reset edges
    graphState.g.selectAll('line')
        .interrupt()
        .transition()
        .duration(300)
        .style('opacity', 0.6);
    
    console.log('[FASE 16] Reset completato');
}

// Espongo funzioni globalmente
window.loadClusters = loadClusters;
window.resetClusterHighlight = resetClusterHighlight;
window.highlightCluster = highlightCluster;

// Avvio
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function() {
        initClusterDetection();
        setupClusterButtons();
    });
} else {
    initClusterDetection();
    setupClusterButtons();
}

function setupClusterButtons() {
    console.log('[FASE 16] Setup event listener per bottoni');
    
    var btnRecalc = document.getElementById('btn-recalc-clusters');
    if (btnRecalc) {
        btnRecalc.addEventListener('click', function() {
            console.log('[FASE 16] Click su Ricalcola');
            if (typeof showExportToast === 'function') {
                showExportToast('Ricalcolo cluster in corso...');
            }
            loadClusters();
        });
        console.log('[FASE 16] Event listener Ricalcola attaccato');
    }
}

console.log('[FASE 16] Cluster Detection caricato');
