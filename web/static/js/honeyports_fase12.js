// ============================================================
// HONEYPORTS FASE 12 - Attack Correlation Graph (D3.js)
// ============================================================

var correlationSvg = null;
var correlationSimulation = null;

function initCorrelationGraph() {
    console.log('[FASE 12] Correlation Graph inizializzato');
    loadCorrelationGraph();
}

function loadCorrelationGraph() {
    console.log('[FASE 12] loadCorrelationGraph() chiamata');
    
    if (typeof d3 === 'undefined') {
        console.error('[FASE 12] ❌ D3.js NON caricato!');
        document.getElementById('correlation-graph-container').innerHTML =
            '<div style="text-align:center; color:#f85149; padding:40px;">❌ D3.js non caricato</div>';
        return;
    }
    
    console.log('[FASE 12] ✅ D3.js disponibile, versione:', d3.version);
    
    var container = document.getElementById('correlation-graph-container');
    if (!container) {
        console.error('[FASE 12] ❌ Container non trovato');
        return;
    }
    
    console.log('[FASE 12] Container dimensioni:', container.clientWidth, 'x', container.clientHeight);
    
    fetch('/api/deception/correlation-graph')
        .then(function(r) { 
            console.log('[FASE 12] API response status:', r.status);
            return r.json(); 
        })
        .then(function(data) {
            console.log('[FASE 12] ✅ Dati ricevuti:', data.stats.total_nodes, 'nodi');
            renderCorrelationGraph(data);
        })
        .catch(function(err) {
            console.error('[FASE 12] ❌ Errore load graph:', err);
            document.getElementById('correlation-graph-container').innerHTML =
                '<div style="text-align:center; color:#f85149; padding:40px;">❌ Errore: ' + err.message + '</div>';
        });
}

function renderCorrelationGraph(data) {
    console.log('[FASE 12] renderCorrelationGraph() chiamata con', data.nodes.length, 'nodi');
    
    try {
        var container = document.getElementById('correlation-graph-container');
        console.log('[FASE 12] Container trovato, width:', container.clientWidth);
        
        var width = container.clientWidth || 800;
        var height = 500;
        
        // Aggiorna stats
        document.getElementById('correlation-total-nodes').textContent = data.stats.total_nodes || 0;
        document.getElementById('correlation-total-edges').textContent = data.stats.total_edges || 0;
        document.getElementById('correlation-ip-count').textContent = data.stats.ip_nodes || 0;
        
        if (!data.nodes || data.nodes.length === 0) {
            container.innerHTML = '<div style="text-align:center; color:#9ca3af; padding:40px;">Nessun dato disponibile</div>';
            return;
        }
        
        console.log('[FASE 12] Pulizia container (rimuovo testo caricamento + SVG precedente)');
        // Rimuove tutto il contenuto del container (testo "Caricamento..." + SVG precedenti)
        container.innerHTML = '';
        
        console.log('[FASE 12] Creazione SVG', width, 'x', height);
        var svg = d3.select(container)
            .append('svg')
            .attr('id', 'correlation-svg')
            .attr('width', width)
            .attr('height', height)
            .style('background', '#0a0a0a')
            .style('border-radius', '8px');
        
        // Zoom
        var zoom = d3.zoom()
            .scaleExtent([0.5, 4])
            .on('zoom', function(event) {
                g.attr('transform', event.transform);
            });
        
        console.log('[FASE 12] Zoom abilitato');
        svg.call(zoom);
        
        console.log('[FASE 12] Gruppo g creato');
        var g = svg.append('g');
        
        console.log('[FASE 12] Creazione force simulation con', data.nodes.length, 'nodi');
        correlationSimulation = d3.forceSimulation(data.nodes)
            .force('link', d3.forceLink(data.edges).id(function(d) { return d.id; }).distance(80))
            .force('charge', d3.forceManyBody().strength(-300))
            .force('center', d3.forceCenter(width / 2, height / 2))
            .force('collision', d3.forceCollide().radius(function(d) { return d.radius + 5; }));
        
        // Edges
        var link = g.append('g')
            .selectAll('line')
            .data(data.edges)
            .enter()
            .append('line')
            .attr('stroke', '#374151')
            .attr('stroke-width', function(d) { return Math.min(3, d.weight); })
            .attr('stroke-opacity', 0.6);
        
        // Nodes
        var node = g.append('g')
            .selectAll('g')
            .data(data.nodes)
            .enter()
            .append('g')
            .call(d3.drag()
                .on('start', dragStarted)
                .on('drag', dragged)
                .on('end', dragEnded));
        
        // Cerchi per nodi IP
        node.filter(function(d) { return d.type === 'ip'; })
            .append('circle')
            .attr('r', function(d) { return d.radius; })
            .attr('fill', function(d) { return d.color || '#6b7280'; })
            .attr('stroke', '#fff')
            .attr('stroke-width', 2)
            .style('cursor', 'pointer')
            .on('click', function(event, d) {
                openIPDetails(d);
            });
        
        // Icona dentro nodo IP
        node.filter(function(d) { return d.type === 'ip'; })
            .append('text')
            .attr('text-anchor', 'middle')
            .attr('dominant-baseline', 'central')
            .attr('fill', 'white')
            .attr('font-size', '12px')
            .style('pointer-events', 'none')
            .text(function(d) { return d.icon || '⚪'; });
        
        // Rettangoli per nodi MITRE
        node.filter(function(d) { return d.type === 'mitre'; })
            .append('rect')
            .attr('x', function(d) { return -d.radius; })
            .attr('y', function(d) { return -d.radius * 0.6; })
            .attr('width', function(d) { return d.radius * 2; })
            .attr('height', function(d) { return d.radius * 1.2; })
            .attr('rx', 4)
            .attr('fill', '#3b82f6')
            .attr('stroke', '#fff')
            .attr('stroke-width', 2)
            .style('cursor', 'pointer')
            .on('click', function(event, d) {
                openMitreDrilldown(d.label);
            });
        
        // Testo dentro nodo MITRE
        node.filter(function(d) { return d.type === 'mitre'; })
            .append('text')
            .attr('text-anchor', 'middle')
            .attr('dominant-baseline', 'central')
            .attr('fill', 'white')
            .attr('font-size', '10px')
            .attr('font-weight', 'bold')
            .style('pointer-events', 'none')
            .text(function(d) { return d.label; });
        
        // Esagoni per nodi Country
        node.filter(function(d) { return d.type === 'country'; })
            .append('path')
            .attr('d', d3.symbol().type(d3.symbolDiamond).size(function(d) { return d.radius * d.radius * 3; }))
            .attr('fill', '#10b981')
            .attr('stroke', '#fff')
            .attr('stroke-width', 2)
            .style('cursor', 'pointer');
        
        // Flag emoji dentro nodo Country
        node.filter(function(d) { return d.type === 'country'; })
            .append('text')
            .attr('text-anchor', 'middle')
            .attr('dominant-baseline', 'central')
            .attr('fill', 'white')
            .attr('font-size', '14px')
            .style('pointer-events', 'none')
            .text(function(d) { return getCountryFlag(d.country_code); });
        
        // Tooltip on hover
        node.append('title')
            .text(function(d) {
                if (d.type === 'ip') {
                    return d.label + '\n' +
                           'Threat: ' + d.threat_level + ' (' + d.threat_score + ')\n' +
                           'Country: ' + d.country + '\n' +
                           'Hits: ' + d.count;
                } else if (d.type === 'mitre') {
                    return 'MITRE: ' + d.label + '\n' +
                           'Hits: ' + d.count + '\n' +
                           'Unique IPs: ' + d.unique_ips;
                } else {
                    return d.label + '\nHits: ' + d.count;
                }
            });
        
        // Update positions
        correlationSimulation.on('tick', function() {
            link
                .attr('x1', function(d) { return d.source.x; })
                .attr('y1', function(d) { return d.source.y; })
                .attr('x2', function(d) { return d.target.x; })
                .attr('y2', function(d) { return d.target.y; });
            
            node
                .attr('transform', function(d) {
                    return 'translate(' + d.x + ',' + d.y + ')';
                });
        });
        
        // Funzioni drag
        function dragStarted(event, d) {
            if (!event.active) correlationSimulation.alphaTarget(0.3).restart();
            d.fx = d.x;
            d.fy = d.y;
        }
        
        function dragged(event, d) {
            d.fx = event.x;
            d.fy = event.y;
        }
        
        function dragEnded(event, d) {
            if (!event.active) correlationSimulation.alphaTarget(0);
            d.fx = null;
            d.fy = null;
        }
        
        console.log('[FASE 12] ✅ Rendering completato con successo');
        
    } catch (error) {
        console.error('[FASE 12] ❌ Errore in renderCorrelationGraph:', error);
        console.error('[FASE 12] Stack:', error.stack);
        var container = document.getElementById('correlation-graph-container');
        if (container) {
            container.innerHTML = '<div style="text-align:center; color:#f85149; padding:40px;">❌ Errore rendering: ' + error.message + '</div>';
        }
    }
}

function openIPDetails(node) {
    var modal = document.getElementById('ip-details-modal');
    if (!modal) {
        createIPDetailsModal();
        modal = document.getElementById('ip-details-modal');
    }
    
    modal.style.display = 'flex';
    document.getElementById('ip-details-title').textContent = '🌐 IP: ' + node.label;
    
    var html = '';
    
    html += '<div style="background:' + node.color + '20; border-left:4px solid ' + node.color + '; padding:12px; margin-bottom:16px; border-radius:4px;">';
    html += '<div style="display:flex; justify-content:space-between; align-items:center;">';
    html += '<div style="font-weight:700; color:' + node.color + ';">' + node.icon + ' ' + node.threat_level.toUpperCase() + '</div>';
    html += '<div style="font-size:1.5em; font-weight:700; color:' + node.color + ';">' + node.threat_score + '</div>';
    html += '</div>';
    html += '</div>';
    
    html += '<div style="display:grid; grid-template-columns:repeat(2, 1fr); gap:12px;">';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">Country</div><div style="color:#e5e7eb; font-weight:600;">' + getCountryFlag(node.country_code) + ' ' + node.country + '</div></div>';
    html += '<div><div style="color:#6b7280; font-size:0.75em;">Total Hits</div><div style="color:#e5e7eb; font-weight:600;">' + node.count + '</div></div>';
    
    if (node.techniques && node.techniques.length > 0) {
        html += '<div style="grid-column:1/-1;"><div style="color:#6b7280; font-size:0.75em;">MITRE Techniques</div>';
        html += '<div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:4px;">';
        node.techniques.forEach(function(t) {
            html += '<span data-mitre-technique="' + t + '" onclick="openMitreDrilldown(\'' + t + '\')" style="background:rgba(59,130,246,0.2); color:#3b82f6; padding:4px 8px; border-radius:4px; font-size:0.8em; cursor:pointer;">' + t + '</span>';
        });
        html += '</div></div>';
    }
    
    if (node.ports && node.ports.length > 0) {
        html += '<div style="grid-column:1/-1;"><div style="color:#6b7280; font-size:0.75em;">Ports Targeted</div>';
        html += '<div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:4px;">';
        node.ports.forEach(function(p) {
            html += '<span style="background:rgba(245,158,11,0.2); color:#f59e0b; padding:4px 8px; border-radius:4px; font-size:0.8em; font-family:monospace;">:' + p + '</span>';
        });
        html += '</div></div>';
    }
    
    html += '</div>';
    
    html += '<div style="display:flex; gap:8px; margin-top:20px;">';
    html += '<button onclick="filterByIP(\'' + node.label + '\')" style="flex:1; background:#3b82f6; color:white; border:none; padding:10px; border-radius:4px; cursor:pointer; font-weight:600;">🔍 Filtra Timeline</button>';
    html += '<button onclick="closeIPDetails()" style="background:#4b5563; color:white; border:none; padding:10px 20px; border-radius:4px; cursor:pointer; font-weight:600;">✕ Chiudi</button>';
    html += '</div>';
    
    document.getElementById('ip-details-content').innerHTML = html;
}

function createIPDetailsModal() {
    var modalHtml = '<div id="ip-details-modal" style="display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.7); z-index:10002; justify-content:center; align-items:center;">';
    modalHtml += '<div style="background:#1f2937; border-radius:8px; width:90%; max-width:500px; max-height:80vh; display:flex; flex-direction:column; box-shadow:0 10px 40px rgba(0,0,0,0.5);">';
    modalHtml += '<div style="padding:16px 20px; border-bottom:1px solid #374151; display:flex; justify-content:space-between; align-items:center;">';
    modalHtml += '<h3 id="ip-details-title" style="margin:0; color:#e5e7eb; font-size:1.2em;">🌐 IP Details</h3>';
    modalHtml += '<button onclick="closeIPDetails()" style="background:none; border:none; color:#9ca3af; font-size:1.5em; cursor:pointer; line-height:1;">✕</button>';
    modalHtml += '</div>';
    modalHtml += '<div id="ip-details-content" style="padding:20px; overflow-y:auto; flex:1;"></div>';
    modalHtml += '</div>';
    modalHtml += '</div>';
    
    document.body.insertAdjacentHTML('beforeend', modalHtml);
}

function closeIPDetails() {
    var modal = document.getElementById('ip-details-modal');
    if (modal) modal.style.display = 'none';
}

function filterByIP(ip) {
    closeIPDetails();
    
    var timelineSection = document.getElementById('honey-hits-section');
    if (timelineSection) {
        timelineSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
        
        setTimeout(function() {
            var rows = document.querySelectorAll('#honey-hits-tbody tr');
            rows.forEach(function(row) {
                var codeEl = row.querySelector('code');
                if (codeEl && codeEl.textContent === ip) {
                    row.style.background = 'rgba(59,130,246,0.2)';
                    row.style.border = '2px solid #3b82f6';
                } else {
                    row.style.background = '';
                    row.style.border = '';
                }
            });
        }, 500);
    }
}

function getCountryFlag(countryCode) {
    if (!countryCode || countryCode === 'XX') return '🏴';
    const codePoints = countryCode
        .toUpperCase()
        .split('')
        .map(char => 127397 + char.charCodeAt());
    return String.fromCodePoint(...codePoints);
}

// Avvio
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initCorrelationGraph);
} else {
    initCorrelationGraph();
}

console.log('[FASE 12] Correlation Graph caricato');
