// ============================================================
// HONEYPORTS FASE 13 - Real-time Graph Updates via SSE
// ============================================================

var correlationSSE = null;
var graphState = {
    nodes: [],
    edges: [],
    simulation: null,
    svg: null,
    g: null,
    width: 0,
    height: 0
};

function initCorrelationSSE() {
    console.log('[FASE 13] Real-time Graph SSE inizializzato');
    
    // Chiudi eventuale connessione precedente
    if (correlationSSE) {
        correlationSSE.close();
    }
    
    correlationSSE = new EventSource('/api/deception/geo/sse');
    
    correlationSSE.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            
            // Ignora messaggi di connessione
            if (data.type === 'connected') {
                console.log('[FASE 13] SSE connesso:', data.message);
                return;
            }
            
            // Processa solo nuovi hit
            if (data.type === 'new_hit') {
                handleNewHit(data);
            }
        } catch (err) {
            console.error('[FASE 13] Errore parsing SSE:', err);
        }
    };
    
    correlationSSE.onerror = function(error) {
        console.log('[FASE 13] SSE disconnesso, riconnessione in 5s');
        setTimeout(initCorrelationSSE, 5000);
    };
}

function handleNewHit(hit) {
    console.log('[FASE 13] Nuovo hit ricevuto:', hit);

    // === SOAR INTEGRATION ===
    // Invia hit al SOAR Event Engine per decisione automatica
    fetch('/api/soar/process-hit', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({hit: hit})
    })
    .then(res => res.json())
    .then(data => {
        if (data.success) {
            console.log('[SOAR] Decisione:', data.decision, 'Azione:', data.action_taken);
        }
    })
    .catch(err => console.error('[SOAR] Errore process-hit:', err));

    
    // Verifica che il grafo sia inizializzato
    if (!graphState.svg || !graphState.simulation) {
        console.log('[FASE 13] Grafo non ancora inizializzato, skip');
        return;
    }
    
    const ip = hit.ip;
    const mitre = hit.details.mitre;
    const country = hit.country;
    const countryCode = hit.countryCode;
    
    let nodeAdded = false;
    let edgeAdded = false;
    
    // 1. Aggiungi nodo IP se non esiste
    let ipNode = graphState.nodes.find(n => n.type === 'ip' && n.label === ip);
    if (!ipNode) {
        ipNode = {
            id: 'ip_' + ip,
            type: 'ip',
            label: ip,
            count: 1,
            techniques: [mitre],
            ports: [hit.details.port],
            threat_level: 'unknown',
            threat_score: 0,
            color: '#6b7280',
            icon: '⚪',
            country: country,
            country_code: countryCode,
            radius: 10,
            x: graphState.width / 2 + (Math.random() - 0.5) * 100,
            y: graphState.height / 2 + (Math.random() - 0.5) * 100
        };
        graphState.nodes.push(ipNode);
        nodeAdded = true;
        console.log('[FASE 13] ➕ Nodo IP aggiunto:', ip);
    } else {
        // Aggiorna conteggio
        ipNode.count++;
        ipNode.radius = Math.max(8, Math.min(20, 8 + ipNode.count * 2));
        if (!ipNode.techniques.includes(mitre)) {
            ipNode.techniques.push(mitre);
        }
        if (!ipNode.ports.includes(hit.details.port)) {
            ipNode.ports.push(hit.details.port);
        }
        pulseNode(ipNode);
    }
    
    // 2. Aggiungi nodo MITRE se non esiste
    let mitreNode = graphState.nodes.find(n => n.type === 'mitre' && n.label === mitre);
    if (!mitreNode) {
        mitreNode = {
            id: 'mitre_' + mitre,
            type: 'mitre',
            label: mitre,
            count: 1,
            unique_ips: 1,
            radius: 13,
            x: graphState.width / 2 + (Math.random() - 0.5) * 100,
            y: graphState.height / 2 + (Math.random() - 0.5) * 100
        };
        graphState.nodes.push(mitreNode);
        nodeAdded = true;
        console.log('[FASE 13] ➕ Nodo MITRE aggiunto:', mitre);
    } else {
        mitreNode.count++;
        mitreNode.unique_ips = graphState.nodes.filter(n => 
            n.type === 'ip' && n.techniques.includes(mitre)
        ).length;
        pulseNode(mitreNode);
    }
    
    // 3. Aggiungi nodo Country se non esiste
    let countryNode = graphState.nodes.find(n => n.type === 'country' && n.label === country);
    if (!countryNode && country !== 'Unknown') {
        countryNode = {
            id: 'country_' + countryCode,
            type: 'country',
            label: country,
            country_code: countryCode,
            count: 1,
            radius: 12,
            x: graphState.width / 2 + (Math.random() - 0.5) * 100,
            y: graphState.height / 2 + (Math.random() - 0.5) * 100
        };
        graphState.nodes.push(countryNode);
        nodeAdded = true;
        console.log('[FASE 13] ➕ Nodo Country aggiunto:', country);
    } else if (countryNode) {
        countryNode.count++;
        pulseNode(countryNode);
    }
    
    // 4. Aggiungi edge IP→MITRE se non esiste
    let edgeMitre = graphState.edges.find(e => 
        e.source === ipNode.id && e.target === mitreNode.id
    );
    if (!edgeMitre) {
        edgeMitre = {
            source: ipNode.id,
            target: mitreNode.id,
            type: 'uses_technique',
            weight: 1
        };
        graphState.edges.push(edgeMitre);
        edgeAdded = true;
        console.log('[FASE 13] 🔗 Edge IP→MITRE aggiunto');
    } else {
        edgeMitre.weight++;
    }
    
    // 5. Aggiungi edge IP→Country se non esiste
    if (countryNode) {
        let edgeCountry = graphState.edges.find(e => 
            e.source === ipNode.id && e.target === countryNode.id
        );
        if (!edgeCountry) {
            edgeCountry = {
                source: ipNode.id,
                target: countryNode.id,
                type: 'located_in',
                weight: 1
            };
            graphState.edges.push(edgeCountry);
            edgeAdded = true;
            console.log('[FASE 13] 🔗 Edge IP→Country aggiunto');
        } else {
            edgeCountry.weight++;
        }
    }
    
    // Aggiorna grafo D3
    if (nodeAdded || edgeAdded) {
        updateGraph();
        updateStats();
    }
}

function pulseNode(node) {
    // Trova l'elemento SVG del nodo e applica animazione pulse
    const nodeElements = graphState.g.selectAll('g').filter(d => d.id === node.id);
    
    nodeElements.transition()
        .duration(200)
        .attr('transform', d => `translate(${d.x},${d.y}) scale(1.3)`)
        .transition()
        .duration(200)
        .attr('transform', d => `translate(${d.x},${d.y}) scale(1)`);
}

function updateGraph() {
    console.log('[FASE 13] 🔄 Aggiornamento grafo:', graphState.nodes.length, 'nodi,', graphState.edges.length, 'edges');
    
    // Aggiorna force simulation
    graphState.simulation.nodes(graphState.nodes);
    graphState.simulation.force('link').links(graphState.edges);
    
    // Rimuovi tutti gli elementi esistenti
    graphState.g.selectAll('*').remove();
    
    // Ricrea edges
    var link = graphState.g.append('g')
        .selectAll('line')
        .data(graphState.edges)
        .enter()
        .append('line')
        .attr('stroke', '#374151')
        .attr('stroke-width', function(d) { return Math.min(3, d.weight); })
        .attr('stroke-opacity', 0.6);
    
    // Ricrea nodes
    var node = graphState.g.append('g')
        .selectAll('g')
        .data(graphState.nodes)
        .enter()
        .append('g')
        .call(d3.drag()
            .on('start', dragStarted)
            .on('drag', dragged)
            .on('end', dragEnded));
    
    // Nodi IP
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
    
    node.filter(function(d) { return d.type === 'ip'; })
        .append('text')
        .attr('text-anchor', 'middle')
        .attr('dominant-baseline', 'central')
        .attr('fill', 'white')
        .attr('font-size', '12px')
        .style('pointer-events', 'none')
        .text(function(d) { return d.icon || '⚪'; });
    
    // Nodi MITRE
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
    
    node.filter(function(d) { return d.type === 'mitre'; })
        .append('text')
        .attr('text-anchor', 'middle')
        .attr('dominant-baseline', 'central')
        .attr('fill', 'white')
        .attr('font-size', '10px')
        .attr('font-weight', 'bold')
        .style('pointer-events', 'none')
        .text(function(d) { return d.label; });
    
    // Nodi Country
    node.filter(function(d) { return d.type === 'country'; })
        .append('path')
        .attr('d', d3.symbol().type(d3.symbolDiamond).size(function(d) { return d.radius * d.radius * 3; }))
        .attr('fill', '#10b981')
        .attr('stroke', '#fff')
        .attr('stroke-width', 2)
        .style('cursor', 'pointer');
    
    node.filter(function(d) { return d.type === 'country'; })
        .append('text')
        .attr('text-anchor', 'middle')
        .attr('dominant-baseline', 'central')
        .attr('fill', 'white')
        .attr('font-size', '14px')
        .style('pointer-events', 'none')
        .text(function(d) { return getCountryFlag(d.country_code); });
    
    // Tooltip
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
    
    // Aggiorna tick handler
    graphState.simulation.on('tick', function() {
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
    
    // Restart simulation
    graphState.simulation.alpha(0.3).restart();
}

function updateStats() {
    const ipCount = graphState.nodes.filter(n => n.type === 'ip').length;
    const mitreCount = graphState.nodes.filter(n => n.type === 'mitre').length;
    const countryCount = graphState.nodes.filter(n => n.type === 'country').length;
    
    document.getElementById('correlation-total-nodes').textContent = graphState.nodes.length;
    document.getElementById('correlation-total-edges').textContent = graphState.edges.length;
    document.getElementById('correlation-ip-count').textContent = ipCount;
}

function dragStarted(event, d) {
    if (!event.active) graphState.simulation.alphaTarget(0.3).restart();
    d.fx = d.x;
    d.fy = d.y;
}

function dragged(event, d) {
    d.fx = event.x;
    d.fy = event.y;
}

function dragEnded(event, d) {
    if (!event.active) graphState.simulation.alphaTarget(0);
    d.fx = null;
    d.fy = null;
}

// Hook su funzione renderCorrelationGraph di FASE 12
var originalRenderCorrelationGraph = renderCorrelationGraph;
renderCorrelationGraph = function(data) {
    originalRenderCorrelationGraph(data);
    
    // Salva stato grafo per aggiornamenti real-time
    graphState.nodes = data.nodes;
    graphState.edges = data.edges;
    graphState.svg = d3.select('#correlation-svg');
    graphState.g = graphState.svg.select('g');
    graphState.simulation = correlationSimulation;
    
    const container = document.getElementById('correlation-graph-container');
    graphState.width = container.clientWidth;
    graphState.height = 500;
    
    console.log('[FASE 13] ✅ Stato grafo salvato, pronto per aggiornamenti real-time');
    
    // Avvia SSE dopo che il grafo è inizializzato
    initCorrelationSSE();
};

console.log('[FASE 13] Real-time Graph Updates caricato');

function simulateRandomHit() {
    console.log('[FASE 13] Simulazione hit casuale...');
    
    fetch('/api/deception/honeyports/simulate-random', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'}
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            console.log('[FASE 13] ✅', data.message);
            // Il SSE dovrebbe catturare l'hit e aggiornare il grafo
        } else {
            console.error('[FASE 13] ❌ Errore:', data.error);
            alert('Errore: ' + data.error);
        }
    })
    .catch(err => {
        console.error('[FASE 13] ❌ Errore fetch:', err);
        alert('Errore: ' + err.message);
    });
}
