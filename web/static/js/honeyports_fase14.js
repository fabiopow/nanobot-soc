// ============================================================
// HONEYPORTS FASE 14 - Interactive Graph Filters
// ============================================================

var graphFilters = {
    threatLevel: 'all',
    country: 'all',
    searchIP: ''
};

function initGraphFilters() {
    console.log('[FASE 14] Filtri interattivi inizializzati');
    
    // Hook su renderCorrelationGraph per applicare filtri dopo rendering
    var originalRender = window.renderCorrelationGraph;
    window.renderCorrelationGraph = function(data) {
        originalRender(data);
        setTimeout(populateFilterDropdowns, 500);
        applyGraphFilters();
    };
}

function populateFilterDropdowns() {
    if (!graphState || !graphState.nodes) return;
    
    // Country dropdown
    var countrySelect = document.getElementById('filter-country');
    if (countrySelect) {
        var countriesMap = new Map();
        graphState.nodes.filter(n => n.type === 'ip' && n.country).forEach(n => {
            if (!countriesMap.has(n.country)) {
                countriesMap.set(n.country, n.country_code || 'XX');
            }
        });
        
        var currentVal = countrySelect.value;
        countrySelect.innerHTML = '<option value="all">🌍 Tutti i paesi</option>';
        Array.from(countriesMap.keys()).sort().forEach(country => {
            var code = countriesMap.get(country);
            var flag = (typeof getCountryFlag === 'function') ? getCountryFlag(code) : '🏴';
            countrySelect.innerHTML += `<option value="${country}">${flag} ${country}</option>`;
        });
        countrySelect.value = currentVal || 'all';
    }
}

function updateFilter(type, value) {
    console.log(`[FASE 14] Filtro aggiornato: ${type} = ${value}`);
    graphFilters[type] = value;
    applyGraphFilters();
}

function applyGraphFilters() {
    if (!graphState || !graphState.g) {
        console.log('[FASE 14] Grafo non pronto, skip filtri');
        return;
    }
    
    console.log('[FASE 14] Applicazione filtri:', graphFilters);
    
    // Trova nodi IP che matchano i filtri
    var matchingIPs = new Set();
    
    graphState.nodes.forEach(node => {
        if (node.type !== 'ip') return;
        
        var match = true;
        
        // Filtro threat level
        if (graphFilters.threatLevel !== 'all' && node.threat_level !== graphFilters.threatLevel) {
            match = false;
        }
        
        // Filtro country
        if (graphFilters.country !== 'all' && node.country !== graphFilters.country) {
            match = false;
        }
        
        // Filtro search IP
        if (graphFilters.searchIP && !node.label.includes(graphFilters.searchIP)) {
            match = false;
        }
        
        if (match) {
            matchingIPs.add(node.id);
        }
    });
    
    // Se nessun filtro attivo, mostra tutto
    var noFilters = graphFilters.threatLevel === 'all' && 
                    graphFilters.country === 'all' && 
                    graphFilters.searchIP === '';
    
    if (noFilters) {
        graphState.nodes.forEach(n => matchingIPs.add(n.id));
    }
    
    // Trova nodi MITRE e Country collegati agli IP matching
    graphState.edges.forEach(edge => {
        var sourceId = typeof edge.source === 'object' ? edge.source.id : edge.source;
        var targetId = typeof edge.target === 'object' ? edge.target.id : edge.target;
        
        // Se IP source matcha, mostra anche target (MITRE/Country)
        if (matchingIPs.has(sourceId)) {
            matchingIPs.add(targetId);
        }
        // Se IP target matcha, mostra anche source
        if (matchingIPs.has(targetId)) {
            matchingIPs.add(sourceId);
        }
    });
    
    // Applica visibilità ai nodi
    graphState.g.selectAll('g').each(function(d) {
        // Skip se d è undefined (gruppi senza dati)
        if (!d || !d.id) return;
        
        var isVisible = matchingIPs.has(d.id);
        d3.select(this)
            .transition()
            .duration(300)
            .style('opacity', isVisible ? 1 : 0.1);
    });
    
    // Applica visibilità agli edges
    graphState.g.selectAll('line').each(function(d) {
        // Skip se d è undefined
        if (!d || !d.source || !d.target) return;
        
        var sourceId = typeof d.source === 'object' ? d.source.id : d.source;
        var targetId = typeof d.target === 'object' ? d.target.id : d.target;
        
        var isVisible = matchingIPs.has(sourceId) && matchingIPs.has(targetId);
        
        d3.select(this)
            .transition()
            .duration(300)
            .style('opacity', isVisible ? 0.6 : 0.05);
    });
    
    // Aggiorna contatori
    updateFilterStats(matchingIPs.size, graphState.nodes.length);
}

function updateFilterStats(visibleCount, totalCount) {
    var filterStats = document.getElementById('filter-stats');
    if (filterStats) {
        if (visibleCount === totalCount) {
            filterStats.innerHTML = `<span style="color:#10b981;">✅ Mostrando tutti i ${totalCount} nodi</span>`;
        } else {
            filterStats.innerHTML = `<span style="color:#f59e0b;">🔍 ${visibleCount} di ${totalCount} nodi visibili</span>`;
        }
    }
}

function resetFilters() {
    console.log('[FASE 14] Reset filtri');
    
    graphFilters = {
        threatLevel: 'all',
        country: 'all',
        searchIP: ''
    };
    
    document.getElementById('filter-threat').value = 'all';
    document.getElementById('filter-country').value = 'all';
    document.getElementById('filter-search').value = '';
    
    applyGraphFilters();
}

// Avvio
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initGraphFilters);
} else {
    initGraphFilters();
}

console.log('[FASE 14] Filtri interattivi caricato');
