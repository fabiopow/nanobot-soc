// ============================================================
// HONEYPORTS FASE 15 - Export Graph (PNG/SVG/JSON)
// ============================================================

function exportGraphPNG() {
    console.log('[FASE 15] Export PNG...');
    
    var svgElement = document.getElementById('correlation-svg');
    if (!svgElement) {
        alert('❌ Grafo non trovato');
        return;
    }
    
    // Clona SVG e aggiungi stili inline
    var svgClone = svgElement.cloneNode(true);
    svgClone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    
    // Aggiungi sfondo nero
    var bgRect = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bgRect.setAttribute('width', '100%');
    bgRect.setAttribute('height', '100%');
    bgRect.setAttribute('fill', '#0a0a0a');
    svgClone.insertBefore(bgRect, svgClone.firstChild);
    
    // Aggiungi stili inline per rendering corretto
    var style = document.createElement('style');
    style.textContent = `
        circle, rect, path { stroke: #fff; stroke-width: 2px; }
        text { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; fill: white; }
        line { stroke: #374151; stroke-opacity: 0.6; }
    `;
    svgClone.insertBefore(style, svgClone.firstChild);
    
    // Serializza SVG
    var serializer = new XMLSerializer();
    var svgString = serializer.serializeToString(svgClone);
    
    // Crea Blob URL
    var svgBlob = new Blob([svgString], { type: 'image/svg+xml;charset=utf-8' });
    var svgUrl = URL.createObjectURL(svgBlob);
    
    // Crea Image e disegna su Canvas
    var img = new Image();
    img.onload = function() {
        // Canvas ad alta risoluzione (2x)
        var scale = 2;
        var canvas = document.createElement('canvas');
        canvas.width = img.width * scale;
        canvas.height = img.height * scale;
        
        var ctx = canvas.getContext('2d');
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0);
        
        // Converti canvas a PNG e scarica
        canvas.toBlob(function(blob) {
            var link = document.createElement('a');
            link.download = 'correlation-graph-' + new Date().toISOString().slice(0,10) + '.png';
            link.href = URL.createObjectURL(blob);
            link.click();
            URL.revokeObjectURL(link.href);
            URL.revokeObjectURL(svgUrl);
            
            console.log('[FASE 15] ✅ PNG scaricato');
            showExportToast('📸 PNG scaricato');
        }, 'image/png');
    };
    
    img.onerror = function(err) {
        console.error('[FASE 15] ❌ Errore caricamento immagine SVG:', err);
        alert('Errore export PNG: impossibile convertire SVG');
        URL.revokeObjectURL(svgUrl);
    };
    
    img.src = svgUrl;
}

function exportGraphSVG() {
    console.log('[FASE 15] Export SVG...');
    
    var svgElement = document.getElementById('correlation-svg');
    if (!svgElement) {
        alert('❌ Grafo non trovato');
        return;
    }
    
    // Clona SVG per modifiche
    var svgClone = svgElement.cloneNode(true);
    
    // Aggiungi namespace
    svgClone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    svgClone.setAttribute('xmlns:xlink', 'http://www.w3.org/1999/xlink');
    
    // Aggiungi stile inline per rendering corretto
    var style = document.createElement('style');
    style.textContent = `
        circle, rect, path { stroke: #fff; stroke-width: 2px; }
        text { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; }
        line { stroke: #374151; stroke-opacity: 0.6; }
    `;
    svgClone.insertBefore(style, svgClone.firstChild);
    
    // Serializza SVG
    var serializer = new XMLSerializer();
    var svgString = serializer.serializeToString(svgClone);
    
    // Aggiungi XML declaration
    svgString = '<?xml version="1.0" encoding="UTF-8"?>\n' + svgString;
    
    // Crea blob e scarica
    var blob = new Blob([svgString], { type: 'image/svg+xml' });
    var link = document.createElement('a');
    link.download = 'correlation-graph-' + new Date().toISOString().slice(0,10) + '.svg';
    link.href = URL.createObjectURL(blob);
    link.click();
    URL.revokeObjectURL(link.href);
    
    console.log('[FASE 15] ✅ SVG scaricato');
    showExportToast('📄 SVG scaricato');
}

function exportGraphJSON() {
    console.log('[FASE 15] Export JSON...');
    
    if (!graphState || !graphState.nodes) {
        alert('❌ Dati grafo non disponibili');
        return;
    }
    
    // Prepara dati export
    var exportData = {
        metadata: {
            exported_at: new Date().toISOString(),
            total_nodes: graphState.nodes.length,
            total_edges: graphState.edges.length,
            ip_count: graphState.nodes.filter(n => n.type === 'ip').length,
            mitre_count: graphState.nodes.filter(n => n.type === 'mitre').length,
            country_count: graphState.nodes.filter(n => n.type === 'country').length
        },
        nodes: graphState.nodes.map(n => ({
            id: n.id,
            type: n.type,
            label: n.label,
            count: n.count,
            threat_level: n.threat_level,
            threat_score: n.threat_score,
            country: n.country,
            country_code: n.country_code,
            techniques: n.techniques || [],
            ports: n.ports || [],
            unique_ips: n.unique_ips
        })),
        edges: graphState.edges.map(e => ({
            source: typeof e.source === 'object' ? e.source.id : e.source,
            target: typeof e.target === 'object' ? e.target.id : e.target,
            type: e.type,
            weight: e.weight
        }))
    };
    
    // Converti a JSON formattato
    var jsonString = JSON.stringify(exportData, null, 2);
    
    // Crea blob e scarica
    var blob = new Blob([jsonString], { type: 'application/json' });
    var link = document.createElement('a');
    link.download = 'correlation-graph-' + new Date().toISOString().slice(0,10) + '.json';
    link.href = URL.createObjectURL(blob);
    link.click();
    URL.revokeObjectURL(link.href);
    
    console.log('[FASE 15] ✅ JSON scaricato');
    showExportToast('📊 JSON scaricato');
}

function showExportToast(message) {
    // Crea toast notification
    var toast = document.createElement('div');
    toast.style.cssText = `
        position: fixed;
        bottom: 20px;
        right: 20px;
        background: #10b981;
        color: white;
        padding: 12px 20px;
        border-radius: 8px;
        box-shadow: 0 4px 12px rgba(0,0,0,0.3);
        z-index: 10000;
        font-weight: 600;
        animation: slideInRight 0.3s ease-out;
    `;
    toast.textContent = message;
    
    document.body.appendChild(toast);
    
    // Rimuovi dopo 3 secondi
    setTimeout(function() {
        toast.style.animation = 'slideOutRight 0.3s ease-out';
        setTimeout(function() {
            toast.remove();
        }, 300);
    }, 3000);
}

console.log('[FASE 15] Export Graph caricato');

window.showExportToast = showExportToast;
