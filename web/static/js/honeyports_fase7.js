
// Theme Control per mappa Deception
var DeceptionThemeControl = L.Control.extend({
    options: {
        position: 'topright'
    },
    
    onAdd: function(map) {
        var container = L.DomUtil.create('div', 'leaflet-bar leaflet-control leaflet-control-theme');
        
        // Bottone giorno
        var dayBtn = L.DomUtil.create('a', '', container);
        dayBtn.href = '#';
        dayBtn.title = 'Tema Giorno';
        dayBtn.innerHTML = '☀️';
        dayBtn.style.width = '30px';
        dayBtn.style.height = '30px';
        dayBtn.style.lineHeight = '30px';
        dayBtn.style.fontSize = '16px';
        dayBtn.style.display = 'block';
        dayBtn.style.textDecoration = 'none';
        dayBtn.style.textAlign = 'center';
        dayBtn.style.backgroundColor = '#fff';
        dayBtn.style.borderBottom = '1px solid #ccc';
        
        // Bottone notte
        var nightBtn = L.DomUtil.create('a', '', container);
        nightBtn.href = '#';
        nightBtn.title = 'Tema Notte';
        nightBtn.innerHTML = '🌙';
        nightBtn.style.width = '30px';
        nightBtn.style.height = '30px';
        nightBtn.style.lineHeight = '30px';
        nightBtn.style.fontSize = '16px';
        nightBtn.style.display = 'block';
        nightBtn.style.textDecoration = 'none';
        nightBtn.style.textAlign = 'center';
        nightBtn.style.backgroundColor = '#fff';
        
        // Event listeners
        L.DomEvent.on(dayBtn, 'click', function(e) {
            L.DomEvent.preventDefault(e);
            switchDeceptionTheme('day');
        });
        
        L.DomEvent.on(nightBtn, 'click', function(e) {
            L.DomEvent.preventDefault(e);
            switchDeceptionTheme('night');
        });
        
        return container;
    }
});

function switchDeceptionTheme(theme) {
    console.log('[DECEPTION] Switch tema:', theme);
    
    if (!geoMap) {
        console.error('[DECEPTION] Mappa non inizializzata');
        return;
    }
    
    // Rimuovi tile layer corrente
    if (currentTileLayer) {
        geoMap.removeLayer(currentTileLayer);
    }
    
    // URL tiles
    var url;
    if (theme === 'day') {
        url = 'https://services.arcgisonline.com/arcgis/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}';
    } else {
        url = 'https://services.arcgisonline.com/arcgis/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}';
    }
    
    // Crea nuovo tile layer
    currentTileLayer = L.tileLayer(url, {
        maxZoom: 18,
        attribution: 'Tiles © Esri'
    }).addTo(geoMap);
    
    console.log('[DECEPTION] Tema cambiato a:', theme);
}

var currentTileLayer = null;

// ============================================================
// HONEYPORTS FASE 7 + FASE 8 - Geographic Heatmap + Real-Time Updates
// ============================================================

var geoMap = null;
var geoMarkers = [];
var geoSSE = null;
var processedIds = new Set();

function initGeoHeatmap() {
    var mapContainer = document.getElementById('geo-map');
    if (!mapContainer) {
        setTimeout(initGeoHeatmap, 1000);
        return;
    }
    
    if (mapContainer.offsetWidth === 0 || mapContainer.offsetHeight === 0) {
        setTimeout(initGeoHeatmap, 500);
        return;
    }
    
    try {
        geoMap = L.map('geo-map', {
            center: [20, 0],
            zoom: 2,
            minZoom: 2,
            maxZoom: 10,
            zoomControl: false
        });
    geoMap.addControl(new DeceptionThemeControl());
    L.control.zoom({ position: 'topright' }).addTo(geoMap);
        
        L.tileLayer('https://services.arcgisonline.com/arcgis/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}', {
            attribution: '© OpenStreetMap contributors © CARTO',
            subdomains: 'abcd',
            maxZoom: 20
        }).addTo(geoMap);
        
        setTimeout(function() {
            if (geoMap) geoMap.invalidateSize();
        }, 100);
        
        loadGeoData();
        
    } catch (error) {
        console.error('[FASE 7] Errore inizializzazione mappa:', error);
    }
}

function loadGeoData() {
    fetch('/api/deception/geo-stats')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            renderGeoData(data);
            initGeoSSE(); // Avvia SSE dopo il rendering iniziale
        })
        .catch(function(err) {
            console.error('[FASE 7] Errore fetch geo-stats:', err);
            document.getElementById('geo-country-list').innerHTML = 
                '<div style="color: #f85149; padding: 10px;">❌ Errore caricamento dati geografici</div>';
        });
}

function renderGeoData(data) {
    document.getElementById('geo-total-ips').textContent = data.total_ips || 0;
    document.getElementById('geo-total-countries').textContent = (data.country_stats || []).length;
    
    geoMarkers.forEach(function(m) { geoMap.removeLayer(m); });
    geoMarkers = [];
    processedIds.clear();
    
    var bounds = [];
    (data.locations || []).forEach(function(loc) {
        if (loc.lat === 0 && loc.lon === 0) return;
        
        var popupContent = createPopupContent(loc);
        
        var marker = L.marker([loc.lat, loc.lon])
            .addTo(geoMap)
            .bindPopup(popupContent);
        
        geoMarkers.push(marker);
        bounds.push([loc.lat, loc.lon]);
    });
    
    if (bounds.length > 0) {
        geoMap.fitBounds(bounds, { padding: [50, 50], maxZoom: 5 });
    }
    
    setTimeout(function() {
        if (geoMap) geoMap.invalidateSize();
    }, 200);
    
    renderCountryStats(data.country_stats || []);
}

function createPopupContent(loc) {
    var html = '<div style="min-width: 200px;">';
    html += '<div style="font-weight: 600; color: #3b82f6; margin-bottom: 8px;">';
    html += getFlagEmoji(loc.countryCode) + ' ' + loc.country + '</div>';
    html += '<div style="margin-bottom: 6px;"><strong>IP:</strong> <code>' + loc.ip + '</code> <span id="geo-rep-' + loc.ip + '"></span></div>';
    html += '<div style="margin-bottom: 6px;"><strong>Città:</strong> ' + loc.city + ', ' + loc.region + '</div>';
    html += '<div style="margin-bottom: 6px;"><strong>ISP:</strong> ' + loc.isp + '</div>';
    
    // FASE 11: Aggiungi threat score
    getReputationBadge(loc.ip, function(rep) {
        if (rep) {
            var repEl = document.getElementById('geo-rep-' + loc.ip);
            if (repEl) repEl.innerHTML = renderReputationBadge(rep);
            
            if (rep.reasons && rep.reasons.length > 0 && rep.score > 0) {
                var reasonsEl = document.getElementById('geo-reasons-' + loc.ip);
                if (reasonsEl) {
                    reasonsEl.innerHTML = '<div style="margin-top:8px; padding-top:8px; border-top:1px solid #374151;"><strong>⚠️ Threat Intel:</strong><br><small style="color:#9ca3af;">' + rep.reasons.join('<br>') + '</small></div>';
                }
            }
        }
    });
    
    html += '<div id="geo-reasons-' + loc.ip + '"></div>';
    html += '</div>';
    return html;
}

function renderCountryStats(stats) {
    var container = document.getElementById('geo-country-list');
    
    if (stats.length === 0) {
        container.innerHTML = '<div style="color: #9ca3af; text-align: center; padding: 20px;">Nessun dato geografico disponibile</div>';
        return;
    }
    
    var html = '';
    stats.forEach(function(stat) {
        html += '<div class="country-item" style="display: flex; justify-content: space-between; padding: 8px 12px; background: rgba(59,130,246,0.1); border-left: 3px solid #3b82f6; border-radius: 4px; margin-bottom: 8px; color: #e5e7eb;">';
        html += '<div><span style="font-size: 1.2em; margin-right: 8px;">' + getFlagEmoji(stat.countryCode) + '</span><span>' + stat.country + '</span></div>';
        html += '<span style="background: #3b82f6; color: white; padding: 2px 8px; border-radius: 12px; font-size: 0.8em; font-weight: 600;">' + stat.count + ' IP</span>';
        html += '</div>';
    });
    
    container.innerHTML = html;
}

function getFlagEmoji(countryCode) {
    if (!countryCode || countryCode === 'XX') return '🏴';
    const codePoints = countryCode
        .toUpperCase()
        .split('')
        .map(char => 127397 + char.charCodeAt());
    return String.fromCodePoint(...codePoints);
}

// ============================================================
// FASE 8: Real-Time Geo SSE
// ============================================================

function initGeoSSE() {
    if (geoSSE) {
        geoSSE.close();
    }
    
    geoSSE = new EventSource('/api/deception/geo/sse');
    
    geoSSE.addEventListener('message', function(event) {
        try {
            var data = JSON.parse(event.data);
            
            if (data.type === 'connected') {
                console.log('[FASE 8] Geo SSE connesso:', data.message);
                return;
            }
            
            if (data.type === 'new_hit') {
                handleNewHit(data);
            }
            
        } catch (err) {
            console.error('[FASE 8] Errore parsing SSE:', err);
        }
    });
    
    geoSSE.onerror = function(err) {
        console.error('[FASE 8] Errore SSE:', err);
        setTimeout(initGeoSSE, 5000); // Retry dopo 5s
    };
}

function handleNewHit(event) {
    var uniqueId = event.source + '_' + event.id;
    
    if (processedIds.has(uniqueId)) {
        return; // Già processato
    }
    processedIds.add(uniqueId);
    
    console.log('[FASE 8] Nuovo hit:', event.ip, 'da', event.country);
    
    // Mostra toast notification
    showToast('🔥 New hit from ' + event.country + ' (' + event.ip + ')');
    
    // Aggiungi marker animato
    addLiveMarker(event);
    
    // Aggiorna contatori
    updateCounters();
}

function addLiveMarker(event) {
    if (!geoMap) return;
    
    if (event.lat === 0 && event.lon === 0) return;
    
    var popupContent = '<div style="min-width: 200px;">';
    popupContent += '<div style="font-weight: 600; color: #f59e0b; margin-bottom: 8px;">';
    popupContent += '🔥 ' + getFlagEmoji(event.countryCode) + ' ' + event.country + '</div>';
    popupContent += '<div style="margin-bottom: 6px;"><strong>IP:</strong> <code>' + event.ip + '</code></div>';
    popupContent += '<div style="margin-bottom: 6px;"><strong>Città:</strong> ' + event.city + ', ' + event.region + '</div>';
    popupContent += '<div style="margin-bottom: 6px;"><strong>ISP:</strong> ' + event.isp + '</div>';
    popupContent += '<div style="margin-bottom: 6px;"><strong>Tipo:</strong> ' + event.icon + ' ' + event.source + '</div>';
    
    if (event.details) {
        if (event.details.port) {
            popupContent += '<div style="margin-bottom: 6px;"><strong>Porta:</strong> :' + event.details.port + ' (' + event.details.protocol + ')</div>';
        }
        if (event.details.token_type) {
            popupContent += '<div style="margin-bottom: 6px;"><strong>Token:</strong> ' + event.details.token_type + '</div>';
        }
        if (event.details.mitre && event.details.mitre !== 'N/A') {
            popupContent += '<div style="margin-bottom: 6px;"><strong>MITRE:</strong> ' + event.details.mitre + '</div>';
        }
    }
    
    popupContent += '</div>';
    
    // Crea marker con icona personalizzata animata
    var icon = L.divIcon({
        className: 'geo-marker-live',
        html: '<div style="background: #f59e0b; width: 20px; height: 20px; border-radius: 50%; border: 3px solid white; box-shadow: 0 0 10px rgba(245, 158, 11, 0.8); animation: pulse 2s infinite;">' + event.icon + '</div>',
        iconSize: [26, 26],
        iconAnchor: [13, 13]
    });
    
    var marker = L.marker([event.lat, event.lon], { icon: icon })
        .addTo(geoMap)
        .bindPopup(popupContent);
    
    geoMarkers.push(marker);
    
    // Apri popup automaticamente per 5 secondi
    marker.openPopup();
    setTimeout(function() {
        marker.closePopup();
    }, 5000);
    
    // Pan to marker se fuori vista
    if (!geoMap.getBounds().contains([event.lat, event.lon])) {
        geoMap.panTo([event.lat, event.lon], { animate: true, duration: 1 });
    }
}

function showToast(message) {
    var toast = document.createElement('div');
    toast.style.cssText = 'position: fixed; top: 20px; right: 20px; background: linear-gradient(135deg, #f59e0b, #d97706); color: white; padding: 16px 24px; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.5); z-index: 10000; font-weight: 600; animation: slideInRight 0.3s ease-out;';
    toast.textContent = message;
    
    document.body.appendChild(toast);
    
    setTimeout(function() {
        toast.style.animation = 'slideOutRight 0.3s ease-out';
        setTimeout(function() {
            document.body.removeChild(toast);
        }, 300);
    }, 5000);
}

function updateCounters() {
    // Ricarica stats dall'API
    fetch('/api/deception/geo-stats')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            document.getElementById('geo-total-ips').textContent = data.total_ips || 0;
            document.getElementById('geo-total-countries').textContent = (data.country_stats || []).length;
            renderCountryStats(data.country_stats || []);
        })
        .catch(function(err) {
            console.error('[FASE 8] Errore update counters:', err);
        });
}

// Avvio
setTimeout(initGeoHeatmap, 500);

// Aggiungi CSS per animazioni
var style = document.createElement('style');
style.textContent = `
@keyframes pulse {
    0%, 100% { transform: scale(1); opacity: 1; }
    50% { transform: scale(1.2); opacity: 0.8; }
}
@keyframes slideInRight {
    from { transform: translateX(400px); opacity: 0; }
    to { transform: translateX(0); opacity: 1; }
}
@keyframes slideOutRight {
    from { transform: translateX(0); opacity: 1; }
    to { transform: translateX(400px); opacity: 0; }
}
.geo-marker-live {
    background: transparent !important;
    border: none !important;
}
`;
document.head.appendChild(style);
