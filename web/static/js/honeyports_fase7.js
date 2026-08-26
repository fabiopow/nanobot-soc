// ============================================================
// HONEYPORTS FASE 7 - Geographic Attack Heatmap
// ============================================================

var geoMap = null;
var geoMarkers = [];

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
            maxZoom: 10
        });
        
        L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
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
    
    var bounds = [];
    (data.locations || []).forEach(function(loc) {
        if (loc.lat === 0 && loc.lon === 0) return;
        
        var popupContent = '<div style="min-width: 200px;">' +
            '<div style="font-weight: 600; color: #3b82f6; margin-bottom: 8px;">' +
            getFlagEmoji(loc.countryCode) + ' ' + loc.country + '</div>' +
            '<div style="margin-bottom: 6px;"><strong>IP:</strong> <code>' + loc.ip + '</code></div>' +
            '<div style="margin-bottom: 6px;"><strong>Città:</strong> ' + loc.city + ', ' + loc.region + '</div>' +
            '<div style="margin-bottom: 6px;"><strong>ISP:</strong> ' + loc.isp + '</div>' +
            '</div>';
        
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

setTimeout(initGeoHeatmap, 500);
