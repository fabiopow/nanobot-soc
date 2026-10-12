let currentBanPage = 1;
let currentBanSearch = "";
let currentBanStatus = "all";
const bansPerPage = 10;



// Stato per la paginazione dei Ban

// ===== NANOBOT SOC DASHBOARD – VERSIONE COMPATTA E FUNZIONANTE =====

// ---- GLOBALI ----
let ramChart = null;
let cpuChart = null;
let diskChart = null;
let latencyChart = null;

let geoMap = null;
let geoMarkersLayer = null;
let geoHeatLayer = null;
let geoPathsLayer = null;
let geoipDataFull = [];

const SERVER_LAT = 41.12;
const SERVER_LON = 16.87;

// --- FILTRI ---
let currentFilter = 'all';

/* ========================= */
/* 🔥 FUNZIONE SET FILTER  🔥 */
/* ========================= */
// Gestione filtri rapidi Ban (Tutti, Attivi, Inattivi)
function setFilter(type) {
    currentBanStatus = type; // 'all', 'active', 'inactive'
    const searchInput = document.getElementById('ban-search-input');
    if (searchInput) searchInput.value = "";
    currentBanSearch = "";
    refreshBans(1);
}

// ---- MAPPA ----
function initMap() {
    const mapEl = document.getElementById("geoMap");
    if (!mapEl) return;
    if (geoMap) return;

    geoMap = L.map("geoMap", { zoomControl: false }).setView([20, 0], 2);
    L.control.zoom({ position: 'topright' }).addTo(geoMap);

    window.darkTileLayer = L.tileLayer("https://services.arcgisonline.com/arcgis/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{z}/{y}/{x}", {
        maxZoom: 18,
        opacity: 0.85,
    }).addTo(geoMap);

    window.lightTileLayer = L.tileLayer("https://services.arcgisonline.com/arcgis/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}", {
        maxZoom: 18,
    });

    window.currentTheme = 'dark';

    geoMarkersLayer = L.layerGroup().addTo(geoMap);
    geoHeatLayer = L.heatLayer([], { radius: 25, blur: 20, maxZoom: 10, gradient: {0.2: "#00ff00", 0.4: "#39ff14", 0.6: "#ffff00", 0.8: "#ff6600", 1.0: "#ff0000"} }).addTo(geoMap);
    geoPathsLayer = L.layerGroup().addTo(geoMap);

    const ThemeControl = L.Control.extend({
        options: { position: 'topright' },
        onAdd: function(map) {
            const container = L.DomUtil.create('div', 'leaflet-theme-control');
            const dayBtn = L.DomUtil.create('button', 'theme-btn day-btn', container);
            dayBtn.innerHTML = '☀️';
            dayBtn.onclick = function(e) { L.DomEvent.preventDefault(e); switchTheme('light'); };
            const nightBtn = L.DomUtil.create('button', 'theme-btn night-btn', container);
            nightBtn.innerHTML = '🌙';
            nightBtn.onclick = function(e) { L.DomEvent.preventDefault(e); switchTheme('dark'); };
            return container;
        }
    });
    geoMap.addControl(new ThemeControl());
}

function switchTheme(theme) {
    if (!geoMap) return;
    if (theme === 'light' && window.currentTheme !== 'light') {
        geoMap.removeLayer(window.darkTileLayer);
        window.lightTileLayer.addTo(geoMap);
        window.currentTheme = 'light';
        document.getElementById('geo-map').classList.add('light-theme');
        document.getElementById('geo-map').style.filter = 'none';
        document.getElementById('geo-map').classList.remove('dark-theme');
    } else if (theme === 'dark' && window.currentTheme !== 'dark') {
        geoMap.removeLayer(window.lightTileLayer);
        window.darkTileLayer.addTo(geoMap);
        window.currentTheme = 'dark';
        document.getElementById('geo-map').classList.remove('light-theme');
        document.getElementById('geo-map').classList.add('dark-theme');
        document.getElementById('geo-map').style.filter = 'invert(1) hue-rotate(180deg) saturate(0.6) brightness(0.95)';
    }
}

function updateMap() {
    if (!geoMap || !geoMarkersLayer || !geoHeatLayer || !geoPathsLayer) return;

    geoMarkersLayer.clearLayers();
    geoHeatLayer.setLatLngs([]);
    geoPathsLayer.clearLayers();

    const showMarkers = document.getElementById("layer_markers").checked;
    const showHeat = document.getElementById("layer_heatmap").checked;
    const showPaths = document.getElementById("layer_paths").checked;

    const heatPoints = [];

    geoipDataFull.forEach(entry => {
        const lat = entry.lat;
        const lon = entry.lon;
        if (!lat || !lon || isNaN(lat) || isNaN(lon)) return;

        const score = Number(entry.score || 0);

        if (showMarkers) {
            const marker = L.circleMarker([lat, lon], {
                radius: 8,
                color: "#00ff00", weight: 2, fillColor: "#39ff14",
                fillOpacity: 0.9,
            }).bindPopup(`
    <div style="font-family: monospace; font-size: 12px; line-height: 1.5; min-width: 160px;">
        <strong style="color: #00ff00; font-size: 14px;">${entry.ip}</strong><br>
        🌍 <strong>Paese:</strong> ${entry.country || 'Sconosciuto'}<br>
        ⚠️ <strong>Score:</strong> <span style="color: ${score >= 50 ? '#ff0000' : '#ff6600'}">${score}</span><br>
        📝 <strong>Motivo:</strong> ${entry.reason || 'N/A'}<br>
        🛡️ <strong>Stato:</strong> ${entry.status || 'N/A'}<br>
        🕒 <strong>Quando:</strong> ${new Date(entry.timestamp).toLocaleString('it-IT')}
    </div>
`);
            geoMarkersLayer.addLayer(marker);
        }

        if (showHeat) {
            heatPoints.push([lat, lon, Math.min(score / 100, 1) || 0.3]);
        }

        if (showPaths) {
            const line = L.polyline([[lat, lon], [SERVER_LAT, SERVER_LON]], {
                color: score >= 50 ? "#ff0000" : "#00ff00",
                weight: 2, dashArray: "10, 10", className: "animated-path",
                opacity: 0.7
            });
            geoPathsLayer.addLayer(line);
        }
    });

    if (showHeat) geoHeatLayer.setLatLngs(heatPoints);
}

function renderGeoLayers() {
    if (!geoMap) initMap();
    if (!geoMap) return;

    // 1. Pulisci tutto
    geoMarkersLayer.clearLayers();
    geoHeatLayer.setLatLngs([]);
    geoPathsLayer.clearLayers();

    // 2. Leggi lo stato delle checkbox dall'HTML
    const showMarkers = document.getElementById("layer_markers").checked;
    const showHeat = document.getElementById("layer_heatmap").checked;
    const showPaths = document.getElementById("layer_paths").checked;

    const heatPoints = [];

    geoipDataFull.forEach(entry => {
        const lat = entry.lat;
        const lon = entry.lon;
        if (!lat || !lon || isNaN(lat) || isNaN(lon)) return;
        const score = Number(entry.score || 0);

        // Aggiungi Marker solo se spuntato
        if (showMarkers) {
            const marker = L.circleMarker([lat, lon], {
                radius: 8,
                color: "#00ff00", weight: 2, fillColor: "#39ff14",
                fillOpacity: 0.9,
            }).bindPopup(`
    <div style="font-family: monospace; font-size: 12px; line-height: 1.5; min-width: 160px;">
        <strong style="color: #00ff00; font-size: 14px;">${entry.ip}</strong><br>
        🌍 <strong>Paese:</strong> ${entry.country || 'Sconosciuto'}<br>
        ⚠️ <strong>Score:</strong> <span style="color: ${score >= 50 ? '#ff0000' : '#ff6600'}">${score}</span><br>
        📝 <strong>Motivo:</strong> ${entry.reason || 'N/A'}<br>
        🛡️ <strong>Stato:</strong> ${entry.status || 'N/A'}<br>
        🕒 <strong>Quando:</strong> ${new Date(entry.timestamp).toLocaleString('it-IT')}
    </div>
`);
            geoMarkersLayer.addLayer(marker);
        }

        // Aggiungi calore per la heatmap
        if (showHeat) {
            heatPoints.push([lat, lon, Math.min(score / 100, 1) || 0.3]);
        }

        // Aggiungi Linea solo se spuntato
        if (showPaths) {
            const line = L.polyline([[lat, lon], [SERVER_LAT, SERVER_LON]], {
                color: score >= 50 ? "#ff0000" : "#00ff00",
                weight: 2, dashArray: "10, 10", className: "animated-path",
                opacity: 0.7
            });
            geoPathsLayer.addLayer(line);
        }
    });

    if (showHeat) geoHeatLayer.setLatLngs(heatPoints);
}

// ---- CHARTS ----
function updateCharts(data) {
    const reversed = [...data].reverse();

    const labels = reversed.map(x => x.timestamp);
    const ramValues = reversed.map(x => parseInt((x.ram || "0").replace("MB", "")));
    const cpuValues = reversed.map(x => parseFloat(x.cpu || "0"));
    const diskValues = reversed.map(x => x.disk || 0);
    const latencyValues = reversed.map(x => x.latency || 0);

    // RAM
    if (!ramChart) {
        const ctx = document.getElementById("ramChart")?.getContext("2d");
        if (ctx) {
            ramChart = new Chart(ctx, {
                type: "line",
                data: {
                    labels,
                    datasets: [{
                        label: "RAM (MB)",
                        data: ramValues,
                        borderColor: "#58a6ff",
                        backgroundColor: "rgba(88,166,255,0.2)",
                        borderWidth: 2,
                        tension: 0.3
                    }]
                },
                options: { responsive: true, maintainAspectRatio: false }
            });
        }
    } else {
        ramChart.data.labels = labels;
        ramChart.data.datasets[0].data = ramValues;
        ramChart.update();
    }

    // CPU
    if (!cpuChart) {
        const ctx = document.getElementById("cpuChart")?.getContext("2d");
        if (ctx) {
            cpuChart = new Chart(ctx, {
                type: "line",
                data: {
                    labels,
                    datasets: [{
                        label: "CPU Load (1m)",
                        data: cpuValues,
                        borderColor: "#3fb950",
                        backgroundColor: "rgba(63,185,80,0.2)",
                        borderWidth: 2,
                        tension: 0.3
                    }]
                },
                options: { responsive: true, maintainAspectRatio: false }
            });
        }
    } else {
        cpuChart.data.labels = labels;
        cpuChart.data.datasets[0].data = cpuValues;
        cpuChart.update();
    }

    // DISK
    if (!diskChart) {
        const ctx = document.getElementById("diskChart")?.getContext("2d");
        if (ctx) {
            diskChart = new Chart(ctx, {
                type: "bar",
                data: {
                    labels,
                    datasets: [{
                        label: "Disk Usage (%)",
                        data: diskValues,
                        backgroundColor: "rgba(255,153,0,0.4)",
                        borderColor: "#ff9900",
                        borderWidth: 2
                    }]
                },
                options: { responsive: true, maintainAspectRatio: false }
            });
        }
    } else {
        diskChart.data.labels = labels;
        diskChart.data.datasets[0].data = diskValues;
        diskChart.update();
    }

    // LATENCY
    if (!latencyChart) {
        const ctx = document.getElementById("latencyChart")?.getContext("2d");
        if (ctx) {
            latencyChart = new Chart(ctx, {
                type: "line",
                data: {
                    labels,
                    datasets: [{
                        label: "Gateway Latency (ms)",
                        data: latencyValues,
                        borderColor: "#f85149",
                        backgroundColor: "rgba(248,81,73,0.2)",
                        borderWidth: 2,
                        tension: 0.3
                    }]
                },
                options: { responsive: true, maintainAspectRatio: false }
            });
        }
    } else {
        latencyChart.data.labels = labels;
        latencyChart.data.datasets[0].data = latencyValues;
        latencyChart.update();
    }
}

// ---- TABELLE ----
function updateTable(data) {
    const table = document.getElementById("logTable");
    if (!table) return;

    table.innerHTML = `
        <tr>
            <th>Timestamp</th>
            <th>RAM</th>
            <th>CPU</th>
            <th>Disk</th>
            <th>Latency</th>
            <th>Gateway</th>
        </tr>
    `;

    data.forEach(entry => {
        table.innerHTML += `
            <tr>
                <td>${entry.timestamp}</td>
                <td>${entry.ram}</td>
                <td>${entry.cpu}</td>
                <td>${entry.disk}%</td>
                <td>${entry.latency !== null ? entry.latency + "ms" : "-"}</td>
                <td class="${entry.status}">${entry.status}</td>
            </tr>
        `;
    });
}

// ---- THREAT GAUGE (v2.1 - Fixed Key Names) ----
function updateThreatGauge(data) {
    if (!data) return;
    
    // 1. Aggiorna il livello di minaccia con colore dinamico
    const levelEl = document.getElementById("threat_level_val");
    if (levelEl) {
        const level = data.level || "LOW";
        levelEl.innerText = level;
        
        // Colorazione in base alla gravità
        let color = "#3fb950"; // verde (LOW)
        if (level === "MEDIUM") color = "#d29922"; // giallo
        if (level === "HIGH") color = "#f85149"; // rosso
        if (level === "CRITICAL") color = "#ff0000"; // rosso intenso
        
        levelEl.style.color = color;
    }
    
    // 2. Aggiorna lo score medio
    const scoreEl = document.getElementById("avg_score_val");
    if (scoreEl) {
        scoreEl.innerText = data.avg_score ?? "--";
    }
    
    // 3. Aggiorna i tre conteggi dei ban (NOMI CORRETTI DAL BACKEND)
    const bans24hEl = document.getElementById("bans_24h_val");
    if (bans24hEl) {
        bans24hEl.innerText = data.count_24h ?? "--";
    }
    
    const bans7dEl = document.getElementById("bans_7d_val");
    if (bans7dEl) {
        bans7dEl.innerText = data.count_7d ?? "--";
    }
    
    const bansTotalEl = document.getElementById("bans_total_val");
    if (bansTotalEl) {
        bansTotalEl.innerText = data.count_total ?? "--";
    }
}

// ---- MITRE ----
function updateMitre(bans) {
    const map = {
        recon: document.getElementById("mitre_recon"),
        initial: document.getElementById("mitre_initial"),
        execution: document.getElementById("mitre_execution"),
        persistence: document.getElementById("mitre_persistence"),
        priv_esc: document.getElementById("mitre_priv_esc"),
        def_evasion: document.getElementById("mitre_def_evasion"),
        cred_access: document.getElementById("mitre_cred_access"),
        discovery: document.getElementById("mitre_discovery"),
        lateral: document.getElementById("mitre_lateral"),
        c2: document.getElementById("mitre_c2"),
        exfil: document.getElementById("mitre_exfil"),
        impact: document.getElementById("mitre_impact"),
    };

    Object.values(map).forEach(cell => {
        if (cell) cell.style.background = "#161b22";
    });

    bans.forEach(b => {
        const reason = (b.reason || "").toLowerCase();

        if (reason.includes("scan") || reason.includes("recon")) {
            if (map.recon) map.recon.style.background = "#3fb950";
        }
        if (reason.includes("bruteforce") || reason.includes("login")) {
            if (map.initial) map.initial.style.background = "#d29922";
            if (map.cred_access) map.cred_access.style.background = "#d29922";
        }
        if (reason.includes("dns") || reason.includes("c2") || reason.includes("beacon")) {
            if (map.c2) map.c2.style.background = "#f85149";
        }
        if (reason.includes("lateral")) {
            if (map.lateral) map.lateral.style.background = "#f85149";
        }
        if (reason.includes("exfil")) {
            if (map.exfil) map.exfil.style.background = "#f85149";
        }
    });
}

// ---- TOP STATS (UNICA VERSIONE) ----
function updateTopStats(latest) {
    if (!latest) return;

    const ramBox = document.getElementById("ram_value");
    if (ramBox) ramBox.innerText = latest.ram || "--";

    const cpuBox = document.getElementById("cpu_value");
    if (cpuBox) cpuBox.innerText = latest.cpu || "--";

    const gwBox = document.getElementById("gw_value");
    if (gwBox) gwBox.innerText = latest.status || "--";

    const diskLogsBox = document.getElementById("disk_logs_value");
    if (diskLogsBox) diskLogsBox.innerText = latest.disk !== null ? latest.disk + "%" : "--";

    const diskSystemBox = document.getElementById("disk_system_value");
    if (diskSystemBox) diskSystemBox.innerText = latest.disk_system !== null ? latest.disk_system + "%" : "--";
}

// ---- FETCH DATI ----
async function fetchData() {
    console.log("Inizio fetch dati...");

    // 1. Health (Grafici e Tabelle di sistema)
    fetch("/api/health")
        .then(res => res.json())
        .then(data => {
            if (Array.isArray(data) && data.length > 0) {
                // data è già ordinato dal più recente (indice 0) al più vecchio
                updateCharts(data);
                updateTable(data);
                updateTopStats(data[0]);  // FIX: usa il PRIMO elemento (più recente)
            }
        }).catch(err => console.error("Errore fetch Health:", err));

    // 2. Bans (Tabelle e MITRE) - Eseguiamo indipendentemente
    fetch("/api/bans")
        .then(res => res.json())
        .then(data => {
            if (Array.isArray(data)) {
                loadBans();
                updateMitre(data);
            }
        }).catch(err => console.error("Errore fetch Bans:", err));

    // 3. Threat Gauge e Dati Statistici
    fetch("/api/threat_level")
        .then(res => res.json())
        .then(data => {
            // Aggiorna il livello (es. "LOW")
            const levelEl = document.getElementById("threat_level_val");
            if (levelEl) levelEl.innerText = data.level;

            // Aggiorna il conteggio (es. 2)
            const countEl = document.getElementById("bans_count_val");
            if (countEl) countEl.innerText = data.count;

            // Aggiorna lo score medio (es. 12.5)
            const scoreEl = document.getElementById("avg_score_val");
            if (scoreEl) scoreEl.innerText = data.avg_score;

            // Se hai una funzione grafica, chiamala qui:
            if (typeof updateThreatGauge === 'function') updateThreatGauge(data);
        })
        .catch(err => console.error("Errore fetch Threat:", err));

    // 4. GeoIP
// Funzione dedicata per ricaricare la mappa con i filtri attuali
function updateGeoMapWithFilters() {
// Funzione dedicata per ricaricare la mappa con i filtri attuali
function updateGeoMapWithFilters() {
    fetch(`/api/geoip_bans?status=${currentBanStatus}&search=${encodeURIComponent(currentBanSearch)}`)
        .then(res => res.json())
        .then(data => {
            if (Array.isArray(data)) {
                geoipDataFull = data;
                renderGeoLayers();
            }
        }).catch(err => console.error("Errore fetch GeoIP:", err));
}

// Chiamata iniziale al load della pagina
updateGeoMapWithFilters();
}

// Chiamata iniziale
updateGeoMapWithFilters();

    // AGGIUNTA: Chiama la funzione per i ban 24h
    updateBans24h();
}

// ---- CLOCK ----
function updateClock() {
    const el = document.getElementById("clock");
    if (!el) return;
    const now = new Date();
    el.textContent = now.toLocaleString();
}

// ---- INIT ----
document.addEventListener("DOMContentLoaded", () => {
    initMap();
    fetchData();
    setInterval(fetchData, 10000);
    setInterval(updateClock, 1000);

    // 1. Gestione Listener Filtri (Pulsante Applica)
    const btn = document.getElementById("apply_filters");
    if (btn) {
        btn.addEventListener("click", (e) => {
            e.preventDefault();
            const minScore = document.getElementById("filter_min_score").value;
            const country = document.getElementById("filter_country").value;
            const reason = document.getElementById("filter_reason").value;
            const hours = document.getElementById("filter_hours").value;

            const url = `/api/geoip_bans?min_score=${minScore}&country=${country}&reason=${reason}&hours=${hours}`;

            fetch(url)
                .then(res => res.json())
                .then(data => {
                    geoipDataFull = data;
                    renderGeoLayers(); // Aggiorna Mappa
                    loadBans(); // Aggiorna Tabella
                    console.log("Filtri applicati correttamente!");
                })
                .catch(err => console.error("Errore nell'applicazione dei filtri:", err));
        });
    }

    // 2. Gestione Slider (Aggiornamento etichetta ore in tempo reale)
    const slider = document.getElementById("filter_hours");
    const label = document.getElementById("filter_hours_label");
    if (slider && label) {
        slider.addEventListener("input", (e) => {
            label.innerText = e.target.value + "h";
        });
    }

    // 3. Gestione checkbox in tempo reale
    ["layer_markers", "layer_heatmap", "layer_paths"].forEach(id => {
        const el = document.getElementById(id);
        if(el) el.addEventListener("change", renderGeoLayers);
    });
});

/* ========================= */
/* 🔥 SIDEBAR INVESTIGATOR v3.1 (BAN + UNBAN + TI) */
/* ========================= */
function openSidebar(ip) {
    const sidebar = document.getElementById("investigator-sidebar");
    const overlay = document.getElementById("sidebar-overlay");
    const content = document.getElementById("sidebar-content");

    sidebar.classList.add("open");
    overlay.classList.add("visible");
    content.innerHTML = `<div class="loader">Caricamento analisi per <b>${ip}</b>...</div>`;

    fetch(`/api/investigate/ip/${ip}`)
        .then(res => res.json())
        .then(data => {

            console.log("DEBUG API DATA:", data);

            const renderEvent = (e) => {
                const msg = e.alert?.signature ||
                            e.message ||
                            (e.flow ? `Flow: ${e.flow.src_ip}:${e.flow.src_port} → ${e.flow.dest_ip}:${e.flow.dest_port}` : null) ||
                            e.event_type ||
                            'Nessun dettaglio disponibile';

                const timestamp = e['@timestamp'] ? e['@timestamp'].slice(11, 19) : 'N/A';
                const type = (e.event_type || 'LOG').toUpperCase();
                const color = type === 'ALERT' ? '#ff3333' : '#58a6ff';

                return `
                    <div style="border-left: 2px solid ${color}; margin-bottom: 8px; padding-left: 10px; background:#161b22; font-size:12px;">
                        <div><strong>${type}</strong> - ${timestamp}</div>
                        <div style="color: #aaa; word-wrap: break-word;">${msg}</div>
                    </div>`;
            };

            const suricata = data.suricata_events || [];
            const wazuh = data.wazuh_alerts || [];
            const recs = data.recommendations || ["Nessuna raccomandazione."];

            content.innerHTML = `
                <h3>IP: <span id="sidebar-ip">${data.ip || ip}</span></h3>

                <button id="ban-btn" style="background:#ff3333; color:white; border:none; padding:10px; width:100%; cursor:pointer; font-weight:bold;">🚫 BAN IP</button>
                <button id="unban-btn" style="background:#2ecc71; color:white; border:none; padding:10px; width:100%; cursor:pointer; font-weight:bold; margin-top:10px;">✅ UNBAN IP</button>

                <div style="display:flex; gap:10px; margin:15px 0;">
                    <div class="card" style="flex:1;">Geo: ${data.geo?.country || 'N/A'}</div>
                    <div class="card" style="flex:1; border-color:${(data.risk_score || 0) > 50 ? '#ff3333' : '#00ff41'}">Risk: ${data.risk_score || 0}</div>
                </div>

                <h4>🛠 Raccomandazioni</h4>
                <ul style="font-size:12px;">${recs.map(r => `<li>${r}</li>`).join("")}</ul>

                <h4>🔍 Timeline (Ultimi ${suricata.length})</h4>
                ${suricata.length > 0 ? suricata.map(renderEvent).join("") : '<p>Nessun evento trovato.</p>'}

                <h4>⚠️ Wazuh</h4>
                ${wazuh.length > 0 ? wazuh.map(renderEvent).join("") : '<p>Nessuna alert trovata.</p>'}

                <!-- ========================= -->
                <!-- 🔥 THREAT INTEL ADVANCED -->
                <!-- ========================= -->

                <h3 style="margin-top:20px;">🧠 Threat Intelligence Avanzata</h3>

                <div id="ti-persona" class="ti-box" style="margin-top:10px;">
                    <h4>🎭 Threat Persona</h4>
                    <p class="placeholder">Caricamento...</p>
                </div>

                <div id="ti-mitre" class="ti-box" style="margin-top:10px;">
                    <h4>🧩 MITRE Mapping</h4>
                    <p class="placeholder">Caricamento...</p>
                </div>

                <div id="ti-summary" class="ti-box" style="margin-top:10px;">
                    <h4>📄 Threat Summary</h4>
                    <pre class="placeholder">Caricamento...</pre>
                </div>

                <div id="ti-dnsflow" class="ti-box" style="margin-top:10px;">
                    <h4>📡 DNS / Flow Correlation</h4>
                    <p class="placeholder">Caricamento...</p>
                </div>
            `;

            // EVENTI BUTTONS
            document.getElementById("ban-btn").onclick = async () => {
                await fetch(`/api/ban_ip/${cleanIp}`, { method: "POST" });
                alert(`🚫 IP ${ip} bannato.`);
            };

            document.getElementById("unban-btn").onclick = async () => {
                await fetch(`/api/unban_ip/${ip}`, { method: "POST" });
                alert(`✅ IP ${ip} rimosso.`);
            };

            // 🔥 CARICA LA THREAT INTELLIGENCE
            loadThreatIntel(ip);

        })
        .catch(err => {
            console.error("Errore Investigazione:", err);
            content.innerHTML = `<p style="color:red;">Errore: Impossibile recuperare i dati. Verifica il backend.</p>`;
        });
}

/* ========================= */
/* 🔥 THREAT INTEL ADVANCED */
/* ========================= */
async function loadThreatIntel(ip) {
    try {
        const res = await fetch(`/api/threatintel/ip/${ip}`);
        const data = await res.json();

        // Debug opzionale
        console.log("DEBUG TI ADVANCED:", data);

        updatePersona(data.persona);
        updateMitreTI(data.mitre);
        updateSummary(data.summary);
        updateDnsFlow(data.dns_flow);

    } catch (e) {
        console.error("Errore TI avanzata:", e);
    }
}

/* ========================= */
/* 🔥 BAN IP (Aggiornato) */
/* ========================= */
function banIp(ip) {
    if (!confirm(`Sei sicuro di voler bannare l'IP: ${ip}?`)) return;

    fetch(`/api/ban_ip/${ip}`, { method: 'POST' })
        .then(res => res.json())
        .then(data => {
            alert("🚫 IP bannato con successo!");

            // Chiudi sidebar
            document.getElementById("investigator-sidebar").classList.remove("open");
            document.getElementById("sidebar-overlay").classList.remove("visible");

            // Aggiorna dashboard se disponibile
            if (typeof fetchData === 'function') fetchData();
        })
        .catch(err => {
            console.error("Errore BAN:", err);
            alert("Errore: Il backend non ha risposto correttamente al comando di ban.");
        });
}

/* ========================= */
/* 🎭 UPDATE: THREAT PERSONA */
/* ========================= */
function updatePersona(persona) {
    const box = document.getElementById("ti-persona");
    if (!box) return;  // ← Protezione fondamentale

    if (!persona) {
        box.innerHTML = "<h4>🎭 Threat Persona</h4><p class='placeholder'>Nessun dato</p>";
        return;
    }

    box.innerHTML = `
        <h4>🎭 Threat Persona</h4>
        <p><b>Label:</b> ${persona.label}</p>
        <p><b>Severity:</b> ${persona.severity}</p>
        <p><b>Confidence:</b> ${persona.confidence}</p>
        <p><b>Score:</b> ${persona.score}</p>
        <p><b>Tags:</b> ${persona.tags.join(", ")}</p>
    `;
}

/* ========================= */
/* 🧩 UPDATE: MITRE (TI) */
/* ========================= */
function updateMitreTI(mitre) {
    const box = document.getElementById("ti-mitre");
    if (!box) return;  // ← Protezione fondamentale

    if (!mitre) {
        box.innerHTML = "<h4>🧩 MITRE Mapping</h4><p class='placeholder'>Nessun dato</p>";
        return;
    }

    let html = "<h4>🧩 MITRE Mapping</h4>";

    if (mitre.tactics?.length) {
        html += "<b>Tactics:</b><ul>";
        mitre.tactics.forEach(t => html += `<li>${t}</li>`);
        html += "</ul>";
    }

    if (mitre.techniques?.length) {
        html += "<b>Techniques:</b><ul>";
        mitre.techniques.forEach(t => html += `<li>${t}</li>`);
        html += "</ul>";
    }

    box.innerHTML = html;
}

/* ========================= */
/* 📄 UPDATE: THREAT SUMMARY */
/* ========================= */
function updateSummary(summary) {
    const box = document.getElementById("ti-summary");
    if (!box) return;  // ← Protezione fondamentale

    box.innerHTML = `
        <h4>📄 Threat Summary</h4>
        <pre>${summary || "Nessun dato"}</pre>
    `;
}

/* ========================= */
/* 📡 UPDATE: DNS / FLOW */
/* ========================= */
function updateDnsFlow(df) {
    const box = document.getElementById("ti-dnsflow");
    if (!box) return;  // ← Protezione fondamentale

    if (!df) {
        box.innerHTML = "<h4>📡 DNS / Flow Correlation</h4><p class='placeholder'>Nessun dato</p>";
        return;
    }

    box.innerHTML = `
        <h4>📡 DNS / Flow Correlation</h4>
        <p><b>DNS Seen:</b> ${df.dns_seen}</p>
        <p><b>Flow Seen:</b> ${df.flow_seen}</p>
        <p><b>DNS Events:</b> ${df.dns_events?.length || 0}</p>
        <p><b>Flow Events:</b> ${df.flow_events?.length || 0}</p>
    `;
}

/* ========================= */
/* ❌ CHIUSURA SIDEBAR */
/* ========================= */
document.getElementById("close-sidebar").onclick = () => {
    document.getElementById("investigator-sidebar").classList.remove("open");
    document.getElementById("sidebar-overlay").classList.remove("visible");
};

/* ========================= */
/* ❌ CHIUSURA CLICCANDO FUORI */
/* ========================= */
document.getElementById("sidebar-overlay").onclick = () => {
    document.getElementById("investigator-sidebar").classList.remove("open");
    document.getElementById("sidebar-overlay").classList.remove("visible");
};

/* ========================= */
/* 🔥 POPOLA TABELLA BANS 🔥 */
/* ========================= */
function loadBans() {
    // Delegato a refreshBans per supportare paginazione e ricerca
    refreshBans(1);
}

setInterval(loadBans, 10000);
loadBans();

// ===============================
// Dashboard Status Panel
// ===============================
async function updateDashboardStats() {
    try {
        const resp = await fetch("/api/dashboard_stats");
        const data = await resp.json();

        // Elastic status
        const el = document.getElementById("elastic-status");
        el.textContent = data.elastic;

        // Reset class
        el.className = "badge";

        if (data.elastic === "GREEN") {
            el.classList.add("badge-green");
            el.title = "Elastic OK";
        }
        else if (data.elastic === "YELLOW") {
            el.classList.add("badge-yellow");
            el.title = data.yellow_reason || "Replica non allocabile (cluster single-node)";
        }
        else if (data.elastic === "RED") {
            el.classList.add("badge-red");
            el.title = "Elastic in stato CRITICO";
        }
        else {
            el.classList.add("badge-down");
            el.title = "Elastic non raggiungibile";
        }

        // Throughput
        document.getElementById("throughput").textContent = data.processing_rate;

        // Errors
        document.getElementById("errors-count").textContent = data.recent_errors;

    } catch (e) {
        console.log("Dashboard stats error:", e);
    }
}

setInterval(updateDashboardStats, 5000);
updateDashboardStats();

async function updateCronStatus() {
    try {
        const resp = await fetch("/api/cron_status");
        const data = await resp.json();

        const el = document.getElementById("cron-status");

        if (data.status === "OK") {
            el.textContent = "Cron OK";
            el.className = "badge badge-green";
            el.title =
                "Ultimo fix: " + (data.last_fix || "N/A") +
                "\nUltimo health check: " + (data.last_health || "N/A");
        } else {
            el.textContent = "Cron ERROR";
            el.className = "badge badge-red";
            el.title = data.error || "Errore sconosciuto";
        }

    } catch (e) {
        console.log("Cron status error:", e);
    }
}

setInterval(updateCronStatus, 5000);
updateCronStatus();

/* ========================= */
/* 🔍 SEARCH IP → OPEN SIDEBAR */
/* ========================= */
document.getElementById("ip-search-btn").addEventListener("click", () => {
    const ip = document.getElementById("ip-search-input").value.trim();
    if (ip) {
        openSidebar(ip);      // Suricata/Wazuh/Bans
        loadThreatIntel(ip);  // 🔥 TI avanzata nella dashboard
    }
});

document.getElementById("ip-search-input").addEventListener("keypress", (e) => {
    if (e.key === "Enter") {
        const ip = document.getElementById("ip-search-input").value.trim();
        if (!ip) return alert("Inserisci un IP valido.");

        openSidebar(ip);      // Suricata/Wazuh/Bans
        loadThreatIntel(ip);  // 🔥 TI avanzata nella dashboard
    }
});

/* ========================= */
/* ✖ CLEAR SEARCH FIELD */
/* ========================= */
document.getElementById("ip-search-input").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
        const ip = e.target.value.trim();
        if (ip) {
            openSidebar(ip);
            loadThreatIntel(ip);  // 🔥 aggiunto
        }
    }
});

// --- CLEAR IP SEARCH ---
document.getElementById("ip-clear-btn").addEventListener("click", () => {
    const input = document.getElementById("ip-search-input");

    // Svuota campo
    input.value = "";
    input.classList.remove("ip-valid");
    input.classList.remove("ip-invalid");

    // Chiudi autocomplete
    const ac = document.getElementById("ip-autocomplete");
    ac.style.display = "none";
    ac.innerHTML = "";

    // Reset sidebar
    document.getElementById("sidebar-content").innerHTML =
        "<p>Seleziona un IP dalla dashboard…</p>";

    // Chiudi sidebar se aperta
    document.getElementById("investigator-sidebar").classList.remove("open");
    document.getElementById("sidebar-overlay").classList.remove("visible");
});

/* ========================= */
/* 🔍 AUTOCOMPLETE + VALIDAZIONE IP */
/* ========================= */

let recentIps = [];  // memoria locale

const ipInput = document.getElementById("ip-search-input");
const autoBox = document.getElementById("ip-autocomplete");

/* --- Validazione IP in tempo reale --- */
ipInput.addEventListener("input", () => {
    const ip = ipInput.value.trim();

    // Regex IPv4
    const ipv4 = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;

    if (ipv4.test(ip)) {
        ipInput.classList.add("ip-valid");
        ipInput.classList.remove("ip-invalid");
    } else {
        ipInput.classList.remove("ip-valid");
        ipInput.classList.add("ip-invalid");
    }

    showAutocomplete(ip);
});

/* --- Mostra lista IP recenti filtrati --- */
function showAutocomplete(text) {
    if (!text) {
        autoBox.style.display = "none";
        return;
    }

    const filtered = recentIps.filter(ip => ip.startsWith(text));

    if (filtered.length === 0) {
        autoBox.style.display = "none";
        return;
    }

    autoBox.innerHTML = filtered.map(ip => `<div>${ip}</div>`).join("");
    autoBox.style.display = "block";

    // Click su un IP → openSidebar
    Array.from(autoBox.children).forEach(div => {
        div.onclick = () => {
            ipInput.value = div.innerText;
            autoBox.style.display = "none";
            openSidebar(div.innerText);
        };
    });
}

/* --- Nascondi autocomplete quando clicchi fuori --- */
document.addEventListener("click", (e) => {
    if (!ipInput.contains(e.target)) {
        autoBox.style.display = "none";
    }
});

/* --- Salva IP cercati --- */
function saveRecentIp(ip) {
    if (!recentIps.includes(ip)) {
        recentIps.unshift(ip);
        if (recentIps.length > 10) recentIps.pop();
    }
}

/* --- Hook sulla ricerca --- */
document.getElementById("ip-search-btn").onclick = () => {
    const ip = ipInput.value.trim();
    if (!ip) return alert("Inserisci un IP valido.");
    saveRecentIp(ip);
    openSidebar(ip);
};

ipInput.addEventListener("keypress", (e) => {
    if (e.key === "Enter") {
        const ip = ipInput.value.trim();
        if (!ip) return alert("Inserisci un IP valido.");
        saveRecentIp(ip);
        openSidebar(ip);
    }
});

// ===============================
// CARICA WHITELIST
// ===============================
async function loadWhitelist() {
    console.log("Caricamento whitelist...");

    try {
        const res = await fetch("/api/whitelist/unified");
        const data = await res.json();

        document.getElementById("wl_output").textContent = JSON.stringify(data, null, 2);
    } catch (e) {
        document.getElementById("wl_output").textContent =
            "Errore connessione API.";
    }
}

// ===============================
// WHITELIST CATEGORIES
// ===============================
const WL_CATEGORIES = ["ban", "dns", "soc", "ja3", "threat_tracking", "infrastructure"];

// ===============================
// AGGIUNGI ENTRY
// ===============================
async function wlAdd() {
    const btn = document.getElementById("wl_add_btn");
    const status = document.getElementById("wl_add_status");

    const entry = document.getElementById("wl_entry").value.trim();
    const category = document.getElementById("wl_cat").value;

    if (!entry || !category) {
        status.textContent = "❌ Inserisci entry e categoria";
        status.style.color = "#f85149";
        setTimeout(() => { status.textContent = ""; }, 2000);
        return;
    }

    btn.disabled = true;
    status.textContent = "⏳ Aggiunta...";
    status.style.color = "#8b949e";

    try {
        const res = await fetch("/api/whitelist/unified/add", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({value: entry, category: category})
        });

        const data = await res.json();

        if (data.success === true) {
            status.textContent = `✔ ${data.message || 'Aggiunto'}`;
            status.style.color = "#3fb950";
            
            // Clear input
            document.getElementById("wl_entry").value = "";
            
            // Ricarica lista
            if (typeof loadWhitelist === 'function') {
                await loadWhitelist();
            }
        } else {
            status.textContent = `❌ ${data.error || 'Errore'}`;
            status.style.color = "#f85149";
        }
    } catch (e) {
        status.textContent = "❌ Errore connessione";
        status.style.color = "#f85149";
        console.error("[WL_ADD] Errore:", e);
    }

    setTimeout(() => { status.textContent = ""; }, 3000);
    btn.disabled = false;
}

// ===============================
// RIMUOVI ENTRY
// ===============================
async function wlRemove() {
    const btn = document.getElementById("wl_remove_btn");
    const status = document.getElementById("wl_remove_status");

    const entryEl = document.getElementById("wl_entry_rm") || document.getElementById("wl_remove_entry");
    const catEl = document.getElementById("wl_cat_rm") || document.getElementById("wl_remove_category");

    if (!entryEl || !catEl) {
        console.error("[WL_REMOVE] Elementi HTML non trovati", {entryEl, catEl});
        if (status) {
            status.textContent = "❌ Errore HTML: input/categoria non trovati";
            status.style.color = "#f85149";
        }
        return;
    }

    const entry = entryEl.value.trim();
    const category = catEl.value;

    if (!entry || !category) {
        if (status) {
            status.textContent = "❌ Inserisci entry e categoria";
            status.style.color = "#f85149";
        }
        return;
    }

    if (btn) btn.disabled = true;
    if (status) {
        status.textContent = "⏳ Rimozione...";
        status.style.color = "#8b949e";
    }

    try {
        const res = await fetch("/api/whitelist/unified/remove", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({
                category: category,
                value: entry
            })
        });

        const data = await res.json();
        console.log("[WL_REMOVE] Risposta API:", data);

        if (data.success) {
            if (status) {
                status.textContent = "✅ " + (data.message || "Rimosso");
                status.style.color = "#3fb950";
            }

            entryEl.value = "";

            if (typeof loadWhitelist === "function") {
                loadWhitelist();
            }
        } else {
            if (status) {
                status.textContent = "❌ " + (data.error || "Errore rimozione");
                status.style.color = "#f85149";
            }
        }

    } catch (e) {
        console.error("[WL_REMOVE] Errore:", e);
        if (status) {
            status.textContent = "❌ Errore connessione: " + e.message;
            status.style.color = "#f85149";
        }
    } finally {
        if (btn) btn.disabled = false;
        setTimeout(() => {
            if (status) status.textContent = "";
        }, 5000);
    }
}



// ===============================
// CERCA ENTRY
// ===============================
async function wlCheck() {
    const entry = document.getElementById("wl_search").value.trim();
    const status = document.getElementById("wl_check_status");
    const output = document.getElementById("wl_search_out");
    
    if (!entry) {
        if (status) {
            status.textContent = "❌ Inserisci un valore da cercare";
            status.style.color = "#f85149";
        }
        return;
    }
    
    if (status) {
        status.textContent = "⏳ Ricerca in corso...";
        status.style.color = "#8b949e";
    }
    if (output) output.textContent = "";
    
    try {
        const res = await fetch("/api/whitelist/unified");
        const data = await res.json();
        const found = [];
        
        if (Array.isArray(data.ban) && data.ban.includes(entry)) found.push("🚫 Ban");
        if (Array.isArray(data.infrastructure) && data.infrastructure.includes(entry)) found.push("🏗️ Infrastructure");
        if (Array.isArray(data.dns) && data.dns.includes(entry)) found.push("🌐 DNS");
        if (Array.isArray(data.ja3) && data.ja3.includes(entry)) found.push("🔐 JA3");
        if (Array.isArray(data.soar) && data.soar.includes(entry)) found.push("⚡ SOAR");
        
        if (data.soc) {
            if (Array.isArray(data.soc.trusted_ips) && data.soc.trusted_ips.includes(entry)) found.push("🛡️ SOC Trusted IPs");
            if (Array.isArray(data.soc.noise_signatures) && data.soc.noise_signatures.includes(entry)) found.push("🔇 SOC Noise Signatures");
        }
        
        if (data.detection) {
            if (Array.isArray(data.detection.ips)) {
                for (const item of data.detection.ips) {
                    const ip = (typeof item === "string") ? item : (item.ip || "");
                    if (ip === entry) { found.push("🔍 Detection IP"); break; }
                }
            }
            if (Array.isArray(data.detection.subnets)) {
                for (const item of data.detection.subnets) {
                    const subnet = (typeof item === "string") ? item : (item.subnet || "");
                    if (subnet === entry) { found.push("🌐 Detection Subnet"); break; }
                }
            }
            if (Array.isArray(data.detection.domains) && data.detection.domains.includes(entry)) found.push("🌍 Detection Domain");
        }
        
        if (Array.isArray(data.threat_tracking)) {
            for (const item of data.threat_tracking) {
                const val = (typeof item === "string") ? item : (item.value || item.id || item.ioc_value || item.actor_id || "");
                if (val === entry) { found.push("🎯 Threat Tracking"); break; }
            }
        }
        
        if (found.length > 0) {
            const msg = "✅ Trovato in " + found.length + " whitelist:" + String.fromCharCode(10) + found.join(String.fromCharCode(10));
            if (output) { output.textContent = msg; output.style.color = "#3fb950"; }
            if (status) { status.textContent = "✅ Trovato in " + found.length + " whitelist"; status.style.color = "#3fb950"; }
        } else {
            if (output) { output.textContent = "❌ Non trovato in nessuna whitelist"; output.style.color = "#f85149"; }
            if (status) { status.textContent = "❌ Non trovato"; status.style.color = "#f85149"; }
        }
        
    } catch (e) {
        console.error("[WL_CHECK] Errore:", e);
        if (output) { output.textContent = "❌ Errore: " + e.message; output.style.color = "#f85149"; }
        if (status) { status.textContent = "❌ Errore di rete"; status.style.color = "#f85149"; }
    }
}

// ===============================
// AUTOCOMPLETE CATEGORIE (Resiliente)
// ===============================
function setupCategoryAutocomplete(inputId, suggestionBoxId) {
    const input = document.getElementById(inputId);
    const box = document.getElementById(suggestionBoxId);

    // Se l'input o il box dei suggerimenti non esistono in questa pagina/vista, esci senza errori
    if (!input || !box) return;

    input.addEventListener("input", () => {
        const val = input.value.toLowerCase();
        box.innerHTML = "";

        if (!val) {
            box.style.display = "none";
            input.style.border = "1px solid #30363d";
            return;
        }

        // Assicurati che WL_CATEGORIES esista per evitare altri crash
        if (typeof WL_CATEGORIES === 'undefined') return;

        const matches = WL_CATEGORIES.filter(c => c.startsWith(val));

        if (matches.length === 0) {
            input.style.border = "1px solid #ff4d4d"; // rosso
            box.style.display = "none";
            return;
        }

        input.style.border = "1px solid #238636"; // verde
        box.style.display = "block";

        matches.forEach(cat => {
            const item = document.createElement("div");
            item.textContent = cat;
            item.style.padding = "5px";
            item.style.cursor = "pointer";

            item.onclick = () => {
                input.value = cat;
                box.style.display = "none";
                input.style.border = "1px solid #238636";
            };

            box.appendChild(item);
        });
    });

    document.addEventListener("click", (e) => {
        if (box && !box.contains(e.target) && e.target !== input) {
            box.style.display = "none";
        }
    });
}

// Attiva autocomplete (ora protetto)
setupCategoryAutocomplete("wl_cat", "wl_cat_suggestions");
setupCategoryAutocomplete("wl_cat_rm", "wl_cat_rm_suggestions");

// Carica whitelist all’avvio
document.addEventListener("DOMContentLoaded", () => {
    if (typeof loadWhitelist === 'function') {
        loadWhitelist();
    }
});

// =====================================
//  SOC COPILOT PANEL - JAVASCRIPT
// =====================================
document.addEventListener("DOMContentLoaded", () => {
    const input = document.getElementById("copilot-input");
    const sendBtn = document.getElementById("copilot-send");
    const statusEl = document.getElementById("copilot-status");
    const respEl = document.getElementById("copilot-response");

    if (!input || !sendBtn || !statusEl || !respEl) {
        console.warn("SOC Copilot: elementi HTML non trovati.");
        return;
    }

    // Rendering Markdown + Azioni + Effetti
    function renderCopilotResponse(data) {

        // Stato
        statusEl.textContent =
            data.status === "ok" ? "✅ Risposta generata" :
            data.status === "critical" ? "🚨 ALERT CRITICO" :
            "⚠️ Errore";

        // 🔥 Glow rosso se critico
        if (data.status === "critical") {
            respEl.classList.add("copilot-critical");
            setTimeout(() => respEl.classList.remove("copilot-critical"), 1000);
        }

        // ============================
        // ✨ ANIMAZIONE TYPING
        // ============================
        respEl.innerHTML = "";
        const html = marked.parse(data.markdown || "");
        let i = 0;

        function typeChar() {
            respEl.innerHTML = html.slice(0, i);
            respEl.scrollTop = respEl.scrollHeight; // auto-scroll
            i++;
            if (i <= html.length) {
                setTimeout(typeChar, 5); // velocità typing
            }
        }

        typeChar();

        // ============================
        //  Azioni suggerite
        // ============================
        if (data.actions && data.actions.length > 0) {
            const actionsDiv = document.createElement("div");
            actionsDiv.className = "copilot-actions mt-3";

            data.actions.forEach(action => {
                const btn = document.createElement("button");
                btn.className = "btn btn-sm btn-outline-info me-2";
                btn.textContent = action.label;
                btn.onclick = () => handleCopilotAction(action);
                actionsDiv.appendChild(btn);
            });

            // Aggiungi dopo il typing
            setTimeout(() => {
                respEl.appendChild(document.createElement("hr"));
                respEl.appendChild(actionsDiv);
                respEl.scrollTop = respEl.scrollHeight;
            }, html.length * 5 + 50);
        }
    }

    // Quick Actions
    document.querySelectorAll(".copilot-suggest").forEach(btn => {
        btn.addEventListener("click", () => {
            input.value = btn.dataset.q;
            input.focus();
        });
    });

    // Invio richiesta
    async function callCopilot() {
        const q = input.value.trim();
        if (!q) return;

        sendBtn.disabled = true;   // 🔒 Protezione spam click
        statusEl.textContent = "⏳ Analisi in corso...";

        const context = {
            selectedIp: window.currentIp || null,
            activeView: "Dashboard"
        };

        try {
            const res = await fetch("/api/copilot", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ query: q, context })
            });

            const data = await res.json();
            renderCopilotResponse(data);

        } catch (err) {
            statusEl.textContent = "⚠️ Errore di rete";
            respEl.innerHTML = `<pre>${err}</pre>`;
        }

        sendBtn.disabled = false;  // 🔓 Riabilita bottone
    }

    sendBtn.addEventListener("click", callCopilot);

    input.addEventListener("keydown", (e) => {
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
            e.preventDefault();
            callCopilot();
        }
    });
});

// =====================================
//  Gestione delle azioni suggerite
// =====================================
function handleCopilotAction(action) {
    console.log("Eseguendo azione:", action);

    switch (action.type) {

        case "open_view":
            if (["flows", "alerts", "dns"].includes(action.payload.view)) {
                if (typeof openSidebar === "function") {
                    openSidebar(action.payload.ip);
                } else {
                    console.error("Funzione openSidebar non trovata!");
                }
            }
            break;

        case "wl_action":
            // Logica futura whitelist/blacklist
            break;

        default:
            console.warn("Azione Copilot non gestita:", action);
    }
}

// ---- AGGIUNTA BANS 24H ----
function updateBans24h() {
    fetch("/api/bans_24h")
        .then(res => res.json())
        .then(data => {
            const el = document.getElementById("bans-24h-count");
            if (el) el.innerText = data.count;
        })
        .catch(err => console.error("Errore fetch Bans 24h:", err));
}



// =====================================

// =====================================
//  VOICE CONTROL + COMANDI DIRETTI (VERSIONE FINALE)
// =====================================
document.addEventListener("DOMContentLoaded", () => {
    const micBtn = document.getElementById("copilot-mic");
    const input = document.getElementById("copilot-input");
    const statusEl = document.getElementById("copilot-status");
    const sendBtn = document.getElementById("copilot-send");
    
    if (!micBtn || !input) {
        console.warn("Voice Control: elementi HTML non trovati.");
        return;
    }
    
    const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRecognition) {
        micBtn.disabled = true;
        micBtn.innerHTML = "🚫";
        micBtn.title = "Riconoscimento vocale non supportato";
        return;
    }
    
    const recognition = new SpeechRecognition();
    recognition.lang = 'it-IT'; // ITALIANO - FISSO
    recognition.interimResults = true;
    recognition.continuous = false;
    recognition.maxAlternatives = 1;
    
    let isListening = false;
    
    // Funzione per normalizzare IP (converte "punto" in ".")
    function normalizeIP(ipStr) {
        return ipStr.replace(/punto/gi, ".").replace(/\s+/g, "").trim();
    }
    
    // Funzione per validare IP
    function isValidIP(ip) {
        const regex = /^(\d{1,3}\.){3}\d{1,3}$/;
        if (!regex.test(ip)) return false;
        return ip.split('.').every(octet => parseInt(octet) <= 255);
    }
    
    // Pattern comandi diretti (supportano "punto" e ".")
    const DIRECT_COMMANDS = [
        {
            pattern: /blocca\s+(?:l['']?ip\s+)?(\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3})/i,
            action: async (ipRaw) => {
                const ip = normalizeIP(ipRaw);
                if (!isValidIP(ip)) {
                    statusEl.textContent = `❌ IP non valido: ${ipRaw}`;
                    return;
                }
                statusEl.textContent = `🔒 Blocco IP ${ip} in corso...`;
                try {
                    const res = await fetch(`/api/ban_ip/${ip}`, {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ reason: "Comando vocale diretto" })
                    });
                    const data = await res.json();
                    if (data.success !== false) {
                        statusEl.textContent = `✅ IP ${ip} bloccato con successo`;
                    } else {
                        statusEl.textContent = `⚠️ Errore: ${data.error || 'Sconosciuto'}`;
                    }
                } catch (err) {
                    statusEl.textContent = `❌ Errore di rete durante il blocco`;
                }
            }
        },
        {
            pattern: /sblocca\s+(?:l['']?ip\s+)?(\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3})/i,
            action: async (ipRaw) => {
                const ip = normalizeIP(ipRaw);
                if (!isValidIP(ip)) {
                    statusEl.textContent = `❌ IP non valido: ${ipRaw}`;
                    return;
                }
                statusEl.textContent = `🔓 Sblocco IP ${ip} in corso...`;
                try {
                    const res = await fetch(`/api/unban/${ip}`, { method: "POST" });
                    const data = await res.json();
                    if (data.success !== false) {
                        statusEl.textContent = `✅ IP ${ip} sbloccato con successo`;
                    } else {
                        statusEl.textContent = `⚠️ IP ${ip} non trovato o già sbloccato`;
                    }
                } catch (err) {
                    statusEl.textContent = `❌ Errore di rete durante lo sblocco`;
                }
            }
        },
        {
            pattern: /isola\s+(?:l['']?host\s+)?(\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3})/i,
            action: (ipRaw) => {
                const ip = normalizeIP(ipRaw);
                if (!isValidIP(ip)) {
                    statusEl.textContent = `❌ IP non valido: ${ipRaw}`;
                    return;
                }
                statusEl.textContent = `🛡️ Isolamento host ${ip} in corso...`;
                input.value = `Isola l'host ${ip} bloccando tutto il traffico tranne il management`;
                sendBtn.click();
            }
        },
        {
            pattern: /analizza\s+(?:l['']?ip\s+)?(\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3}(?:[.\s]+punto[.\s]+|\.)\d{1,3})/i,
            action: (ipRaw) => {
                const ip = normalizeIP(ipRaw);
                if (!isValidIP(ip)) {
                    statusEl.textContent = `❌ IP non valido: ${ipRaw}`;
                    return;
                }
                statusEl.textContent = `🔍 Analisi threat intel per ${ip} in corso...`;
                input.value = `Analizza l'IP ${ip} e dimmi se è pericoloso`;
                sendBtn.click();
            }
        }
    ];
    
    micBtn.addEventListener("click", () => {
        if (isListening) {
            recognition.stop();
        } else {
            try {
                recognition.start();
            } catch (e) {
                statusEl.textContent = "⚠️ Impossibile avviare microfono";
            }
        }
    });
    
    recognition.onstart = () => {
        isListening = true;
        micBtn.innerHTML = "🔴 IT";
        micBtn.style.borderColor = "#ff4444";
        micBtn.style.color = "#ff4444";
        statusEl.textContent = "🎙️ In ascolto... parla ora";
    };
    
    recognition.onresult = (event) => {
        let interimTranscript = '';
        let finalTranscript = '';
        
        for (let i = event.resultIndex; i < event.results.length; i++) {
            const transcript = event.results[i][0].transcript;
            if (event.results[i].isFinal) {
                finalTranscript += transcript;
            } else {
                interimTranscript += transcript;
            }
        }
        
        if (finalTranscript) {
            console.log("🎙️ Trascrizione finale:", finalTranscript);
            
            // Controlla comandi diretti
            for (const cmd of DIRECT_COMMANDS) {
                const match = finalTranscript.match(cmd.pattern);
                if (match) {
                    console.log("✅ Comando diretto rilevato:", match[0]);
                    cmd.action(match[1]);
                    return; // Non inviare al Copilot
                }
            }
            
            // Se non è comando diretto, invia al Copilot
            input.value = finalTranscript;
            statusEl.textContent = "⏳ Analisi in corso...";
            sendBtn.click();
        } else if (interimTranscript) {
            input.value = interimTranscript;
            statusEl.textContent = "🎙️ " + interimTranscript;
        }
    };
    
    recognition.onerror = (event) => {
        console.error("Voice error:", event.error);
        let errorMsg = "⚠️ Errore vocale";
        switch(event.error) {
            case 'network': errorMsg = "⚠️ Errore di rete. Verifica connessione."; break;
            case 'not-allowed': errorMsg = "⚠️ Accesso microfono negato"; break;
            case 'no-speech': errorMsg = "⚠️ Nessun parlato rilevato"; break;
            case 'audio-capture': errorMsg = "⚠️ Microfono non disponibile"; break;
        }
        statusEl.textContent = errorMsg;
        isListening = false;
        micBtn.innerHTML = "🎙️ IT";
        micBtn.style.borderColor = "#00d4ff";
        micBtn.style.color = "#00d4ff";
    };
    
    recognition.onend = () => {
        isListening = false;
        micBtn.innerHTML = "🎙️ IT";
        micBtn.style.borderColor = "#00d4ff";
        micBtn.style.color = "#00d4ff";
    };
});

// ==========================================
//  NANOBOT TTS & DIRECT COMMANDS (FINAL v13)
// ==========================================
(function() {
    const ttsBtn = document.getElementById("copilot-tts");
    const testBtn = document.getElementById("copilot-tts-test");
    const input = document.getElementById("copilot-input");
    const statusEl = document.getElementById("copilot-status");
    const sendBtn = document.getElementById("copilot-send");
    const responseDiv = document.getElementById("copilot-response");

    if (!ttsBtn || !input || !sendBtn) {
        console.error("❌ Pulsanti TTS non trovati nel DOM");
        return;
    }

    let ttsEnabled = false;
    try {
        ttsEnabled = localStorage.getItem('nanobot_tts') === 'true';
    } catch(e) {
        console.warn("⚠️ localStorage bloccato");
    }

    function updateTtsUI() {
        if (ttsEnabled) {
            ttsBtn.classList.add('active');
            ttsBtn.innerHTML = "🔊 ON";
        } else {
            ttsBtn.classList.remove('active');
            ttsBtn.innerHTML = "🔊";
        }
    }
    
    updateTtsUI();

    ttsBtn.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        ttsEnabled = !ttsEnabled;
        
        try {
            localStorage.setItem('nanobot_tts', ttsEnabled.toString());
        } catch(err) {}
        
        updateTtsUI();
        console.log("🔊 TTS toggled. Stato:", ttsEnabled);
        statusEl.textContent = ttsEnabled ? "🔊 Risposta vocale ATTIVATA" : "🔇 Risposta vocale DISATTIVATA";
        
        if (ttsEnabled) {
            try {
                window.speechSynthesis.cancel();
                const u = new SpeechSynthesisUtterance("Sintesi vocale attivata");
                u.lang = 'it-IT';
                window.speechSynthesis.speak(u);
            } catch(err) {}
        }
    });

    if (testBtn) {
        testBtn.addEventListener("click", (e) => {
            e.preventDefault();
            console.log("🔊 Test TTS avviato");
            try {
                window.speechSynthesis.cancel();
                const u = new SpeechSynthesisUtterance("Test sintesi vocale riuscito");
                u.lang = 'it-IT';
                window.speechSynthesis.speak(u);
            } catch(err) {}
        });
    }

    if (responseDiv) {
        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                if (mutation.type === 'childList' && mutation.addedNodes.length > 0) {
                    if (ttsEnabled) {
                        try {
                            const text = responseDiv.innerText || responseDiv.textContent;
                            if (text && text.trim().length > 10) {
                                window.speechSynthesis.cancel();
                                const u = new SpeechSynthesisUtterance(text.replace(/[#*_`\[\]>]/g, ' ').trim());
                                u.lang = 'it-IT';
                                window.speechSynthesis.speak(u);
                            }
                        } catch(err) {}
                    }
                }
            });
        });
        observer.observe(responseDiv, { childList: true, subtree: true });
    }

    console.log("✅ Modulo TTS v13 caricato correttamente");
})();

/**
 * NANOBOT SOC: Dynamic Metric Color Coding (v3 - Perfect)
 * Applica colori semaforo SOLO ai valori usando gli ID specifici.
 */

/**
 * NANOBOT SOC: Dynamic Metric Color Coding
 */
function applyMetricColors() {
    const metricRules = {
        'ram_value': { type: 'ram', green: 4000, yellow: 6500 },
        'cpu_value': { type: 'cpu', green: 2.0, yellow: 4.0 },
        'gw_value': { type: 'gateway' },
        'disk_logs_value': { type: 'disk', green: 70, yellow: 85 },
        'disk_system_value': { type: 'disk', green: 70, yellow: 85 }
    };

    function getColorClass(value, type, rule) {
        if (!value) return '';
        const val = value.toString().trim();
        if (type === 'ram') {
            let val = parseFloat(value.replace(/[^0-9.]/g, ''));
            if (value.toUpperCase().includes('GB')) val *= 1000;
            if (isNaN(val)) return '';
            if (val < rule.green) return 'metric-green';
            if (val < rule.yellow) return 'metric-yellow';
            return 'metric-red';
        }
        else if (type === 'cpu') {
            let val = parseFloat(value.replace(/[^0-9.]/g, ''));
            if (isNaN(val)) return '';
            if (val < rule.green) return 'metric-green';
            if (val < rule.yellow) return 'metric-yellow';
            return 'metric-red';
        }
        else if (type === 'gateway') {
            const upper = value.toUpperCase();
            if (upper.includes('REACHABLE') || upper.includes('UP') || upper.includes('ONLINE')) return 'metric-green';
            if (upper.includes('DEGRADED') || upper.includes('SLOW') || upper.includes('LATENCY')) return 'metric-yellow';
            return 'metric-red';
        }
        else if (type === 'disk') {
            let val = parseFloat(value.replace(/[^0-9.]/g, ''));
            if (isNaN(val)) return '';
            if (val < rule.green) return 'metric-green';
            if (val < rule.yellow) return 'metric-yellow';
            return 'metric-red';
        }
        return '';
    }

    for (const [id, rule] of Object.entries(metricRules)) {
        const element = document.getElementById(id);
        if (element) {
            const value = element.innerText.trim();
            const colorClass = getColorClass(value, rule.type, rule);
            element.classList.remove('metric-green', 'metric-yellow', 'metric-red');
            if (colorClass) element.classList.add(colorClass);
        }
    }
}

/**
 * NANOBOT SOC: Copilot Clear Button Handler
 */
function initCopilotClear() {
    const clearBtn = document.getElementById('copilot-clear');
    const inputField = document.getElementById('copilot-input');

    if (clearBtn && inputField) {
        clearBtn.addEventListener('click', () => {
            inputField.value = '';
            inputField.focus();
            clearBtn.style.background = '#10b981';
            setTimeout(() => { clearBtn.style.background = '#6e7681'; }, 300);
        });

        inputField.addEventListener('input', () => {
            clearBtn.style.opacity = inputField.value.length > 0 ? '1' : '0.5';
        });
    }
}

// ==========================================
// UNICO INIT AL CARICAMENTO
// ==========================================
document.addEventListener('DOMContentLoaded', () => {
    applyMetricColors();
    initCopilotClear();
    setInterval(applyMetricColors, 2000);
});

const observer = new MutationObserver(applyMetricColors);
observer.observe(document.body, { childList: true, subtree: true, characterData: true });


// Funzioni per la gestione Paginazione e Ricerca Ban

// === BLOCCO UNIFICATO PAGINAZIONE E MAPPA ===

function updateGeoMapWithFilters() {
    fetch(`/api/geoip_bans?status=${currentBanStatus}&search=${encodeURIComponent(currentBanSearch)}`)
        .then(res => res.json())
        .then(data => {
            if (Array.isArray(data)) {
                geoipDataFull = data;
                renderGeoLayers();
            }
        }).catch(err => console.error("Errore fetch GeoIP:", err));
}


// === FUNZIONI FINALI PAGINAZIONE E MAPPA ===
function updateGeoMapWithFilters() {
    fetch(`/api/geoip_bans?status=${currentBanStatus}&search=${encodeURIComponent(currentBanSearch)}`)
        .then(res => res.json())
        .then(data => {
            if (Array.isArray(data)) {
                geoipDataFull = data;
                renderGeoLayers();
            }
        }).catch(err => console.error("Errore fetch GeoIP:", err));
}

async function refreshBans(page = 1) {
    currentBanPage = page;
    const searchInput = document.getElementById('ban-search-input');
    currentBanSearch = searchInput ? searchInput.value : "";
    
    try {
        const url = `/api/bans?page=${currentBanPage}&limit=${bansPerPage}&search=${encodeURIComponent(currentBanSearch)}&status=${currentBanStatus}`;
        const res = await fetch(url);
        const data = await res.json();
        
        const table = document.getElementById("bansTable");
        if (!table) return;
        
        table.innerHTML = `<tr><th>IP</th><th>Reason</th><th>Score</th><th>Status</th><th>Date/Time</th></tr>`;
        
        const bansList = data.bans || [];
        const totalPages = data.pages || 1;
        
        const pageInfo = document.getElementById('ban-page-info');
        if (pageInfo) pageInfo.textContent = `Pagina ${data.page} di ${totalPages}`;

        bansList.forEach(ban => {
            const row = table.insertRow();
            const isActive = ban.status === 'ACTIVE';
            row.innerHTML = `
                <td>${ban.ip}</td>
                <td>${ban.reason || '-'}</td>
                <td>${ban.score || '-'}</td>
                <td><span class="badge ${isActive ? 'bg-success' : 'bg-secondary'}">${isActive ? 'Attivo' : 'Inattivo'}</span></td>
                <td>${ban.timestamp || '-'}</td>
            `;
        });
    } catch (e) {
        console.error("Errore caricamento ban:", e);
    }
    updateGeoMapWithFilters();
}

function changeBanPage(delta) {
    const pageInfo = document.getElementById('ban-page-info');
    if (!pageInfo) return;
    const match = pageInfo.textContent.match(/Pagina (\d+)/);
    let currentPage = match ? parseInt(match[1]) : 1;
    let newPage = currentPage + delta;
    if (newPage < 1) newPage = 1;
    refreshBans(newPage);
}

function setFilter(type) {
    currentBanStatus = type;
    const searchInput = document.getElementById('ban-search-input');
    if (searchInput) searchInput.value = "";
    currentBanSearch = "";
    refreshBans(1);
}

window.loadBans = function() { refreshBans(1); };
