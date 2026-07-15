/* ============================
   OVERVIEW
   ============================ */
function renderOverview(data) {
    const badge = (count) => {
        if (count > 1) return `<span style="background:#238636;color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;">OK</span>`;
        if (count === 1) return `<span style="background:#b08800;color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;">PARTIAL</span>`;
        return `<span style="background:#da3633;color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;">NONE</span>`;
    };

    return `
        <table class="table">
            <tr><th>Parametro</th><th>Valore</th><th>Stato</th></tr>
            <tr><td>Baseline</td><td>${data.delta_keys}</td><td>${badge(data.delta_keys)}</td></tr>
            <tr><td>Drift</td><td>${data.drift_keys}</td><td>${badge(data.drift_keys)}</td></tr>
            <tr><td>Risk</td><td>${data.risk_keys}</td><td>${badge(data.risk_keys)}</td></tr>
            <tr><td>Stability</td><td>${data.stability_keys}</td><td>${badge(data.stability_keys)}</td></tr>
            <tr><td>Host tracciati</td><td>${data.hosts_tracked}</td>
                <td><span style="background:#238636;color:#fff;padding:2px 6px;border-radius:4px;font-size:12px;">TELEMETRIA ATTIVA</span></td></tr>
        </table>
    `;
}

/* ============================
   MINI SPARKLINE
   ============================ */
function renderSparkline(values) {
    const max = Math.max(...values);
    const min = Math.min(...values);

    return `
        <svg width="120" height="30">
            <polyline
                fill="none"
                stroke="#00d4ff"
                stroke-width="2"
                points="${values.map((v,i)=>`${i*10},${30 - ((v-min)/(max-min+0.0001))*30}`).join(" ")}"
            />
        </svg>
    `;
}

function renderHostSparklines(data) {
    let html = "";
    for (const ip in data.hosts) {
        const safeId = ip.replace(/\./g, '-');
        // Contenitore con altezza FISSA per evitare l'espansione di Chart.js
        html += `
            <div style="margin-bottom:15px; background:#161b22; padding:10px; border-radius:6px; height: 80px; position: relative;">
                <strong style="color:#58a6ff; display:block; margin-bottom:5px; font-size: 0.9em;">${ip}</strong>
                <div style="height: 50px; position: relative;">
                    <canvas id="spark-${safeId}"></canvas>
                </div>
            </div>
        `;
    }
    
    // Inizializzazione differita per assicurare che il DOM sia pronto
    setTimeout(() => {
        for (const ip in data.hosts) {
            const history = data.hosts[ip];
            const safeId = ip.replace(/\./g, '-');
            const canvasEl = document.getElementById(`spark-${safeId}`);
            
            if (canvasEl && typeof Chart !== 'undefined') {
                // FIX CRUCIALE: Distruggi il grafico esistente se c'è, per evitare sovrapposizioni nere
                const existingChart = Chart.getChart(canvasEl);
                if (existingChart) {
                    existingChart.destroy();
                }

                // Usa dati reali se disponibili, altrimenti fallback
                const trendData = history.length > 1 
                    ? history.map(e => (e.dns_count ?? e.dns ?? 0) + (e.tls_count ?? e.tls ?? 0))
                    : [10, 20, 15, 30, 25, 40];

                new Chart(canvasEl, {
                    type: 'line',
                    data: {
                        labels: trendData.map((_, i) => i),
                        datasets: [{
                            data: trendData,
                            borderColor: '#3fb950',
                            borderWidth: 2,
                            pointRadius: 0,
                            fill: true,
                            backgroundColor: 'rgba(63, 185, 80, 0.1)',
                            tension: 0.4
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false, // Ora sicuro perché il parent ha height: 50px
                        plugins: { legend: { display: false }, tooltip: { enabled: false } },
                        scales: { x: { display: false }, y: { display: false } },
                        animation: { duration: 0 } // Disabilita animazione per performance e stabilità
                    }
                });
            }
        }
    }, 150);
    
    return html;
}

/* ============================
   TABELLE (ORIGINALE)
   ============================ */
function renderTable(data) {
    const ips = Object.keys(data);
    if (ips.length === 0) {
        return `<p style="color:#8b949e;">Nessun dato disponibile.</p>`;
    }

    let html = "<table class='table'><tr>";

    const firstIp = ips[0];
    const firstRow = data[firstIp][0];

    for (const key of Object.keys(firstRow)) {
        html += `<th style="color:#00d4ff;">${key}</th>`;
    }
    html += "</tr>";

    for (const ip of ips) {
        data[ip].forEach(entry => {
            html += "<tr>";
            for (const key of Object.keys(entry)) {
                const val = entry[key];
                let color = "#c9d1d9";

                if (typeof val === "number") {
                    if (val > 1000) color = "#ff5555";
                    else if (val > 100) color = "#ffaa00";
                    else color = "#3fb950";
                }

                html += `<td style="color:${color};">${val}</td>`;
            }
            html += "</tr>";
        });
    }

    html += "</table>";
    return html;
}

function renderPaginatedTable(containerId, data, perPage = 20) {
    const container = document.getElementById(containerId);
    container.innerHTML = "";

    const ips = Object.keys(data);
    let rows = [];

    ips.forEach(ip => {
        data[ip].forEach(entry => {
            rows.push({ ip, ...entry });
        });
    });

    // Sort by timestamp desc
    rows.sort((a, b) => {
        const ta = a.ts || a.timestamp || 0;
        const tb = b.ts || b.timestamp || 0;
        return new Date(tb) - new Date(ta);
    });

    let page = 0;

    function renderPage() {
        const start = page * perPage;
        const end = start + perPage;
        const slice = rows.slice(start, end);

        if (slice.length === 0) {
            container.innerHTML = `<p style="color:#8b949e;">Nessun dato disponibile.</p>`;
            return;
        }

        let html = "<table class='table'><tr>";
        const keys = Object.keys(slice[0]);
        keys.forEach(k => html += `<th style="color:#00d4ff;">${k}</th>`);
        html += "</tr>";

        slice.forEach(entry => {
            html += "<tr>";
            keys.forEach(k => html += `<td style="color:#c9d1d9;">${entry[k]}</td>`);
            html += "</tr>";
        });

        html += "</table>";
        container.innerHTML = html;

        // Navigation buttons
        const nav = document.createElement("div");
        nav.style = "margin-top:10px;display:flex;gap:10px;";

        const prevBtn = document.createElement("button");
        prevBtn.textContent = "Pagina precedente";
        prevBtn.style = "padding:8px 12px;background:#00d4ff;color:#000;border:none;border-radius:4px;cursor:pointer;";
        prevBtn.onclick = () => { if (page > 0) { page--; renderPage(); } };

        const nextBtn = document.createElement("button");
        nextBtn.textContent = "Pagina successiva";
        nextBtn.style = "padding:8px 12px;background:#00d4ff;color:#000;border:none;border-radius:4px;cursor:pointer;";
        nextBtn.onclick = () => { if (end < rows.length) { page++; renderPage(); } };

        if (page > 0) nav.appendChild(prevBtn);
        if (end < rows.length) nav.appendChild(nextBtn);

        container.appendChild(nav);
    }

    renderPage();
}

function renderTableLimited(data, limit = 20) {
    const ips = Object.keys(data);
    if (ips.length === 0) {
        return `<p style="color:#8b949e;">Nessun dato disponibile.</p>`;
    }

    let rows = [];
    ips.forEach(ip => {
        data[ip].forEach(entry => {
            rows.push({ ip, ...entry });
        });
    });

    // Sort by timestamp desc
    rows.sort((a, b) => {
        const ta = a.ts || a.timestamp || 0;
        const tb = b.ts || b.timestamp || 0;
        return new Date(tb) - new Date(ta);
    });

    const limited = rows.slice(0, limit);

    let html = "<table class='table'><tr>";
    const keys = Object.keys(limited[0]);
    keys.forEach(k => html += `<th style="color:#00d4ff;">${k}</th>`);
    html += "</tr>";

    limited.forEach(entry => {
        html += "<tr>";
        keys.forEach(k => html += `<td style="color:#c9d1d9;">${entry[k]}</td>`);
        html += "</tr>";
    });

    html += "</table>";
    return html;
}

function appendPaginatedRows(containerId, data) {
    let page = 1;
    const perPage = 20;

    const container = document.getElementById(containerId);
    if (!container) return;

    const table = container.querySelector("table");
    if (!table) return;

    // Flatten
    const ips = Object.keys(data);
    let rows = [];
    ips.forEach(ip => {
        data[ip].forEach(entry => {
            rows.push({ ip, ...entry });
        });
    });

    // Sort by timestamp desc
    rows.sort((a, b) => {
        const ta = a.ts || a.timestamp || 0;
        const tb = b.ts || b.timestamp || 0;
        return new Date(tb) - new Date(ta);
    });

    function appendPage() {
        const start = page * perPage;
        const end = start + perPage;
        const slice = rows.slice(start, end);

        if (slice.length === 0) return;

        const keys = Object.keys(slice[0]);

        slice.forEach(entry => {
            let tr = "<tr>";
            keys.forEach(k => tr += `<td style="color:#c9d1d9;">${entry[k]}</td>`);
            tr += "</tr>";
            table.innerHTML += tr;
        });

        page++;

        if (end >= rows.length) {
            loadBtn.style.display = "none";
        }
    }

    const loadBtn = document.createElement("button");
    loadBtn.textContent = "Carica altri";
    loadBtn.style = "margin-top:10px;padding:8px 12px;background:#00d4ff;color:#000;border:none;border-radius:4px;cursor:pointer;";
    loadBtn.onclick = appendPage;

    if (rows.length > perPage) {
        container.appendChild(loadBtn);
    }
}

/* ============================
   PAGINAZIONE DRIFT (NUOVO)
   ============================ */
function paginateDrift(data, page, perPage) {
    const ips = Object.keys(data);
    let rows = [];

    // Filtro 24h
    const cutoff = Date.now() - (24 * 60 * 60 * 1000);

    ips.forEach(ip => {
        data[ip].forEach(entry => {
            const ts = new Date(entry.timestamp || entry.ts).getTime();
            if (ts >= cutoff) {
                rows.push({ ip, ...entry });
            }
        });
    });

    // Ordina per timestamp decrescente
    rows.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    // Limite massimo 100
    rows = rows.slice(0, 100);

    // Paginazione
    const start = (page - 1) * perPage;
    const end = start + perPage;

    return {
        pageRows: rows.slice(start, end),
        total: rows.length
    };
}

function renderDriftPaginated(data) {
    let page = 1;
    const perPage = 20;

    const container = document.getElementById("persona-drift");
    container.innerHTML = "";

    function renderPage() {
        const { pageRows, total } = paginateDrift(data, page, perPage);

        if (pageRows.length === 0 && page === 1) {
            container.innerHTML = `<p style="color:#8b949e;">Nessun dato disponibile (ultime 24h).</p>`;
            return;
        }

        let html = "<table class='table'><tr>";

        const keys = Object.keys(pageRows[0]);
        keys.forEach(k => {
            html += `<th style="color:#00d4ff;">${k}</th>`;
        });
        html += "</tr>";

        pageRows.forEach(entry => {
            html += "<tr>";
            keys.forEach(k => {
                html += `<td style="color:#c9d1d9;">${entry[k]}</td>`;
            });
            html += "</tr>";
        });

        html += "</table>";

        container.innerHTML = html;

        // Bottone "Carica altri"
        if (page * perPage < total) {
            const btn = document.createElement("button");
            btn.textContent = "Carica altri";
            btn.style = "margin-top:10px;padding:8px 12px;background:#00d4ff;color:#000;border:none;border-radius:4px;cursor:pointer;";
            btn.onclick = () => {
                page++;
                renderPage();
            };
            container.appendChild(btn);
        }
    }

    renderPage();
}

function renderRiskPaginated(data) {
    let page = 1;
    const perPage = 20;

    const container = document.getElementById("persona-risk");
    container.innerHTML = "";

    function renderPage() {
        const ips = Object.keys(data);
        let rows = [];

        ips.forEach(ip => {
            data[ip].forEach(entry => {
                rows.push({ ip, ...entry });
            });
        });

        rows.sort((a, b) => new Date(b.ts) - new Date(a.ts));

        const start = (page - 1) * perPage;
        const end = start + perPage;
        const pageRows = rows.slice(start, end);

        if (pageRows.length === 0 && page === 1) {
            container.innerHTML = `<p style="color:#8b949e;">Nessun dato disponibile.</p>`;
            return;
        }

        let html = "<table class='table'><tr>";
        const keys = Object.keys(pageRows[0]);
        keys.forEach(k => html += `<th style="color:#00d4ff;">${k}</th>`);
        html += "</tr>";

        pageRows.forEach(entry => {
            html += "<tr>";
            keys.forEach(k => html += `<td style="color:#c9d1d9;">${entry[k]}</td>`);
            html += "</tr>";
        });

        html += "</table>";
        container.innerHTML = html;

        if (end < rows.length) {
            const btn = document.createElement("button");
            btn.textContent = "Carica altri";
            btn.style = "margin-top:10px;padding:8px 12px;background:#00d4ff;color:#000;border:none;border-radius:4px;cursor:pointer;";
            btn.onclick = () => { page++; renderPage(); };
            container.appendChild(btn);
        }
    }

    renderPage();
}

function renderStabilityPaginated(data) {
    let page = 1;
    const perPage = 20;

    const container = document.getElementById("persona-stability");
    container.innerHTML = "";

    function renderPage() {
        const ips = Object.keys(data);
        let rows = [];

        ips.forEach(ip => {
            data[ip].forEach(entry => {
                rows.push({ ip, ...entry });
            });
        });

        rows.sort((a, b) => new Date(b.ts) - new Date(a.ts));

        const start = (page - 1) * perPage;
        const end = start + perPage;
        const pageRows = rows.slice(start, end);

        if (pageRows.length === 0 && page === 1) {
            container.innerHTML = `<p style="color:#8b949e;">Nessun dato disponibile.</p>`;
            return;
        }

        let html = "<table class='table'><tr>";
        const keys = Object.keys(pageRows[0]);
        keys.forEach(k => html += `<th style="color:#00d4ff;">${k}</th>`);
        html += "</tr>";

        pageRows.forEach(entry => {
            html += "<tr>";
            keys.forEach(k => html += `<td style="color:#c9d1d9;">${entry[k]}</td>`);
            html += "</tr>";
        });

        html += "</table>";
        container.innerHTML = html;

        if (end < rows.length) {
            const btn = document.createElement("button");
            btn.textContent = "Carica altri";
            btn.style = "margin-top:10px;padding:8px 12px;background:#00d4ff;color:#000;border:none;border-radius:4px;cursor:pointer;";
            btn.onclick = () => { page++; renderPage(); };
            container.appendChild(btn);
        }
    }

    renderPage();
}

/* ============================
   DRIFT CHART
   ============================ */
function renderDriftChart(driftData) {
    const ips = Object.keys(driftData);
    if (ips.length === 0) return;

    const ip = ips[0];
    const entries = driftData[ip];

    const labels = entries.map(e => e.ts);
    const values = entries.map(e => e.avg_dns_ratio_delta);

    const canvas = document.getElementById("driftChart");
    if (!canvas) return;

    const ctx = canvas.getContext("2d");

    const up = values[values.length - 1] >= values[0];

    new Chart(ctx, {
        type: "line",
        data: {
            labels: labels,
            datasets: [{
                label: `Drift Trend (${ip})`,
                data: values,
                borderColor: up ? "#3fb950" : "#ff5555",
                backgroundColor: "rgba(0,212,255,0.15)",
                borderWidth: 3,
                tension: 0.4,
                pointRadius: 4,
                pointBackgroundColor: "#00d4ff"
            }]
        },
        options: {
            responsive: true,
            scales: {
                x: { ticks: { color: "#c9d1d9" } },
                y: { ticks: { color: "#c9d1d9" } }
            },
            plugins: {
                legend: { labels: { color: "#c9d1d9" } }
            }
        }
    });
}

/* ============================
   MAPPA DARK + HEATMAP
   ============================ */
function renderHeatmap(hosts) {
    const map = L.map("persona-map").setView([41.1, 16.8], 11);

    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png", {
        maxZoom: 18
    }).addTo(map);

    const points = [];

    for (const ip in hosts) {
        hosts[ip].forEach(entry => {
            const dns = entry.dns_count || 0;
            const tls = entry.tls_count || 0;

            let intensity = (dns + tls) / 500;
            if (intensity < 0.05) intensity = 0.05;

            const lat = 41.1 + (Math.random() - 0.5) * 0.1;
            const lon = 16.8 + (Math.random() - 0.5) * 0.1;

            points.push([lat, lon, intensity]);
        });
    }

    L.heatLayer(points, { radius: 35, blur: 25 }).addTo(map);
}

/* ============================
   RISK RADAR
   ============================ */
function renderRiskRadar(data) {
    const canvas = document.getElementById("riskRadar");
    if (!canvas) return;

    const ips = Object.keys(data.risk);
    if (ips.length === 0) return;

    const ctx = canvas.getContext("2d");

    const labels = ips;
    const values = ips.map(ip => {
        const r = data.risk[ip];
        if (!r || r.length === 0) return 0;
        return r[r.length - 1].risk_score;
    });

    new Chart(ctx, {
        type: "radar",
        data: {
            labels: labels,
            datasets: [{
                label: "Risk Radar",
                data: values,
                backgroundColor: "rgba(255, 99, 132, 0.2)",
                borderColor: "#ff5555",
                borderWidth: 2,
                pointBackgroundColor: "#00d4ff"
            }]
        },
        options: {
            scales: {
                r: {
                    angleLines: { color: "#444" },
                    grid: { color: "#666" },
                    pointLabels: { color: "#fff" }
                }
            }
        }
    });
}


/* ============================
   DETTAGLI HOST (CLICK HANDLER)
   ============================ */
function showHostDetails(ip, isInternal) {
    console.log("🔥 [CLICK REGISTRATO] IP:", ip, "Internal:", isInternal);
    alert(`📊 Dettagli comportamentali per: ${ip}\n\nTipo: ${isInternal ? 'Host Interno' : 'Destinazione Esterna'}\n\n(Futuro: apertura modal con profilo completo)`);
}

/* ============================
   TIMELINE
   ============================ */
function renderTimeline(hosts) {
    let internalHTML = "";
    let externalHTML = "";

    for (const ip in hosts) {
        const isInternal = ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.");
        const hostData = hosts[ip];
        
        // Estraiamo i dati per il riepilogo (prendiamo l'ultimo elemento o valori di default)
        const lastEntry = Array.isArray(hostData) ? hostData[hostData.length - 1] : hostData;
        const status = lastEntry?.persona_status || lastEntry?.status || "N/A";
        const risk = lastEntry?.risk_score || lastEntry?.score || "N/A";
        const dnsRatio = lastEntry?.dns_ratio !== undefined ? lastEntry.dns_ratio : "N/A";
        const tags = lastEntry?.persona_reasons || lastEntry?.behavior_tags || [];
        const tagsStr = Array.isArray(tags) && tags.length > 0 ? tags.join(', ') : 'Nessun tag anomalo';

        let sectionHTML = `
            <details style="margin-top:10px; background:#161b22; padding:10px; border-radius:6px; border-left: 3px solid ${isInternal ? '#3fb950' : '#f85149'};">
                <summary style="color:${isInternal ? '#3fb950' : '#f85149'}; cursor:pointer; font-weight:bold; font-size:1.05em;">
                    ${ip} <span style="font-size:0.85em; opacity:0.8; font-weight:normal;">${isInternal ? "(Host Interno)" : "(Destinazione Esterna)"}</span>
                </summary>
                <div style="margin-top:12px; padding-top:10px; border-top:1px solid #30363d; color:#c9d1d9; font-size:0.9em; line-height:1.6;">
                    <p style="margin:4px 0;"><strong>🛡️ Stato Persona:</strong> <span style="color:#58a6ff;">${status}</span></p>
                    <p style="margin:4px 0;"><strong>⚠️ Risk Score:</strong> <span style="color:#f85149;">${risk}</span></p>
                    <p style="margin:4px 0;"><strong>🌐 DNS Ratio:</strong> ${dnsRatio}</p>
                    <p style="margin:4px 0;"><strong>🏷️ Behavior Tags:</strong> ${tagsStr}</p>
                </div>
            </details>
        `;

        if (isInternal) internalHTML += sectionHTML;
        else externalHTML += sectionHTML;
    }

    return { internalHTML, externalHTML };
}

/* ============================
   CARICAMENTO PRINCIPALE
   ============================ */
async function loadPersona() {
    try {
        const resp = await fetch("/persona");
        if (!resp.ok) {
            document.getElementById("persona-overview").textContent =
                "Errore nel caricamento dei dati persona: " + resp.status;
            return;
        }

        const data = await resp.json();

        // OVERVIEW
        document.getElementById("persona-overview").innerHTML =
            renderOverview({
                delta_keys: Object.keys(data.delta).length,
                drift_keys: Object.keys(data.drift).length,
                risk_keys: Object.keys(data.risk).length,
                stability_keys: Object.keys(data.stability).length,
                hosts_tracked: Object.keys(data.hosts).length,
            });

        // DRIFT PAGINATO (NUOVO)
        renderPaginatedTable("persona-drift", data.drift, 20);

        // RISK PAGINATO
        renderPaginatedTable("persona-risk", data.risk, 20);

        // STABILITY PAGINATO
        renderPaginatedTable("persona-stability", data.stability, 20);

        // DRIFT CHART
        renderDriftChart(data.drift);

        // MAPPA
        renderHeatmap(data.hosts);

        // TIMELINE
        const timelines = renderTimeline(data.hosts);

        document.getElementById("persona-timeline-internal").innerHTML =
            timelines.internalHTML;

        document.getElementById("persona-timeline-external").innerHTML =
            timelines.externalHTML;

        // SPARKLINE HOST
        document.getElementById("host-sparkline").innerHTML =
            renderHostSparklines(data);

        // RISK RADAR
        renderRiskRadar(data);

    } catch (e) {
        document.getElementById("persona-overview").textContent =
            "Eccezione nel caricamento persona: " + e;
    }
}

document.addEventListener("DOMContentLoaded", loadPersona);
