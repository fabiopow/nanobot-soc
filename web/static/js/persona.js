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
        const history = data.hosts[ip];
        const values = history.map(e => e.dns_count + e.tls_count);
        html += `
            <div style="margin-bottom:10px;">
                <strong style="color:#00d4ff;">${ip}</strong><br>
                ${renderSparkline(values)}
            </div>
        `;
    }
    return html;
}

/* ============================
   TABELLE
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
   MAPPA DARK + HEATMAP AGGRESSIVA
   ============================ */
function renderHeatmap(hosts) {
    const map = L.map("persona-map").setView([41.1, 16.8], 11);

    // DARK MODE TILE (NO 401)
    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}.png", {
        maxZoom: 18
    }).addTo(map);

    const points = [];

    for (const ip in hosts) {
        hosts[ip].forEach(entry => {
            const dns = entry.dns_count || 0;
            const tls = entry.tls_count || 0;

            // HEATMAP AGGRESSIVA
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
   TIMELINE
   ============================ */
function renderTimeline(hosts) {
    let internalHTML = "";
    let externalHTML = "";

    for (const ip in hosts) {

        const isInternal = ip.startsWith("192.168.");

        let sectionHTML = `
            <details style="margin-top:10px;">
                <summary style="color:${isInternal ? "#3fb950" : "#ff5555"};cursor:pointer;">
                    ${ip} ${isInternal ? "(Internal)" : "(External)"}
                </summary>
                <ul style="list-style:none; padding-left:0; margin-top:8px;">
        `;

        hosts[ip].forEach(entry => {
            const dns = entry.dns_count;
            const tls = entry.tls_count;
            const e = entry.avg_e;

            const color =
                dns === 0 && tls === 0 ? "#8b949e" :
                dns > 1000 || tls > 1000 ? "#ff5555" :
                dns > 100 || tls > 100 ? "#ffaa00" :
                "#3fb950";

            sectionHTML += `
                <li style="margin-bottom:8px; padding:10px; background:#161b22; border-radius:6px;">
                    <span style="color:${color}; font-weight:bold;">${entry.timestamp}</span>
                    <br>
                    <span style="color:#00d4ff;">DNS:</span> ${dns}
                    <span style="color:#00d4ff;"> | TLS:</span> ${tls}
                    <span style="color:#00d4ff;"> | avg_e:</span> ${e}
                </li>
            `;
        });

        sectionHTML += `
                </ul>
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

        // TABELLE
        document.getElementById("persona-drift").innerHTML =
            renderTable(data.drift);

        document.getElementById("persona-risk").innerHTML =
            renderTable(data.risk);

        document.getElementById("persona-stability").innerHTML =
            renderTable(data.stability);

        // DRIFT CHART
        renderDriftChart(data.drift);

        // MAPPA DARK + HEATMAP AGGRESSIVA
        renderHeatmap(data.hosts);

        // TIMELINE SEPARATA INTERNAL / EXTERNAL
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
