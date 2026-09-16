// Behavioral Intelligence Dashboard - JavaScript v2 (FULL VERSION)

let allIPs = [];
let currentChart = null;

document.addEventListener('DOMContentLoaded', function() {
    console.log('🧬 Behavioral Intelligence Dashboard v2 initialized');

    loadIPList();

    const ipInput = document.getElementById('ipSearch');

    ipInput.addEventListener('input', function() {
        const ip = this.value.trim();
        if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
            loadAllData(ip);
        }
    });

    ipInput.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            const ip = this.value.trim();
            if (ip) loadAllData(ip);
        }
    });
});

/* ============================================================
   COLOR ENGINE — TESTO + BADGE (SOC-GRADE)
   ============================================================ */

function colorText(value, level) {
    const colors = {
        critical: '#dc3545',
        high:     '#fd7e14',
        warning:  '#ffc107',
        stable:   '#198754',
        info:     '#0d6efd'
    };
    return `<span style="color:${colors[level]}; font-weight:600;">${value}</span>`;
}

function badgeSeverity(value) {
    const v = (value || '').toUpperCase();
    if (v.includes("MAJOR")) return `<span class="badge-major">MAJOR</span>`;
    if (v.includes("MINOR")) return `<span class="badge-minor">MINOR</span>`;
    return `<span class="badge-stable">STABLE</span>`;
}

function colorByPSI(psi) {
    if (psi >= 60) return colorText(psi, 'stable');
    if (psi >= 40) return colorText(psi, 'warning');
    return colorText(psi, 'critical');
}

function colorByStatus(status) {
    const s = (status || '').toUpperCase();
    if (s.includes('CRITICAL')) return colorText(status, 'critical');
    if (s.includes('WARNING')) return colorText(status, 'warning');
    return colorText(status, 'stable');
}

function colorBySeverity(sev) {
    const s = (sev || '').toUpperCase();
    if (s.includes('MAJOR')) return colorText(sev, 'critical');
    if (s.includes('MINOR')) return colorText(sev, 'warning');
    return colorText(sev, 'stable');
}

function colorByDirection(dir) {
    const d = (dir || '').toUpperCase();
    if (d === 'DOWN') return colorText(dir, 'critical');
    if (d === 'UP') return colorText(dir, 'warning');
    return colorText(dir, 'stable');
}

/* ============================================================
   RISK SUMMARY PANEL
   ============================================================ */

function updateRiskSummary(overview, trend, evolution) {
    document.getElementById('summaryStatus').innerHTML =
        colorByStatus(overview.persona_status);

    document.getElementById('summaryPsi').innerHTML =
        colorByPSI(overview.psi_v2);

    document.getElementById('summaryTrend').innerHTML =
        colorByDirection(trend.direction);

    document.getElementById('summarySeverity').innerHTML =
        badgeSeverity(evolution.psi_severity);

    document.getElementById('summaryEsc').innerHTML =
        badgeSeverity(evolution.risk_escalation);

    document.getElementById('summaryProjection').innerHTML =
        colorByPSI(trend.projection);
}

/* ============================================================
   BEHAVIORAL DRIFT PANEL
   ============================================================ */

function updateBehavioralDrift(evolution) {
    // Guard: evolution e tutti i sub-campi potrebbero essere undefined
    if (!evolution) evolution = {};
    const psi = (typeof evolution.psi_delta === 'number') ? evolution.psi_delta : 0;
    const risk = (typeof evolution.risk_delta === 'number') ? evolution.risk_delta : 0;
    const statusShift = evolution.status_shift || 'STABLE';
    const psiSeverity = evolution.psi_severity || 'LOW';

    document.getElementById('driftPsi').innerHTML =
        colorText(psi.toFixed(2), 'info');

    document.getElementById('driftRisk').innerHTML =
        colorText(risk, 'info');

    document.getElementById('driftShift').innerHTML =
        badgeSeverity(statusShift);

    document.getElementById('driftSeverity').innerHTML =
        badgeSeverity(psiSeverity);

    const direction =
        psi > 0 ? 'UP' :
        psi < 0 ? 'DOWN' : 'FLAT';

    document.getElementById('driftDirection').innerHTML =
        colorByDirection(direction);

    document.getElementById('driftMagnitude').innerHTML =
        colorText(Math.abs(evolution.psi_delta).toFixed(2), 'info');
}

/* ============================================================
   HOST IDENTITY PANEL
   ============================================================ */

async function updateHostIdentity(ip) {
    // ⚠️ Disabled: /api/profile endpoint non disponibile
    // TODO: Implementare endpoint quando necessario
    const el = document.getElementById('hostIdentity');
    if (el) {
        el.innerHTML = `<span style="color: #58a6ff;">${ip}</span>`;
    }
}


function updateThreatGauge(overview) {
    const score = overview.risk_score || 0;

    let category = "LOW";
    let color = "#198754"; // green

    if (score >= 70) {
        category = "CRITICAL";
        color = "#dc3545";
    } else if (score >= 50) {
        category = "HIGH";
        color = "#fd7e14";
    } else if (score >= 30) {
        category = "MEDIUM";
        color = "#ffc107";
    }

    document.getElementById('threatLevel').textContent = score;
    document.getElementById('threatCategory').textContent = category;

    const bar = document.getElementById('threatGaugeBar');
    bar.style.width = `${score}%`;
    bar.style.backgroundColor = color;
}

/* ============================================================
   LOAD IP LIST
   ============================================================ */

async function loadIPList() {
    try {
        const response = await fetch('/api/persona/heatmap');
        const data = await response.json();

        if (data.entries && data.entries.length > 0) {
            allIPs = [...new Set(data.entries.map(e => e.ip))].sort();

            const datalist = document.getElementById('ipList');
            datalist.innerHTML = '';

            allIPs.forEach(ip => {
                const option = document.createElement('option');
                option.value = ip;
                datalist.appendChild(option);
            });

            console.log(`✅ Loaded ${allIPs.length} IPs`);
        }
    } catch (error) {
        console.error('❌ Error loading IP list:', error);
    }
}

/* ============================================================
   LOAD ALL DATA
   ============================================================ */

async function loadAllData(ip) {
    console.log(`📊 Loading data for ${ip}...`);

    const [overview, trend, evolution] = await Promise.all([
        fetch(`/api/persona/overview?ip=${ip}`).then(r => r.json()),
        fetch(`/api/persona/trend_v2?ip=${ip}`).then(r => r.json()),
        fetch(`/api/persona/evolution_v2?ip=${ip}`).then(r => r.json())
    ]);

    loadOverview(ip);
    loadTrendV2(ip);
    loadEvolutionV2(ip);
    loadPSITimeline(ip);

    updateRiskSummary(overview, trend, evolution);
    updateBehavioralDrift(evolution);
    updateHostIdentity(ip);
    updateThreatGauge(overview);

    loadHeatmap();
}

/* ============================================================
   OVERVIEW
   ============================================================ */

async function loadOverview(ip) {
    try {
        // Carica overview e host_identity in parallelo
        const [overviewRes, identityRes] = await Promise.all([
            fetch(`/api/persona/overview?ip=${ip}`),
            fetch(`/api/persona/host_identity?ip=${ip}`)
        ]);
        
        const data = await overviewRes.json();
        const identity = await identityRes.json();

        document.getElementById('personaStatus').innerHTML =
            colorByStatus(data.persona_status || '-');

        document.getElementById('psiValue').innerHTML =
            colorByPSI(data.psi_v2 || 0);

        document.getElementById('riskScore').innerHTML =
            colorByPSI(data.risk_score || 0);

        document.getElementById('evoSeverity').innerHTML =
            `${colorBySeverity(data.evolution?.psi_severity || '-')} ${badgeSeverity(data.evolution?.psi_severity || '-')}`;

        // Popola Host Identity
        document.getElementById('hostIp').textContent = identity.ip || '-';
        document.getElementById('hostMac').textContent = identity.mac || '-';
        document.getElementById('hostName').textContent = identity.hostname || '-';
        document.getElementById('hostOs').textContent = identity.os || '-';
        document.getElementById('hostPersona').textContent = identity.persona_type || '-';
        document.getElementById('hostFirstSeen').textContent = identity.first_seen || '-';
        document.getElementById('hostLastSeen').textContent = identity.last_seen || '-';

        console.log('✅ Overview loaded');
    } catch (error) {
        console.error('❌ Error loading overview:', error);
    }
}

/* ============================================================
   TREND V2
   ============================================================ */

async function loadTrendV2(ip) {
    try {
        const response = await fetch(`/api/persona/trend_v2?ip=${ip}`);
        const data = await response.json();

        document.getElementById('trendDirection').innerHTML =
            `${colorByDirection(data.direction || '-')} ${badgeSeverity(data.direction || '-')}`;

        document.getElementById('trendStrength').innerHTML =
            colorText((data.strength || 0).toFixed(2), 'info');

        document.getElementById('trendAccel').innerHTML =
            colorText(data.acceleration || '0', 'info');

        document.getElementById('trendFlips').innerHTML =
            colorText(data.flips || '0', 'info');

        document.getElementById('trendProjection').innerHTML =
            colorByPSI(data.projection || 0);

        console.log('✅ Trend v2 loaded');
    } catch (error) {
        console.error('❌ Error loading trend v2:', error);
    }
}

/* ============================================================
   EVOLUTION V2
   ============================================================ */

async function loadEvolutionV2(ip) {
    try {
        const response = await fetch(`/api/persona/evolution_v2?ip=${ip}`);
        const data = await response.json();

        document.getElementById('evoStatusShift').innerHTML =
            `${colorBySeverity(data.status_shift || '-')} ${badgeSeverity(data.status_shift || '-')}`;

        document.getElementById('evoPsiShift').innerHTML =
            `${colorText((data.psi_delta || 0).toFixed(2), 'info')} (${colorBySeverity(data.psi_severity || '-')})`;

        document.getElementById('evoRiskEsc').innerHTML =
            `${colorBySeverity(data.risk_escalation || '-')} ${badgeSeverity(data.risk_escalation || '-')}`;

        document.getElementById('evoProjection').innerHTML =
            colorByPSI(data.projection || 0);

        console.log('✅ Evolution v2 loaded');
    } catch (error) {
        console.error('❌ Error loading evolution v2:', error);
    }
}

/* ============================================================
   PSI TIMELINE
   ============================================================ */

async function loadPSITimeline(ip) {
    try {
        const response = await fetch(`/api/persona/psi_timeline?ip=${ip}`);
        const data = await response.json();

        if (data.timeline && data.timeline.length > 0) {
            drawPSIChart(data.timeline);
            console.log('✅ PSI Timeline loaded');
        } else {
            console.warn('⚠️ No timeline data');
        }
    } catch (error) {
        console.error('❌ Error loading PSI timeline:', error);
    }
}

/* ============================================================
   CHART.JS PSI
   ============================================================ */

function drawPSIChart(timeline) {
    const canvas = document.getElementById('psiChart');
    const ctx = canvas.getContext('2d');

    if (currentChart) currentChart.destroy();

    const labels = timeline.map(t => {
        const ts = t.timestamp || '';
        return ts.includes(' ') ? ts.split(' ')[1].substring(0, 5) : ts;
    });

    const values = timeline.map(t => t.psi_v2 || 50);
    const riskScores = timeline.map(t => t.risk_score || 10);

    currentChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'PSI v2',
                    data: values,
                    borderColor: 'rgb(54, 162, 235)',
                    backgroundColor: 'rgba(54, 162, 235, 0.1)',
                    borderWidth: 3,
                    fill: true,
                    tension: 0.3,
                    pointRadius: 4,
                    pointHoverRadius: 6
                },
                {
                    label: 'Risk Score',
                    data: riskScores,
                    borderColor: 'rgb(255, 99, 132)',
                    backgroundColor: 'rgba(255, 99, 132, 0.1)',
                    borderWidth: 2,
                    fill: false,
                    tension: 0.3,
                    yAxisID: 'y1'
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                mode: 'index',
                intersect: false
            },
            plugins: {
                title: {
                    display: true,
                    text: 'PSI v2 & Risk Score Timeline',
                    font: { size: 16 }
                },
                legend: {
                    display: true,
                    position: 'top'
                }
            },
            scales: {
                y: {
                    min: 0,
                    max: 100
                },
                y1: {
                    min: 0,
                    max: 100,
                    position: 'right',
                    grid: { drawOnChartArea: false }
                }
            }
        }
    });
}

/* ============================================================
   HEATMAP
   ============================================================ */

async function loadHeatmap() {
    try {
        const response = await fetch('/api/persona/heatmap');
        const data = await response.json();

        if (data.entries && data.entries.length > 0) {
            drawHeatmap(data.entries);
            console.log(`✅ Heatmap loaded: ${data.entries?.length || 0} entries, ${data.shown_ips || 0} IP`);
        }
    } catch (error) {
        console.error('❌ Error loading heatmap:', error);
    }
}

/* ============================================================
   HEATMAP CANVAS (tema dark SOC-grade)
   ============================================================ */

function drawHeatmap(entries) {
    console.log(`🎨 drawHeatmap chiamata con ${entries.length} entries`);
    const canvas = document.getElementById('heatmapCanvas');
    if (!canvas) { console.error('❌ Canvas non trovato'); return; }
    const ctx = canvas.getContext('2d');

    const ipData = {};
    entries.forEach(e => {
        if (!ipData[e.ip]) ipData[e.ip] = [];
        ipData[e.ip].push(e);
    });

    let ips = Object.keys(ipData).sort();
    const maxEntries = Math.max(...ips.map(ip => ipData[ip].length));

    // ⚠️ LIMITA dimensioni per evitare canvas gigante
    const maxIPs = Math.min(ips.length, 30);  // Max 30 IP
    const maxCols = Math.min(maxEntries, 50); // Max 50 colonne
    
    const cellWidth = 12;
    const cellHeight = 18;
    const marginLeft = 130;
    const marginTop = 50;

    canvas.width = Math.min(marginLeft + (maxCols * cellWidth) + 30, 900);
    canvas.height = Math.min(marginTop + (maxIPs * cellHeight) + 30, 550);
    console.log(`📐 Canvas: ${canvas.width}x${canvas.height}, ${ips.length} IP, ${maxCols} cols`);
    
    // Trunca array per matching
    ips = ips.slice(0, maxIPs);

    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // ⚠️ PRIMA lo sfondo (prima di qualsiasi testo!)
    ctx.fillStyle = '#0d1117';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    // POI il titolo
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 14px Arial';
    ctx.textAlign = 'left';
    ctx.fillText(`Behavioral Heatmap - PSI v2 (${entries.length} eventi)`, 10, 25);

    ips.slice(0, 30).forEach((ip, rowIdx) => {  // Max 30 IP
        const data = ipData[ip];

        // IP leggibili (bianco + bordo)
        ctx.fillStyle = '#ffffff';
        ctx.font = '13px monospace';
        ctx.textAlign = 'right';
        ctx.shadowColor = 'rgba(255,255,255,0.8)';
        ctx.shadowBlur = 2;

        ctx.fillText(
            ip,
            marginLeft - 10,
            marginTop + (rowIdx * cellHeight) + cellHeight / 2 + 4
        );

        ctx.shadowBlur = 0;
        ctx.shadowColor = 'transparent';

        // celle temporali
        data.forEach((entry, colIdx) => {
            const psi = entry.psi_v2 || 50;

            // colore PSI (più contrastato)
            const hue = (psi / 100) * 120;
            ctx.fillStyle = `hsl(${hue}, 80%, 45%)`;

            const x = marginLeft + (colIdx * cellWidth);
            const y = marginTop + (rowIdx * cellHeight);

            ctx.fillRect(x, y, cellWidth - 2, cellHeight - 2);

            // valore PSI nella cella
            ctx.fillStyle = psi > 60 ? '#fff' : '#000';
            ctx.font = '9px Arial';
            ctx.textAlign = 'center';
            ctx.fillText(
                Math.round(psi),
                x + cellWidth / 2 - 1,
                y + cellHeight / 2 + 3
            );
        });
    });

    ctx.textAlign = 'left';
    console.log('✅ Heatmap rendering completato');
}

// ═══════════════════════════════════════════════════════════════
// AUTOCOMPLETE: Popola datalist con IP disponibili
// ═══════════════════════════════════════════════════════════════
function populateIPAutocomplete(ipList) {
    const datalist = document.getElementById('ipList');
    if (!datalist || !ipList || ipList.length === 0) return;
    
    // Limita a 100 IP per performance
    const topIPs = ipList.slice(0, 100);
    
    datalist.innerHTML = topIPs.map(ip => 
        `<option value="${ip}">${ip}</option>`
    ).join('');
    
    console.log(`✅ Autocomplete popolato: ${topIPs.length} IP`);
}
