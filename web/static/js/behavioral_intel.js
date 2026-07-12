// Behavioral Intelligence Dashboard - JavaScript

let allIPs = [];
let currentChart = null;

document.addEventListener('DOMContentLoaded', function() {
    console.log('🧬 Behavioral Intelligence Dashboard initialized');
    
    // 1. Popola lista IP
    loadIPList();
    
    // 2. Setup input ricerca
    setupInput();
});

function setupInput() {
    const input = document.getElementById('ipSearch');
    
    // Quando cambia il valore (typing o selezione da datalist)
    input.addEventListener('input', function() {
        const ip = this.value.trim();
        // Validazione IP base
        if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
            loadAllData(ip);
        }
    });
    
    // Invio per caricare
    input.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            const ip = this.value.trim();
            if (ip) {
                loadAllData(ip);
            }
        }
    });
}

// Carica lista IP disponibili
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

// Carica tutti i dati per un IP
async function loadAllData(ip) {
    console.log(`📊 Loading data for ${ip}...`);
    
    await Promise.all([
        loadOverview(ip),
        loadTrendV2(ip),
        loadEvolutionV2(ip),
        loadPSITimeline(ip)
    ]);
    
    // Heatmap è globale
    loadHeatmap();
}

// Carica Overview + Host Identity
async function loadOverview(ip) {
    try {
        // Carica overview e host identity in parallelo
        const [overviewRes, identityRes] = await Promise.all([
            fetch(`/api/persona/overview?ip=${ip}`),
            fetch(`/api/persona/host_identity?ip=${ip}`)
        ]);
        
        const overview = await overviewRes.json();
        const identity = await identityRes.json();
        
        if (overview.error) {
            console.warn('⚠️ No overview data');
            return;
        }
        
        // Overview
        document.getElementById('personaStatus').textContent = overview.persona_status || '-';
        document.getElementById('psiValue').textContent = overview.psi_v2 || '-';
        document.getElementById('riskScore').textContent = overview.risk_score || '-';
        document.getElementById('evoSeverity').textContent = overview.evolution?.psi_severity || '-';
        
        // Color badges
        const psi = overview.psi_v2 || 50;
        const psiBadge = document.getElementById('psiValue');
        if (psi >= 85) psiBadge.className = 'badge bg-success';
        else if (psi >= 60) psiBadge.className = 'badge bg-info';
        else if (psi >= 40) psiBadge.className = 'badge bg-warning';
        else psiBadge.className = 'badge bg-danger';
        
        // Host Identity
        document.getElementById('hostIp').textContent = identity.ip || '-';
        document.getElementById('hostMac').textContent = identity.mac || '-';
        document.getElementById('hostName').textContent = identity.hostname || '-';
        document.getElementById('hostOs').textContent = identity.os || '-';
        document.getElementById('hostPersona').textContent = identity.persona_type || '-';
        document.getElementById('hostFirstSeen').textContent = identity.first_seen || '-';
        document.getElementById('hostLastSeen').textContent = identity.last_seen || '-';
        
        console.log('✅ Overview + Host Identity loaded');
    } catch (error) {
        console.error('❌ Error loading overview:', error);
    }
}

// Carica Trend v2
async function loadTrendV2(ip) {
    try {
        const response = await fetch(`/api/persona/trend_v2?ip=${ip}`);
        const data = await response.json();
        
        document.getElementById('trendDirection').textContent = data.direction || '-';
        document.getElementById('trendStrength').textContent = (data.strength || 0).toFixed(2);
        document.getElementById('trendAccel').textContent = data.acceleration || '0';
        document.getElementById('trendFlips').textContent = data.flips || '0';
        document.getElementById('trendProjection').textContent = (data.projection || 0).toFixed(2);
        
        console.log('✅ Trend v2 loaded');
    } catch (error) {
        console.error('❌ Error loading trend v2:', error);
    }
}

// Carica Evolution v2
async function loadEvolutionV2(ip) {
    try {
        const response = await fetch(`/api/persona/evolution_v2?ip=${ip}`);
        const data = await response.json();
        
        document.getElementById('evoStatusShift').textContent = data.status_shift || '-';
        document.getElementById('evoPsiShift').textContent = `${(data.psi_delta || 0).toFixed(2)} (${data.psi_severity || '-'})`;
        document.getElementById('evoRiskEsc').textContent = data.risk_escalation || '-';
        document.getElementById('evoProjection').textContent = (data.projection || 0).toFixed(2);
        
        console.log('✅ Evolution v2 loaded');
    } catch (error) {
        console.error('❌ Error loading evolution v2:', error);
    }
}

// Carica PSI Timeline con Chart.js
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

// Disegna grafico PSI con Chart.js
function drawPSIChart(timeline) {
    const canvas = document.getElementById('psiChart');
    const ctx = canvas.getContext('2d');
    
    if (currentChart) {
        currentChart.destroy();
    }
    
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
                },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            return `${context.dataset.label}: ${context.parsed.y}`;
                        }
                    }
                }
            },
            scales: {
                x: {
                    display: true,
                    title: {
                        display: true,
                        text: 'Timestamp'
                    }
                },
                y: {
                    display: true,
                    title: {
                        display: true,
                        text: 'PSI v2'
                    },
                    min: 0,
                    max: 100,
                    position: 'left'
                },
                y1: {
                    display: true,
                    title: {
                        display: true,
                        text: 'Risk Score'
                    },
                    min: 0,
                    max: 100,
                    position: 'right',
                    grid: {
                        drawOnChartArea: false
                    }
                }
            }
        }
    });
}

// Carica Heatmap
async function loadHeatmap() {
    try {
        const response = await fetch('/api/persona/heatmap');
        const data = await response.json();
        
        if (data.entries && data.entries.length > 0) {
            drawHeatmap(data.entries);
            console.log('✅ Heatmap loaded');
        }
    } catch (error) {
        console.error('❌ Error loading heatmap:', error);
    }
}

// Disegna Heatmap
function drawHeatmap(entries) {
    const canvas = document.getElementById('heatmapCanvas');
    const ctx = canvas.getContext('2d');
    
    const ipData = {};
    entries.forEach(e => {
        if (!ipData[e.ip]) ipData[e.ip] = [];
        ipData[e.ip].push(e);
    });
    
    const ips = Object.keys(ipData).sort();
    const maxEntries = Math.max(...ips.map(ip => ipData[ip].length));
    
    const cellWidth = 30;
    const cellHeight = 25;
    const marginLeft = 150;
    const marginTop = 50;
    
    canvas.width = marginLeft + (maxEntries * cellWidth) + 50;
    canvas.height = marginTop + (ips.length * cellHeight) + 50;
    
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    ctx.fillStyle = '#333';
    ctx.font = 'bold 16px Arial';
    ctx.fillText('Behavioral Heatmap - PSI v2 per IP nel tempo', 10, 25);
    
    ips.forEach((ip, rowIdx) => {
        const data = ipData[ip];
        
        ctx.fillStyle = '#333';
        ctx.font = '11px monospace';
        ctx.textAlign = 'right';
        ctx.fillText(ip, marginLeft - 10, marginTop + (rowIdx * cellHeight) + cellHeight/2 + 4);
        
        data.forEach((entry, colIdx) => {
            const psi = entry.psi_v2 || 50;
            const hue = (psi / 100) * 120;
            ctx.fillStyle = `hsl(${hue}, 70%, 50%)`;
            
            const x = marginLeft + (colIdx * cellWidth);
            const y = marginTop + (rowIdx * cellHeight);
            
            ctx.fillRect(x, y, cellWidth - 2, cellHeight - 2);
            
            ctx.fillStyle = psi > 60 ? '#fff' : '#000';
            ctx.font = '9px Arial';
            ctx.textAlign = 'center';
            ctx.fillText(Math.round(psi), x + cellWidth/2 - 1, y + cellHeight/2 + 3);
        });
    });
    
    ctx.textAlign = 'left';
}
