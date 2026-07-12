// Behavioral Intelligence Dashboard v4

let allIPs = [];
let currentChart = null;

document.addEventListener('DOMContentLoaded', function() {
    console.log('🧬 Behavioral Dashboard v4 initialized');
    loadIPList();
    setupInput();
});

function setupInput() {
    const input = document.getElementById('ipSearch');
    
    // Quando cambia il valore (sia typing che selezione)
    input.addEventListener('input', function() {
        const ip = this.value.trim();
        if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
            loadAllData(ip);
        }
    });
    
    // Invio
    input.addEventListener('keypress', function(e) {
        if (e.key === 'Enter') {
            const ip = this.value.trim();
            if (ip) loadAllData(ip);
        }
    });
}

async function loadIPList() {
    try {
        const response = await fetch('/api/persona/heatmap');
        const data = await response.json();
        
        if (data.entries && data.entries.length > 0) {
            allIPs = [...new Set(data.entries.map(e => e.ip))].sort();
            
            const datalist = document.getElementById('ipList');
            datalist.innerHTML = allIPs.map(ip => `<option value="${ip}">`).join('');
            
            console.log(`✅ Loaded ${allIPs.length} IPs`);
        }
    } catch (error) {
        console.error('❌ Error loading IPs:', error);
    }
}

async function loadAllData(ip) {
    console.log(`📊 Loading ${ip}...`);
    
    await Promise.all([
        loadOverview(ip),
        loadTrendV2(ip),
        loadEvolutionV2(ip),
        loadPSITimeline(ip)
    ]);
    
    loadHeatmap();
}

async function loadOverview(ip) {
    try {
        const response = await fetch(`/api/persona/overview?ip=${ip}`);
        const data = await response.json();
        
        if (data.error) return;
        
        document.getElementById('personaStatus').textContent = data.persona_status || '-';
        document.getElementById('psiValue').textContent = data.psi_v2 || '-';
        document.getElementById('riskScore').textContent = data.risk_score || '-';
        document.getElementById('evoSeverity').textContent = data.evolution?.psi_severity || '-';
        
        const psi = data.psi_v2 || 50;
        const badge = document.getElementById('psiValue');
        badge.className = 'badge ' + (psi >= 85 ? 'bg-success' : psi >= 60 ? 'bg-info' : psi >= 40 ? 'bg-warning' : 'bg-danger');
        
    } catch (error) {
        console.error('❌ Overview error:', error);
    }
}

async function loadTrendV2(ip) {
    try {
        const response = await fetch(`/api/persona/trend_v2?ip=${ip}`);
        const data = await response.json();
        
        document.getElementById('trendDirection').textContent = data.direction || '-';
        document.getElementById('trendStrength').textContent = (data.strength || 0).toFixed(2);
        document.getElementById('trendAccel').textContent = data.acceleration || '0';
        document.getElementById('trendFlips').textContent = data.flips || '0';
        document.getElementById('trendProjection').textContent = (data.projection || 0).toFixed(2);
        
    } catch (error) {
        console.error('❌ Trend error:', error);
    }
}

async function loadEvolutionV2(ip) {
    try {
        const response = await fetch(`/api/persona/evolution_v2?ip=${ip}`);
        const data = await response.json();
        
        document.getElementById('evoStatusShift').textContent = data.status_shift || '-';
        document.getElementById('evoPsiShift').textContent = `${(data.psi_delta || 0).toFixed(2)} (${data.psi_severity || '-'})`;
        document.getElementById('evoRiskEsc').textContent = data.risk_escalation || '-';
        document.getElementById('evoProjection').textContent = (data.projection || 0).toFixed(2);
        
    } catch (error) {
        console.error('❌ Evolution error:', error);
    }
}

async function loadPSITimeline(ip) {
    try {
        const response = await fetch(`/api/persona/psi_timeline?ip=${ip}`);
        const data = await response.json();
        
        if (data.timeline && data.timeline.length > 0) {
            drawPSIChart(data.timeline);
        }
    } catch (error) {
        console.error('❌ Timeline error:', error);
    }
}

function drawPSIChart(timeline) {
    const canvas = document.getElementById('psiChart');
    const ctx = canvas.getContext('2d');
    
    if (currentChart) currentChart.destroy();
    
    const labels = timeline.map(t => {
        const ts = t.timestamp || '';
        return ts.includes(' ') ? ts.split(' ')[1].substring(0, 5) : ts;
    });
    
    currentChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'PSI v2',
                    data: timeline.map(t => t.psi_v2 || 50),
                    borderColor: 'rgb(54, 162, 235)',
                    backgroundColor: 'rgba(54, 162, 235, 0.1)',
                    borderWidth: 3,
                    fill: true,
                    tension: 0.3,
                    pointRadius: 4
                },
                {
                    label: 'Risk Score',
                    data: timeline.map(t => t.risk_score || 10),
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
            plugins: {
                title: {
                    display: true,
                    text: 'PSI v2 & Risk Score Timeline',
                    font: { size: 16 }
                }
            },
            scales: {
                y: { min: 0, max: 100, position: 'left', title: { display: true, text: 'PSI v2' } },
                y1: { min: 0, max: 100, position: 'right', title: { display: true, text: 'Risk Score' }, grid: { drawOnChartArea: false } }
            }
        }
    });
}

async function loadHeatmap() {
    try {
        const response = await fetch('/api/persona/heatmap');
        const data = await response.json();
        
        if (data.entries && data.entries.length > 0) {
            drawHeatmap(data.entries);
        }
    } catch (error) {
        console.error('❌ Heatmap error:', error);
    }
}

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
