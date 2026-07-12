// Behavioral Intelligence Dashboard - JavaScript

document.addEventListener('DOMContentLoaded', function() {
    console.log('🧬 Behavioral Intelligence Dashboard initialized');
    
    // 1. Popola dropdown IP
    loadIPList();
    
    // 2. Event listener per cambio IP
    document.getElementById('ipSelect').addEventListener('change', function() {
        const ip = this.value;
        if (ip) {
            loadAllData(ip);
        } else {
            clearAllPanels();
        }
    });
});

// Carica lista IP disponibili
async function loadIPList() {
    try {
        const response = await fetch('/api/persona/heatmap');
        const data = await response.json();
        
        const select = document.getElementById('ipSelect');
        const ips = [...new Set(data.entries.map(e => e.ip))].sort();
        
        ips.forEach(ip => {
            const option = document.createElement('option');
            option.value = ip;
            option.textContent = ip;
            select.appendChild(option);
        });
        
        console.log(`✅ Loaded ${ips.length} IPs`);
    } catch (error) {
        console.error('❌ Error loading IP list:', error);
    }
}

// Carica tutti i dati per un IP
async function loadAllData(ip) {
    console.log(`📊 Loading data for ${ip}...`);
    
    // Carica tutti gli endpoint in parallelo
    await Promise.all([
        loadOverview(ip),
        loadTrendV2(ip),
        loadEvolutionV2(ip),
        loadPSITimeline(ip),
        loadHeatmap()
    ]);
}

// Carica Overview
async function loadOverview(ip) {
    try {
        const response = await fetch(`/api/persona/overview?ip=${ip}`);
        const data = await response.json();
        
        if (data.error) {
            console.warn('⚠️ No overview data');
            return;
        }
        
        document.getElementById('personaStatus').textContent = data.persona_status || '-';
        document.getElementById('psiValue').textContent = data.psi_v2 || '-';
        document.getElementById('riskScore').textContent = data.risk_score || '-';
        document.getElementById('evoSeverity').textContent = data.evolution?.psi_severity || '-';
        
        console.log('✅ Overview loaded');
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
        document.getElementById('trendStrength').textContent = data.strength || '-';
        document.getElementById('trendAccel').textContent = data.acceleration || '-';
        document.getElementById('trendFlips').textContent = data.flips || '-';
        document.getElementById('trendProjection').textContent = data.projection || '-';
        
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
        document.getElementById('evoPsiShift').textContent = `${data.psi_delta || 0} (${data.psi_severity || '-'})`;
        document.getElementById('evoRiskEsc').textContent = data.risk_escalation || '-';
        document.getElementById('evoProjection').textContent = data.projection || '-';
        
        console.log('✅ Evolution v2 loaded');
    } catch (error) {
        console.error('❌ Error loading evolution v2:', error);
    }
}

// Carica PSI Timeline e disegna grafico
async function loadPSITimeline(ip) {
    try {
        const response = await fetch(`/api/persona/psi_timeline?ip=${ip}`);
        const data = await response.json();
        
        if (data.timeline && data.timeline.length > 0) {
            drawPSIChart(data.timeline);
            console.log('✅ PSI Timeline loaded');
        }
    } catch (error) {
        console.error('❌ Error loading PSI timeline:', error);
    }
}

// Disegna grafico PSI Timeline
function drawPSITimeline(timeline) {
    const canvas = document.getElementById('psiChart');
    const ctx = canvas.getContext('2d');
    
    // Clear canvas
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    // Settings
    const padding = 40;
    const chartWidth = canvas.width - padding * 2;
    const chartHeight = canvas.height - padding * 2;
    
    // Extract data
    const values = timeline.map(t => t.psi_v2 || 50);
    const labels = timeline.map(t => t.timestamp);
    
    const maxVal = Math.max(...values, 100);
    const minVal = Math.min(...values, 0);
    
    // Draw axes
    ctx.strokeStyle = '#ccc';
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padding, padding);
    ctx.lineTo(padding, canvas.height - padding);
    ctx.lineTo(canvas.width - padding, canvas.height - padding);
    ctx.stroke();
    
    // Draw line
    ctx.strokeStyle = '#007bff';
    ctx.lineWidth = 2;
    ctx.beginPath();
    
    values.forEach((val, i) => {
        const x = padding + (i / (values.length - 1)) * chartWidth;
        const y = canvas.height - padding - ((val - minVal) / (maxVal - minVal)) * chartHeight;
        
        if (i === 0) {
            ctx.moveTo(x, y);
        } else {
            ctx.lineTo(x, y);
        }
    });
    
    ctx.stroke();
    
    // Draw points
    ctx.fillStyle = '#007bff';
    values.forEach((val, i) => {
        const x = padding + (i / (values.length - 1)) * chartWidth;
        const y = canvas.height - padding - ((val - minVal) / (maxVal - minVal)) * chartHeight;
        
        ctx.beginPath();
        ctx.arc(x, y, 3, 0, Math.PI * 2);
        ctx.fill();
    });
    
    // Labels
    ctx.fillStyle = '#333';
    ctx.font = '12px Arial';
    ctx.fillText('PSI v2 Timeline', padding, 20);
    ctx.fillText('Time →', canvas.width / 2, canvas.height - 10);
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
    
    // Clear canvas
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    
    // Group by IP
    const ipData = {};
    entries.forEach(e => {
        if (!ipData[e.ip]) ipData[e.ip] = [];
        ipData[e.ip].push(e);
    });
    
    const ips = Object.keys(ipData).slice(0, 20); // Max 20 IPs
    const cellWidth = canvas.width / ips.length;
    const cellHeight = 30;
    
    ips.forEach((ip, i) => {
        const data = ipData[ip];
        const avgPSI = data.reduce((sum, d) => sum + (d.psi_v2 || 50), 0) / data.length;
        
        // Color based on PSI
        const hue = (avgPSI / 100) * 120; // 0=red, 120=green
        ctx.fillStyle = `hsl(${hue}, 70%, 50%)`;
        
        const x = i * cellWidth;
        const y = 50;
        
        ctx.fillRect(x, y, cellWidth - 2, cellHeight);
        
        // IP label
        ctx.fillStyle = '#333';
        ctx.font = '10px Arial';
        ctx.save();
        ctx.translate(x + cellWidth / 2, 40);
        ctx.rotate(-Math.PI / 4);
        ctx.fillText(ip.substring(0, 10), 0, 0);
        ctx.restore();
    });
    
    // Title
    ctx.fillStyle = '#333';
    ctx.font = '14px Arial';
    ctx.fillText('Behavioral Heatmap (PSI v2 average)', 10, 20);
}

// Pulisci tutti i pannelli
function clearAllPanels() {
    const fields = [
        'personaStatus', 'psiValue', 'riskScore', 'evoSeverity',
        'trendDirection', 'trendStrength', 'trendAccel', 'trendFlips', 'trendProjection',
        'evoStatusShift', 'evoPsiShift', 'evoRiskEsc', 'evoProjection'
    ];
    
    fields.forEach(id => {
        document.getElementById(id).textContent = '-';
    });
    
    // Clear charts
    const canvas1 = document.getElementById('psiChart');
    const ctx1 = canvas1.getContext('2d');
    ctx1.clearRect(0, 0, canvas1.width, canvas1.height);
    
    const canvas2 = document.getElementById('heatmapCanvas');
    const ctx2 = canvas2.getContext('2d');
    ctx2.clearRect(0, 0, canvas2.width, canvas2.height);
}
