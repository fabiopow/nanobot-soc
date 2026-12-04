// Query Builder JavaScript
let currentDSL = null;
let currentResults = null;
let chartInstance = null;

// Campi disponibili per filtri
const AVAILABLE_FIELDS = [
    'src_ip', 'dest_ip', 'src_port', 'dest_port', 
    'signature', 'event_type', 'country', 'proto',
    'hostname', 'url', 'user_agent'
];

const OPERATORS = [
    {value: '=', label: 'Uguale (=)'},
    {value: '!=', label: 'Diverso (!=)'},
    {value: 'contains', label: 'Contiene'},
    {value: '>', label: 'Maggiore (>)'},
    {value: '<', label: 'Minore (<)'},
    {value: 'exists', label: 'Esiste'}
];

// Inizializzazione
document.addEventListener('DOMContentLoaded', function() {
    console.log('✅ Query Builder inizializzato');
    
    // Aggiungi primo filtro vuoto
    addFilter();
    
    // Event listeners
    document.getElementById('qb-add-filter').addEventListener('click', addFilter);
    document.getElementById('qb-execute').addEventListener('click', executeQuery);
    document.getElementById('qb-export').addEventListener('click', exportCSV);
    document.getElementById('qb-copilot').addEventListener('click', sendToCopilot);
    document.getElementById('qb-copy-dsl').addEventListener('click', copyDSL);
    
    // Chiudi area Copilot
    document.getElementById('qb-close-copilot').addEventListener('click', function() {
        document.getElementById('qb-copilot-results').style.display = 'none';
    });
    
    // Salva query
    document.getElementById('qb-save').addEventListener('click', saveQuery);
    
    // Carica query
    document.getElementById('qb-load').addEventListener('click', function() {
        document.getElementById('qb-file-input').click();
    });
    document.getElementById('qb-file-input').addEventListener('change', loadQuery);
    
    // Gestione Custom Time Range
    document.getElementById('qb-time').addEventListener('change', function() {
        const customInput = document.getElementById('qb-time-custom');
        if (this.value === 'custom') {
            customInput.style.display = 'block';
            customInput.focus();
        } else {
            customInput.style.display = 'none';
        }
    });
    
    // Gestione Custom Limite
    document.getElementById('qb-limit').addEventListener('change', function() {
        const customInput = document.getElementById('qb-limit-custom');
        if (this.value === 'custom') {
            customInput.style.display = 'block';
            customInput.focus();
        } else {
            customInput.style.display = 'none';
        }
    });
});

// Aggiungi riga filtro
function addFilter() {
    const container = document.getElementById('qb-filters');
    const row = document.createElement('div');
    row.className = 'qb-filter-row';
    
    row.innerHTML = `
        <select class="filter-field">
            <option value="">Seleziona campo...</option>
            ${AVAILABLE_FIELDS.map(f => `<option value="${f}">${f}</option>`).join('')}
        </select>
        <select class="filter-operator">
            ${OPERATORS.map(op => `<option value="${op.value}">${op.label}</option>`).join('')}
        </select>
        <input type="text" class="filter-value" placeholder="Valore...">
        <button class="filter-remove">✖</button>
    `;
    
    container.appendChild(row);
    
    // Remove filter
    row.querySelector('.filter-remove').addEventListener('click', () => {
        row.remove();
    });
}

// Esegui query
async function executeQuery() {
    const filters = [];
    document.querySelectorAll('.qb-filter-row').forEach(row => {
        const field = row.querySelector('.filter-field').value;
        const operator = row.querySelector('.filter-operator').value;
        const value = row.querySelector('.filter-value').value;
        
        if (field && value) {
            filters.push({field, operator, value});
        }
    });
    
    // Gestione valori custom
    let timeRange = document.getElementById('qb-time').value;
    if (timeRange === 'custom') {
        timeRange = document.getElementById('qb-time-custom').value;
        if (!timeRange) {
            alert('Inserisci un valore per il Time Range custom!');
            return;
        }
    }
    
    let limit = document.getElementById('qb-limit').value;
    if (limit === 'custom') {
        limit = parseInt(document.getElementById('qb-limit-custom').value);
        if (!limit || limit < 1) {
            alert('Inserisci un valore valido per il Limite risultati!');
            return;
        }
    } else {
        limit = parseInt(limit);
    }
    
    const payload = {
        index: document.getElementById('qb-index').value,
        time_range: timeRange,
        limit: limit,
        filters: filters
    };
    
    console.log('🔍 Eseguo query con payload:', payload);
    
    // Show loading
    document.getElementById('qb-loading').style.display = 'block';
    document.getElementById('qb-results').style.display = 'none';
    
    try {
        const response = await fetch('/api/query/execute', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(payload)
        });
        
        const data = await response.json();
        console.log('✅ Risposta ricevuta:', data);
        
        if (data.status === 'ok') {
            currentDSL = data.dsl;
            currentResults = data;
            displayResults(data);
        } else {
            alert('Errore: ' + data.error);
        }
    } catch (error) {
        alert('Errore di connessione: ' + error.message);
    } finally {
        document.getElementById('qb-loading').style.display = 'none';
    }
}

// Mostra risultati
function displayResults(data) {
    console.log('📊 displayResults chiamato con', data.total, 'hits');
    document.getElementById('qb-results').style.display = 'block';
    document.getElementById('qb-post-actions').style.display = 'flex';
    document.getElementById('qb-stats').textContent = `(${data.total} hits in ${data.took_ms}ms)`;
    
    // Abilita bottoni
    document.getElementById('qb-export').disabled = false;
    document.getElementById('qb-save').disabled = false;
    
    // Tabella
    const thead = document.getElementById('qb-thead');
    const tbody = document.getElementById('qb-tbody');
    
    if (data.hits.length > 0) {
        const columns = Object.keys(data.hits[0]).slice(0, 8); // Prime 8 colonne
        
        thead.innerHTML = '<tr>' + columns.map(col => `<th>${col}</th>`).join('') + '</tr>';
        
        tbody.innerHTML = data.hits.map(hit => {
            return '<tr>' + columns.map(col => `<td>${hit[col] || '-'}</td>`).join('') + '</tr>';
        }).join('');
    }
    
    // Grafico
    if (data.timeline && data.timeline.length > 0) {
        displayChart(data.timeline);
    }
}

// Grafico temporale
function displayChart(timeline) {
    const ctx = document.getElementById('qb-chart').getContext('2d');
    
    if (chartInstance) {
        chartInstance.destroy();
    }
    
    chartInstance = new Chart(ctx, {
        type: 'line',
        data: {
            labels: timeline.map(t => t.timestamp),
            datasets: [{
                label: 'Eventi',
                data: timeline.map(t => t.count),
                borderColor: '#00d4ff',
                backgroundColor: 'rgba(0, 212, 255, 0.1)',
                tension: 0.4
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: {
                    labels: { color: '#e0e0e0' }
                }
            },
            scales: {
                x: {
                    ticks: { color: '#8b949e' },
                    grid: { color: '#21262d' }
                },
                y: {
                    ticks: { color: '#8b949e' },
                    grid: { color: '#21262d' }
                }
            }
        }
    });
}

// Export CSV
function exportCSV() {
    if (!currentResults || !currentResults.hits) return;
    
    const columns = Object.keys(currentResults.hits[0]);
    const csv = [
        columns.join(','),
        ...currentResults.hits.map(hit => 
            columns.map(col => `"${hit[col] || ''}"`).join(',')
        )
    ].join('\n');
    
    const blob = new Blob([csv], {type: 'text/csv'});
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `query_export_${Date.now()}.csv`;
    a.click();
}

// Invia al Copilot - USA AREA DEDICATA invece di popup
async function sendToCopilot() {
    if (!currentResults) {
        alert('Esegui prima una query!');
        return;
    }
    
    console.log('🤖 Invio analisi al Copilot...');
    
    const topIPs = currentResults.stats?.top_ips || [];
    const topSignatures = currentResults.stats?.top_signatures || [];
    
    const payload = {
        query: "Analizza i risultati di questa query di sicurezza e identifica pattern, anomalie o azioni raccomandate",
        context: {
            dsl: currentDSL,
            total: currentResults.total,
            time_range: currentResults.stats?.time_range || 'unknown',
            top_ips: topIPs.slice(0, 5),
            top_signatures: topSignatures.slice(0, 5),
            sample_hits: currentResults.hits.slice(0, 10)
        }
    };
    
    // Mostra area risultati con loading
    const resultsDiv = document.getElementById('qb-copilot-results');
    const contentDiv = document.getElementById('qb-copilot-content');
    resultsDiv.style.display = 'block';
    contentDiv.innerHTML = '<div style="text-align: center; padding: 20px;"><div style="font-size: 32px; margin-bottom: 10px;">⏳</div><div style="color: #8957e5;">Analisi in corso...</div></div>';
    
    // Scroll all'area risultati
    resultsDiv.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    
    try {
        const response = await fetch('/api/copilot', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(payload)
        });
        
        const data = await response.json();
        console.log('✅ Risposta Copilot ricevuta:', data);
        
        if (data.status === 'ok') {
            // Renderizza markdown in HTML usando marked.js
            const htmlContent = marked.parse(data.markdown);
            contentDiv.innerHTML = htmlContent;
        } else {
            contentDiv.innerHTML = '<div style="color: #f85149; padding: 10px; background: #1a1d21; border-radius: 4px;"><strong>❌ Errore:</strong> ' + data.markdown + '</div>';
        }
    } catch (error) {
        console.error('❌ Errore Copilot:', error);
        contentDiv.innerHTML = '<div style="color: #f85149; padding: 10px; background: #1a1d21; border-radius: 4px;"><strong>❌ Errore connessione:</strong> ' + error.message + '</div>';
    }
}

// Copia DSL
function copyDSL() {
    if (!currentDSL) {
        alert('Esegui prima una query!');
        return;
    }
    
    const dslText = JSON.stringify(currentDSL, null, 2);
    
    navigator.clipboard.writeText(dslText).then(() => {
        alert('✅ DSL copiata negli appunti!');
    }).catch(err => {
        alert('❌ Errore copia: ' + err);
    });
}

// Salva query corrente come file JSON
function saveQuery() {
    if (!currentDSL) {
        alert('Esegui prima una query!');
        return;
    }
    
    const queryName = prompt('Nome per questa query:', `query_${new Date().toISOString().slice(0,19).replace(/:/g,'-')}`);
    if (!queryName) return;
    
    // Costruisci oggetto query
    const queryData = {
        name: queryName,
        timestamp: new Date().toISOString(),
        config: {
            index: document.getElementById('qb-index').value,
            time_range: document.getElementById('qb-time').value,
            time_custom: document.getElementById('qb-time-custom').value,
            limit: document.getElementById('qb-limit').value,
            limit_custom: document.getElementById('qb-limit-custom').value,
            filters: Array.from(document.querySelectorAll('.qb-filter-row')).map(row => ({
                field: row.querySelector('.filter-field').value,
                operator: row.querySelector('.filter-operator').value,
                value: row.querySelector('.filter-value').value
            })).filter(f => f.field && f.value)
        },
        dsl: currentDSL
    };
    
    // Scarica come file JSON
    const jsonStr = JSON.stringify(queryData, null, 2);
    const blob = new Blob([jsonStr], {type: 'application/json'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${queryName}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    
    console.log('💾 Query salvata come JSON:', queryData);
}

// Carica query da file JSON
function loadQuery(event) {
    const file = event.target.files[0];
    if (!file) return;
    
    const reader = new FileReader();
    reader.onload = function(e) {
        try {
            const queryData = JSON.parse(e.target.result);
            
            // Ripristina configurazione
            document.getElementById('qb-index').value = queryData.config.index;
            
            // Time range
            const timeSelect = document.getElementById('qb-time');
            timeSelect.value = queryData.config.time_range;
            if (queryData.config.time_range === 'custom') {
                document.getElementById('qb-time-custom').style.display = 'block';
                document.getElementById('qb-time-custom').value = queryData.config.time_custom;
            } else {
                document.getElementById('qb-time-custom').style.display = 'none';
            }
            
            // Limite
            const limitSelect = document.getElementById('qb-limit');
            limitSelect.value = queryData.config.limit;
            if (queryData.config.limit === 'custom') {
                document.getElementById('qb-limit-custom').style.display = 'block';
                document.getElementById('qb-limit-custom').value = queryData.config.limit_custom;
            } else {
                document.getElementById('qb-limit-custom').style.display = 'none';
            }
            
            // Filtri
            const filtersContainer = document.getElementById('qb-filters');
            filtersContainer.innerHTML = '';
            
            queryData.config.filters.forEach(f => {
                addFilter();
                const rows = document.querySelectorAll('.qb-filter-row');
                const lastRow = rows[rows.length - 1];
                lastRow.querySelector('.filter-field').value = f.field;
                lastRow.querySelector('.filter-operator').value = f.operator;
                lastRow.querySelector('.filter-value').value = f.value;
            });
            
            alert(`✅ Query "${queryData.name}" caricata!\nClicca "Esegui Query" per lanciarla.`);
            console.log('🔄 Query caricata da JSON:', queryData);
            
        } catch (error) {
            alert('❌ Errore nel leggere il file JSON: ' + error.message);
            console.error('Errore caricamento JSON:', error);
        }
    };
    
    reader.readAsText(file);
    
    // Reset input file per permettere di ricaricare lo stesso file
    event.target.value = '';
}
