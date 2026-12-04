// ============================================================
// HONEYPORTS FASE 10 - Rules Editor UI
// ============================================================

var rulesEditorData = { rules: [] };

function initRulesEditor() {
    console.log('[FASE 10] Rules Editor inizializzato');
    loadRulesEditor();
}

function loadRulesEditor() {
    fetch('/api/deception/honeyports/rules')
        .then(function(r) { return r.json(); })
        .then(function(data) {
            rulesEditorData = data;
            renderRulesEditor(data);
        })
        .catch(function(err) {
            console.error('[FASE 10] Errore load rules:', err);
            document.getElementById('rules-editor-grid').innerHTML =
                '<div style="text-align:center; color:#f85149; padding:20px;">❌ Errore caricamento</div>';
        });
}

function renderRulesEditor(data) {
    var container = document.getElementById('rules-editor-grid');
    
    document.getElementById('rules-total').textContent = data.total_rules || 0;
    document.getElementById('rules-active').textContent = data.active_count || 0;
    
    if (!data.rules || data.rules.length === 0) {
        container.innerHTML = '<div style="text-align:center; color:#9ca3af; padding:40px; grid-column:1/-1;">Nessuna regola configurata. Clicca "➕ Aggiungi Porta" per iniziare.</div>';
        return;
    }
    
    var html = '';
    data.rules.forEach(function(rule) {
        var statusColor = rule.active ? '#10b981' : '#6b7280';
        var statusIcon = rule.active ? '🟢' : '🔴';
        
        html += '<div style="background:#1f2937; border:1px solid #374151; border-radius:8px; padding:16px; display:flex; flex-direction:column; gap:10px;">';
        
        // Header con toggle button
        html += '<div style="display:flex; justify-content:space-between; align-items:center;">';
        html += '<div style="display:flex; align-items:center; gap:10px;">';
        html += '<button onclick="toggleRule(' + rule.port + ', ' + rule.active + ')" title="Click per attivare/disattivare" style="background:' + (rule.active ? '#10b981' : '#4b5563') + '; border:none; width:40px; height:40px; border-radius:50%; cursor:pointer; font-size:1.2em; display:flex; align-items:center; justify-content:center; transition:all 0.3s; box-shadow:0 0 10px ' + (rule.active ? 'rgba(16,185,129,0.5)' : 'rgba(75,85,99,0.3)') + ';" onmouseover="this.style.transform=\'scale(1.1)\'" onmouseout="this.style.transform=\'scale(1)\'">';
        html += rule.active ? '▶' : '⏸';
        html += '</button>';
        html += '<div>';
        html += '<div style="color:#e5e7eb; font-size:1.2em; font-weight:700;">:' + rule.port + '</div>';
        html += '<div style="color:#9ca3af; font-size:0.8em;">' + rule.protocol + '</div>';
        html += '</div>';
        html += '</div>';
        html += '<span data-mitre-technique="' + rule.mitre + '" onclick="openMitreDrilldown(\'' + rule.mitre + '\')" style="background:rgba(59,130,246,0.2); color:#3b82f6; padding:2px 8px; border-radius:4px; font-size:0.75em; font-family:monospace; cursor:pointer;">' + rule.mitre + '</span>';
        html += '</div>';
        
        // Banner preview
        html += '<div style="background:#0a0a0a; border:1px solid #374151; border-radius:4px; padding:8px; font-family:monospace; font-size:0.75em; color:#9ca3af; max-height:60px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">';
        var bannerPreview = (rule.banner || '').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
        if (bannerPreview.length > 60) bannerPreview = bannerPreview.substring(0, 60) + '...';
        html += bannerPreview || '<em>nessun banner</em>';
        html += '</div>';
        
        // Stats
        html += '<div style="display:flex; gap:10px; font-size:0.8em; color:#9ca3af;">';
        html += '<div>🎯 ' + (rule.hits_count || 0) + ' hits</div>';
        html += '<div>📅 ' + (rule.last_hit ? formatTimestamp(rule.last_hit) : 'mai') + '</div>';
        html += '</div>';
        
        // Actions
        html += '<div style="display:flex; gap:6px; margin-top:auto;">';
        html += '<button onclick="editRule(' + rule.port + ')" style="flex:1; background:#3b82f6; color:white; border:none; padding:8px; border-radius:4px; cursor:pointer; font-size:0.85em; font-weight:600;">✏️ Modifica</button>';
        html += '<button onclick="deleteRule(' + rule.port + ')" style="background:#ef4444; color:white; border:none; padding:8px 12px; border-radius:4px; cursor:pointer; font-size:0.85em; font-weight:600;">🗑️</button>';
        html += '</div>';
        
        html += '</div>';
    });
    
    container.innerHTML = html;
}

function openAddRuleModal() {
    var modal = document.getElementById('add-rule-modal');
    if (!modal) {
        createAddRuleModal();
        modal = document.getElementById('add-rule-modal');
    }
    modal.style.display = 'flex';
    document.getElementById('add-rule-port').value = '';
    document.getElementById('add-rule-protocol').value = 'Custom';
    document.getElementById('add-rule-banner').value = '';
    document.getElementById('add-rule-feedback').innerHTML = '';
}

function createAddRuleModal() {
    var modalHtml = '<div id="add-rule-modal" style="display:none; position:fixed; top:0; left:0; width:100%; height:100%; background:rgba(0,0,0,0.7); z-index:10001; justify-content:center; align-items:center;">';
    modalHtml += '<div style="background:#1f2937; border-radius:8px; width:90%; max-width:600px; max-height:85vh; display:flex; flex-direction:column; box-shadow:0 10px 40px rgba(0,0,0,0.5);">';
    
    // Header
    modalHtml += '<div style="padding:16px 20px; border-bottom:1px solid #374151; display:flex; justify-content:space-between; align-items:center;">';
    modalHtml += '<h3 style="margin:0; color:#e5e7eb; font-size:1.2em;">➕ Aggiungi Porta Honeyport</h3>';
    modalHtml += '<button onclick="closeAddRuleModal()" style="background:none; border:none; color:#9ca3af; font-size:1.5em; cursor:pointer; line-height:1;">✕</button>';
    modalHtml += '</div>';
    
    // Body
    modalHtml += '<div style="padding:20px; overflow-y:auto; flex:1;">';
    
    // Porta
    modalHtml += '<div style="margin-bottom:16px;">';
    modalHtml += '<label style="display:block; margin-bottom:6px; color:#d1d5db; font-weight:600;">🚪 Porta (1-65535)</label>';
    modalHtml += '<div style="display:flex; gap:8px;">';
    modalHtml += '<input type="number" id="add-rule-port" min="1" max="65535" placeholder="Es: 8888" style="flex:1; padding:10px; background:#374151; color:white; border:1px solid #4b5563; border-radius:4px;">';
    modalHtml += '<button onclick="validatePort()" style="background:#10b981; color:white; border:none; padding:10px 16px; border-radius:4px; cursor:pointer; font-weight:600;">✓ Valida</button>';
    modalHtml += '</div>';
    modalHtml += '<div id="add-rule-port-feedback" style="margin-top:6px; font-size:0.85em;"></div>';
    modalHtml += '</div>';
    
    // Protocollo
    modalHtml += '<div style="margin-bottom:16px;">';
    modalHtml += '<label style="display:block; margin-bottom:6px; color:#d1d5db; font-weight:600;">📡 Protocollo</label>';
    modalHtml += '<select id="add-rule-protocol" onchange="updateBannerPreset()" style="width:100%; padding:10px; background:#374151; color:white; border:1px solid #4b5563; border-radius:4px;">';
    modalHtml += '<option value="SSH">SSH</option>';
    modalHtml += '<option value="Telnet">Telnet</option>';
    modalHtml += '<option value="HTTP">HTTP</option>';
    modalHtml += '<option value="HTTPS">HTTPS</option>';
    modalHtml += '<option value="MySQL">MySQL</option>';
    modalHtml += '<option value="PostgreSQL">PostgreSQL</option>';
    modalHtml += '<option value="Redis">Redis</option>';
    modalHtml += '<option value="MSSQL">MSSQL</option>';
    modalHtml += '<option value="RDP">RDP</option>';
    modalHtml += '<option value="VNC">VNC</option>';
    modalHtml += '<option value="Custom">Custom</option>';
    modalHtml += '</select>';
    modalHtml += '</div>';
    
    // Banner
    modalHtml += '<div style="margin-bottom:16px;">';
    modalHtml += '<label style="display:block; margin-bottom:6px; color:#d1d5db; font-weight:600;">🎭 Banner Fake</label>';
    modalHtml += '<textarea id="add-rule-banner" rows="4" placeholder="Es: SSH-2.0-OpenSSH_8.2p1" style="width:100%; padding:10px; background:#374151; color:white; border:1px solid #4b5563; border-radius:4px; font-family:monospace;"></textarea>';
    modalHtml += '</div>';
    
    // Feedback
    modalHtml += '<div id="add-rule-feedback" style="padding:10px; border-radius:4px; display:none;"></div>';
    
    // Actions
    modalHtml += '<div style="display:flex; gap:8px; margin-top:16px;">';
    modalHtml += '<button onclick="saveNewRule()" style="flex:1; background:#3b82f6; color:white; border:none; padding:12px; border-radius:4px; cursor:pointer; font-weight:600;">💾 Salva</button>';
    modalHtml += '<button onclick="closeAddRuleModal()" style="background:#4b5563; color:white; border:none; padding:12px 20px; border-radius:4px; cursor:pointer; font-weight:600;">✖ Annulla</button>';
    modalHtml += '</div>';
    
    modalHtml += '</div>';
    modalHtml += '</div>';
    modalHtml += '</div>';
    
    document.body.insertAdjacentHTML('beforeend', modalHtml);
}

function closeAddRuleModal() {
    var modal = document.getElementById('add-rule-modal');
    if (modal) modal.style.display = 'none';
}

function validatePort() {
    var portInput = document.getElementById('add-rule-port');
    var feedback = document.getElementById('add-rule-port-feedback');
    var port = parseInt(portInput.value);
    
    if (!port || port < 1 || port > 65535) {
        feedback.style.color = '#f85149';
        feedback.textContent = '❌ Porta non valida (deve essere 1-65535)';
        return;
    }
    
    feedback.style.color = '#9ca3af';
    feedback.textContent = '⏳ Verifico disponibilità...';
    
    fetch('/api/deception/honeyports/validate-port', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({port: port})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.valid) {
            feedback.style.color = data.warning ? '#f59e0b' : '#10b981';
            feedback.textContent = (data.warning ? '⚠️ ' : '✅ ') + (data.message || data.warning);
        } else {
            feedback.style.color = '#f85149';
            feedback.textContent = '❌ ' + data.error;
        }
    })
    .catch(function(err) {
        feedback.style.color = '#f85149';
        feedback.textContent = '❌ Errore: ' + err.message;
    });
}

function updateBannerPreset() {
    var protocol = document.getElementById('add-rule-protocol').value;
    var bannerField = document.getElementById('add-rule-banner');
    
    var presets = {
        'SSH': 'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5',
        'Telnet': 'Ubuntu 20.04.6 LTS\nlogin:',
        'HTTP': 'HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n\r\n',
        'HTTPS': 'HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n',
        'MySQL': '5.7.40-0ubuntu0.18.04.1',
        'PostgreSQL': 'PostgreSQL 12.13',
        'Redis': '+OK',
        'MSSQL': 'Microsoft SQL Server 2019',
        'RDP': 'RDP',
        'VNC': 'RFB 003.008',
        'Custom': ''
    };
    
    bannerField.value = presets[protocol] || '';
}

function saveNewRule() {
    var port = parseInt(document.getElementById('add-rule-port').value);
    var protocol = document.getElementById('add-rule-protocol').value;
    var banner = document.getElementById('add-rule-banner').value;
    var feedback = document.getElementById('add-rule-feedback');
    
    if (!port || port < 1 || port > 65535) {
        feedback.style.display = 'block';
        feedback.style.background = 'rgba(248,81,73,0.1)';
        feedback.style.color = '#f85149';
        feedback.textContent = '❌ Porta non valida';
        return;
    }
    
    feedback.style.display = 'block';
    feedback.style.background = 'rgba(59,130,246,0.1)';
    feedback.style.color = '#3b82f6';
    feedback.textContent = '⏳ Salvataggio in corso...';
    
    fetch('/api/deception/honeyports/rules', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({port: port, protocol: protocol, banner: banner, mitre: 'N/A'})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.success) {
            feedback.style.background = 'rgba(16,185,129,0.1)';
            feedback.style.color = '#10b981';
            feedback.textContent = '✅ ' + data.message + (data.restart_triggered ? ' (listener in riavvio)' : '');
            setTimeout(function() {
                closeAddRuleModal();
                loadRulesEditor();
            }, 1500);
        } else {
            feedback.style.background = 'rgba(248,81,73,0.1)';
            feedback.style.color = '#f85149';
            feedback.textContent = '❌ ' + data.error;
        }
    })
    .catch(function(err) {
        feedback.style.background = 'rgba(248,81,73,0.1)';
        feedback.style.color = '#f85149';
        feedback.textContent = '❌ Errore: ' + err.message;
    });
}

function deleteRule(port) {
    if (!confirm('Sei sicuro di voler rimuovere la porta :' + port + '?\n\nIl listener verrà riavviato.')) {
        return;
    }
    
    fetch('/api/deception/honeyports/rules/' + port, { method: 'DELETE' })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            if (data.success) {
                alert('✅ ' + data.message);
                loadRulesEditor();
            } else {
                alert('❌ ' + data.error);
            }
        })
        .catch(function(err) {
            alert('❌ Errore: ' + err.message);
        });
}

function editRule(port) {
    var rule = rulesEditorData.rules.find(function(r) { return r.port === port; });
    if (!rule) return;
    
    var newProtocol = prompt('Protocollo:', rule.protocol);
    if (newProtocol === null) return;
    
    var newBanner = prompt('Banner:', rule.banner);
    if (newBanner === null) return;
    
    fetch('/api/deception/honeyports/rules/' + port, {
        method: 'PUT',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({protocol: newProtocol, banner: newBanner})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.success) {
            alert('✅ ' + data.message);
            loadRulesEditor();
        } else {
            alert('❌ ' + data.error);
        }
    })
    .catch(function(err) {
        alert('❌ Errore: ' + err.message);
    });
}

function formatTimestamp(ts) {
    try {
        var cleanTs = ts.replace(' ', 'T');
        if (cleanTs.includes('.')) cleanTs = cleanTs.split('.')[0];
        var d = new Date(cleanTs);
        if (isNaN(d.getTime())) return ts;
        return d.toLocaleString('it-IT', {
            day: '2-digit', month: '2-digit',
            hour: '2-digit', minute: '2-digit'
        });
    } catch (e) {
        return ts;
    }
}

// Avvio
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initRulesEditor);
} else {
    initRulesEditor();
}

console.log('[FASE 10] Rules Editor caricato');

// FASE 10.1: Toggle listener ON/OFF dal Rules Editor
function toggleRule(port, currentStatus) {
    var newAction = currentStatus ? 'stop' : 'start';
    var statusText = currentStatus ? '🔴 Stop' : '🟢 Start';
    
    if (!confirm(statusText + ' listener porta :' + port + '?')) {
        return;
    }
    
    // Feedback immediato sulla card
    var card = event.target.closest('[style*="background:#1f2937"]');
    if (card) {
        card.style.opacity = '0.5';
        card.style.pointerEvents = 'none';
    }
    
    fetch('/api/deception/honeyports/toggle/' + port, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({action: newAction})
    })
    .then(function(r) { return r.json(); })
    .then(function(data) {
        if (data.success) {
            // Attendi processamento comando (2s) + margine
            setTimeout(function() {
                loadRulesEditor();
            }, 2500);
        } else {
            alert('❌ ' + data.message);
            if (card) {
                card.style.opacity = '1';
                card.style.pointerEvents = 'auto';
            }
        }
    })
    .catch(function(err) {
        alert('❌ Errore: ' + err.message);
        if (card) {
            card.style.opacity = '1';
            card.style.pointerEvents = 'auto';
        }
    });
}

