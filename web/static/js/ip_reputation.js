// ============================================================
// IP REPUTATION BADGES (caricato PRIMO - disponibile per tutti)
// ============================================================
var reputationCache = {};

function getReputationBadge(ip, callback) {
    if (!ip || ip === 'N/A') {
        callback(null);
        return;
    }
    
    if (reputationCache[ip]) {
        callback(reputationCache[ip]);
        return;
    }
    
    fetch('/api/deception/ip-reputation/' + encodeURIComponent(ip))
        .then(function(r) { return r.json(); })
        .then(function(data) {
            reputationCache[ip] = data;
            callback(data);
        })
        .catch(function(err) {
            console.error('[IP-REP] Errore:', err);
            callback(null);
        });
}

function renderReputationBadge(rep) {
    if (!rep || rep.score === undefined) return '';
    return '<span style="display:inline-flex; align-items:center; gap:4px; background:' + rep.color + '20; color:' + rep.color + '; padding:2px 8px; border-radius:12px; font-size:0.75em; font-weight:600; border:1px solid ' + rep.color + '40; cursor:help; vertical-align:middle;" title="' + rep.label + ': ' + rep.reasons.join(' | ') + '">' + rep.icon + ' ' + rep.score + '</span>';
}

console.log('[IP-REP] Reputation badges pronto');
