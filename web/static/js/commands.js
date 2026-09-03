// ===== NANOBOT COMMANDS PAGE =====

let allCommands = [];
let currentCategory = 'all';

// ===== VALIDAZIONE PARAMETRI =====

// IPv4
function isValidIP(ip) {
    return /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(ip);
}

// Porta 1–65535
function isValidPort(port) {
    const n = Number(port);
    return Number.isInteger(n) && n > 0 && n <= 65535;
}

// Range temporale: 1h, 24h, 30m, 10s, 2d
function isValidRange(r) {
    return /^[0-9]+(s|m|h|d)$/.test(r);
}

// Pattern generico (non vuoto)
function isValidPattern(p) {
    return p.trim().length > 0;
}

// PID / ID / numerici generici
function isValidNumber(n) {
    return /^[0-9]+$/.test(n);
}

// Fallback
function isValidGeneric(x) {
    return x.trim().length > 0;
}

// Decide quale validazione applicare
function validateParam(cmd, value) {
    cmd = cmd.toLowerCase();

    if (cmd.includes("ip")) return isValidIP(value);
    if (cmd.includes("port")) return isValidPort(value);
    if (cmd.includes("time") || cmd.includes("range")) return isValidRange(value);
    if (cmd.includes("pid") || cmd.includes("id")) return isValidNumber(value);
    if (cmd.includes("sql")) return isValidPattern(value);
    if (cmd.includes("pattern") || cmd.includes("patt")) return isValidPattern(value);
    if (cmd.includes("kw")) return isValidPattern(value);
    if (cmd.includes("valore") || cmd.includes("target")) return isValidGeneric(value);

    return isValidGeneric(value);
}

// Validazione live
function validateInput(cmd, inputEl) {
    const value = inputEl.value.trim();
    const valid = validateParam(cmd, value);

    const button = inputEl.parentElement.querySelector("button");

    if (!valid) {
        inputEl.style.borderColor = "#ff4d4d";   // rosso
        if (button) button.disabled = true;
    } else {
        inputEl.style.borderColor = "#00d4ff";   // blu
        if (button) button.disabled = false;
    }
}

// ===== COLORAZIONE DINAMICA CATEGORIE =====

// Mappa categorie reali → classi CSS
function mapCategoryToClass(catName) {
    catName = catName.toLowerCase();

    if (catName.includes("ai support")) return "ai";
    if (catName.includes("active recon")) return "hunter";
    if (catName.includes("fusion xdr")) return "xdr";
    if (catName.includes("active response")) return "are";
    if (catName.includes("kernel telemetry")) return "kernel";
    if (catName.includes("falco")) return "falco";
    if (catName.includes("suricata")) return "suricata";
    if (catName.includes("dns")) return "dns";
    if (catName.includes("incident")) return "incident";
    if (catName.includes("intelligence")) return "intel";
    if (catName.includes("whitelist")) return "wl";
    if (catName.includes("honey")) return "honey";
    if (catName.includes("statistiche")) return "stats";
    if (catName.includes("active response")) return "are";
    if (catName.includes("forensics & host")) return "hostforensics";
    if (catName.includes("threat hunting")) return "thunting";
    if (catName.includes("persona")) return "persona";
    if (catName.includes("pcap")) return "pcap";
    if (catName.includes("timeline")) return "timeline";
    if (catName.includes("cluster")) return "cluster";
    if (catName.includes("advanced soc")) return "advanced";
    if (catName.includes("gestione sistema")) return "system";
    if (catName.includes("navigazione")) return "system";

    return "system"; // fallback
}

// Carica i comandi all'avvio
document.addEventListener("DOMContentLoaded", async () => {
    await loadCommands();
    setupSearch();
});

// Carica lista comandi dal backend
async function loadCommands() {
    const counterEl = document.getElementById("commands-counter");
    try {
        const res = await fetch("/api/commands/list");
        const data = await res.json();

        if (data.status === "ok") {
            allCommands = data.commands;
            
            // Calcola totale comandi e aggiorna counter
            const totalCommands = data.commands.reduce((sum, cat) => sum + cat.commands.length, 0);
            if (counterEl) {
                counterEl.innerHTML = `📊 <strong style="color:#00d4ff;">${totalCommands}</strong> comandi disponibili`;
                counterEl.style.color = "#c9d1d9";
            }
            
            renderCategories();
            renderCommands();
        } else {
            console.error("Errore caricamento comandi:", data.message);
            if (counterEl) {
                counterEl.innerHTML = `❌ Errore caricamento`;
                counterEl.style.color = "#f85149";
            }
            document.getElementById("commands-grid").innerHTML = `<p style="color: #f85149;">Errore: ${data.message}</p>`;
        }
    } catch (e) {
        console.error("Errore fetch comandi:", e);
        if (counterEl) {
            counterEl.innerHTML = `❌ Errore connessione`;
            counterEl.style.color = "#f85149";
        }
        document.getElementById("commands-grid").innerHTML = `<p style="color: #f85149;">Errore di connessione al server.</p>`;
    }
}

// Renderizza lista categorie
function renderCategories() {
    const container = document.getElementById("categories-list");
    let html = `<div class="category-item active" onclick="filterByCategory('all', this)">📋 Tutti i comandi</div>`;

    allCommands.forEach((cat, idx) => {
        html += `<div class="category-item" onclick="filterByCategory(${idx}, this)">${cat.name}</div>`;
    });

    container.innerHTML = html;
}

// Filtra per categoria
function filterByCategory(category, element) {
    currentCategory = category;

    document.querySelectorAll(".category-item").forEach(el => el.classList.remove("active"));
    if (element) {
        element.classList.add("active");
    }

    renderCommands();
}

// Rilevamento parametri
function commandNeedsParam(cmdName) {
    cmdName = cmdName.toLowerCase();

    return (
        cmdName.includes("ip") ||
        cmdName.includes("dst") ||
        cmdName.includes("src") ||
        cmdName.includes("proto") ||
        cmdName.includes("port") ||
        cmdName.includes("domain") ||
        cmdName.includes("asn") ||
        cmdName.includes("country") ||
        cmdName.includes("ja3") ||
        cmdName.includes("trace") ||
        cmdName.includes("flow") ||
        cmdName.includes("deep") ||
        cmdName.includes("graph") ||
        cmdName.includes("session") ||
        cmdName.includes("severity") ||
        cmdName.includes("time") ||
        cmdName.includes("pattern") ||
        cmdName.includes("template") ||
        cmdName.includes("campaign") ||
        cmdName.includes("execution") ||
        cmdName.includes("id") ||
        cmdName.includes("hunter") ||
        cmdName.includes("pid") ||
        cmdName.includes("process") ||
        cmdName.includes("sql") ||
        cmdName.includes("query") ||
        cmdName.includes("id") ||
        cmdName.includes("pcap") ||
        cmdName.includes("compare") ||
        cmdName.includes("story") ||
        cmdName.includes("mitre") ||
        cmdName.includes("ascii") ||
        cmdName.includes("geo") ||
        cmdName.includes("mini") ||
        cmdName.includes("full") ||
        cmdName.includes("tls") ||
        cmdName.includes("files") ||
        cmdName.includes("stats") ||
        cmdName.includes("sig") ||
        cmdName.includes("desc") ||
        cmdName.includes("ioc") ||
        cmdName.includes("explain") ||
        cmdName.includes("analyze") ||
        cmdName.includes("add") ||
        cmdName.includes("remove") ||
        cmdName.includes("wl") ||
        cmdName.includes("restart") ||
        cmdName.includes("logs") ||
        cmdName.includes("debug") ||
        cmdName.includes("mute") ||
        cmdName.includes("unmute") ||
        cmdName.includes("n") ||
        cmdName.includes("m") ||
        cmdName.includes("p") ||
        cmdName.includes("kw")
    );
}

// Renderizza comandi
function renderCommands() {
    const container = document.getElementById("commands-grid");
    const searchTerm = document.getElementById("cmd-search").value.toLowerCase();

    let commands = [];

    if (currentCategory === 'all') {
        commands = allCommands.flatMap(cat => cat.commands);
    } else {
        commands = allCommands[currentCategory].commands;
    }

    if (searchTerm) {
        commands = commands.filter(cmd =>
            cmd.command.toLowerCase().includes(searchTerm) ||
            cmd.description.toLowerCase().includes(searchTerm)
        );
    }

    if (commands.length === 0) {
        container.innerHTML = `<p style="color: #8b949e; grid-column: 1/-1; text-align: center; padding: 40px;">Nessun comando trovato</p>`;
        return;
    }

    let html = '';
    commands.forEach(cmd => {

        const needsParam = cmd.params && cmd.params.length > 0 ? true : commandNeedsParam(cmd.command);

        // Trova categoria del comando
        const categoryObj = allCommands.find(cat =>
            cat.commands.some(c => c.command === cmd.command)
        );

        const categoryName = categoryObj ? categoryObj.name : "System";
        const categoryClass = mapCategoryToClass(categoryName);

        html += `
            <div class="command-card ${categoryClass}">
                <div class="command-name">
                    <span class="command-emoji">${cmd.emoji}</span>
                    ${cmd.command}
                </div>
                <div class="command-desc">${cmd.description}</div>

                ${needsParam ? `
                    <input type="text" id="param_${cmd.command}"
                           placeholder="Inserisci parametri..."
                           oninput="validateInput('${cmd.command}', this)"
                           style="margin-top:10px; width:100%; padding:8px; border-radius:6px; background:#0d1117; border:1px solid #30363d; color:white;">
                ` : ``}

                <button onclick="runCommand('${cmd.command}', this)"
                        style="margin-top:10px; padding:8px 12px; border-radius:6px; background:#00d4ff; border:none; cursor:pointer;">
                    Esegui
                </button>
            </div>
        `;
    });

    container.innerHTML = html;
}

// Setup ricerca
function setupSearch() {
    const searchInput = document.getElementById("cmd-search");
    searchInput.addEventListener("input", () => {
        renderCommands();
    });
}

// Funzione che invia comando + parametri
async function runCommand(cmd, buttonElement) {

    if (buttonElement.classList.contains("loading")) return;

    const paramField = document.getElementById("param_" + cmd);
    const param = paramField ? paramField.value.trim() : "";
    
    // Se il comando contiene placeholder (PORTA, IP, etc.), sostituiscili
    let fullCmd = cmd;
    if (param) {
        const placeholders = ['PORTA', 'porta', 'IP', 'ip', 'NUM', 'num', 'PORT', 'port'];
        let hasPlaceholder = false;
        for (const ph of placeholders) {
            if (cmd.includes(ph)) {
                fullCmd = cmd.split(ph).join(param);
                hasPlaceholder = true;
                break;
            }
        }
        // Se non ha placeholder, appendi il parametro
        if (!hasPlaceholder) {
            fullCmd = cmd + " " + param;
        }
    }

    buttonElement.classList.add("loading");
    const originalText = buttonElement.innerHTML;
    buttonElement.innerHTML = `<span class="spinner"></span>`;

    const resultDiv = document.getElementById("cmd-result");
    resultDiv.innerHTML = `
        <div style="text-align:center; padding: 20px; color: #00d4ff;">
            <span class="spinner" style="width: 24px; height: 24px; border-width: 3px;"></span>
            <br><br>Esecuzione di <strong>${fullCmd}</strong> in corso...
        </div>
    `;

    try {
        const res = await fetch("/api/command/run", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ command: fullCmd })
        });

        const data = await res.json();

        if (data.result) {
            resultDiv.innerText = data.result;
        } else {
            resultDiv.innerHTML = `<span style="color:#f85149;">❌ Errore: nessun risultato</span>`;
        }

    } catch (e) {
        resultDiv.innerHTML = `<span style="color:#f85149;">❌ Errore di rete: ${e.message}</span>`;
    } finally {
        buttonElement.classList.remove("loading");
        buttonElement.innerHTML = originalText;
    }
}
// Cache buster: 1788142288
