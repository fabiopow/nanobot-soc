// ===== NANOBOT COMMANDS PAGE =====

let allCommands = [];
let currentCategory = 'all';

// Carica i comandi all'avvio
document.addEventListener("DOMContentLoaded", async () => {
    await loadCommands();
    setupSearch();
});

// Carica lista comandi dal backend
async function loadCommands() {
    try {
        const res = await fetch("/api/commands/list");
        const data = await res.json();
        
        if (data.status === "ok") {
            allCommands = data.commands;
            renderCategories();
            renderCommands();
        } else {
            console.error("Errore caricamento comandi:", data.message);
            document.getElementById("commands-grid").innerHTML = `<p style="color: #f85149;">Errore: ${data.message}</p>`;
        }
    } catch (e) {
        console.error("Errore fetch comandi:", e);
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
    
    // Aggiorna UI (rimuovi active da tutti, aggiungi a quello cliccato)
    document.querySelectorAll(".category-item").forEach(el => el.classList.remove("active"));
    if (element) {
        element.classList.add("active");
    }
    
    renderCommands();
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
    
    // Filtra per ricerca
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
        // NOTA: Passiamo 'this' alla funzione executeCommand per manipolare la card specifica
        html += `
            <div class="command-card" onclick="executeCommand('${cmd.command}', this)">
                <div class="command-name">
                    <span class="command-emoji">${cmd.emoji}</span>
                    ${cmd.command}
                </div>
                <div class="command-desc">${cmd.description}</div>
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

// Esegui comando con feedback visivo e protezione double-click
async function executeCommand(command, cardElement) {
    // 1. Protezione: se è già in caricamento, esci immediatamente
    if (cardElement.classList.contains('loading')) {
        return;
    }

    // 2. Salva il contenuto originale della card per ripristinarlo dopo
    const originalContent = cardElement.innerHTML;

    // 3. Attiva lo stato di caricamento sulla card
    cardElement.classList.add('loading');
    cardElement.innerHTML = `<span class="spinner"></span> Esecuzione...`;

    // 4. Aggiorna l'area risultati con un feedback immediato
    const resultDiv = document.getElementById("cmd-result");
    resultDiv.innerHTML = `
        <div style="text-align:center; padding: 20px; color: #00d4ff;">
            <span class="spinner" style="width: 24px; height: 24px; border-width: 3px;"></span>
            <br><br>Elaborazione di <strong>${command}</strong> in corso...
        </div>`;
    
    // Scrolla automaticamente verso l'area risultati
    resultDiv.scrollIntoView({ behavior: 'smooth', block: 'end' });

    try {
        const res = await fetch("/api/commands/execute", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ command })
        });
        
        const data = await res.json();
        
        if (data.status === "ok") {
            // Formatta risultato (se marked.js è disponibile, usa il markdown)
            let formatted = data.result;
            if (typeof marked !== 'undefined') {
                if (!data.result) data.result = "Nessun dato disponibile";
                formatted = marked.parse(data.result);
            }
            resultDiv.innerHTML = formatted;
        } else {
            resultDiv.innerHTML = `<span style="color: #f85149; font-weight: bold;">❌ ${data.result}</span>`;
        }
    } catch (e) {
        resultDiv.innerHTML = `<span style="color: #f85149; font-weight:bold;">❌ Errore di rete: ${e.message}</span>`;
    } finally {
        // 5. RIPRISTINO GARANTITO: Togli lo stato di loading e rimetti il contenuto originale
        // Il blocco 'finally' assicura che la card si sblocchi ANCHE se la chiamata fallisce
        cardElement.classList.remove('loading');
        cardElement.innerHTML = originalContent;
    }
}
