async function loadJA3() {
    const container = document.getElementById("ja3-container");
    
    try {
        const res = await fetch("/api/ja3");
        const data = await res.json();
        const events = data.events || [];

        container.innerHTML = "";

        if (!events.length) {
            container.innerHTML = "<p style='color: #f39c12;'>⚠️ Nessun evento JA3/JA3S recente rilevato.</p>";
            return;
        }

        const table = document.createElement("table");
        table.className = "ja3-table";
        table.innerHTML = `
            <thead>
                <tr>
                    <th>Timestamp</th>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>JA3 (Client)</th>
                    <th>JA3S (Server)</th>
                    <th>SNI</th>
                    <th>TLS Version</th>
                </tr>
            </thead>
            <tbody></tbody>
        `;
        
        const tbody = table.querySelector("tbody");

        for (const ev of events) {
            const row = document.createElement("tr");
            row.innerHTML = `
                <td>${ev.timestamp.split('T')[1]?.split('.')[0] || ev.timestamp}</td>
                <td>${ev.src_ip}:${ev.src_port}</td>
                <td>${ev.dest_ip}:${ev.dest_port}</td>
                <td class="hash-cell">${ev.ja3 || "-"}</td>
                <td class="hash-cell">${ev.ja3s || "-"}</td>
                <td>${ev.sni || "-"}</td>
                <td>${ev.version || "-"}</td>
            `;
            tbody.appendChild(row);
        }

        container.appendChild(table);
    } catch (err) {
        container.innerHTML = `<p style='color: #e74c3c;'>❌ Errore nel caricamento dei dati JA3: ${err}</p>`;
    }
}

loadJA3();
// Auto-refresh ogni 10 secondi
setInterval(loadJA3, 10000);
