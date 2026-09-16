// Nanobot PWA JavaScript

// Registra service worker
if ('serviceWorker' in navigator) {
    // ⚠️ Skip PWA se certificato self-signed (sviluppo locale)
    const isSelfSigned = window.location.hostname.includes('.ddns.') || 
                         window.location.hostname === 'localhost' ||
                         window.location.port === '444';
    
    if (isSelfSigned) {
        console.log('ℹ️ [PWA] Skipped: self-signed cert environment');
    } else {
        navigator.serviceWorker.register('/static/service-worker.js')
            .then(reg => console.log('✅ [PWA] Registered:', reg.scope))
            .catch(err => console.warn('⚠️ [PWA] Registration failed:', err.message));
    }
});
    });
}

// PWA Install Prompt
let deferredPrompt;
let installButton;

window.addEventListener('beforeinstallprompt', (e) => {
    console.log('[PWA] beforeinstallprompt fired');
    e.preventDefault();
    deferredPrompt = e;
    showInstallPrompt();
});

function showInstallPrompt() {
    // Crea prompt di installazione
    const prompt = document.createElement('div');
    prompt.className = 'pwa-install-prompt show';
    prompt.innerHTML = `
        <div class="pwa-install-prompt-content">
            <div class="pwa-install-prompt-text">
                📱 Installa Nanobot sul tuo dispositivo per accesso rapido
            </div>
            <div class="pwa-install-prompt-buttons">
                <button class="pwa-install-prompt-btn install" onclick="installPWA()">Installa</button>
                <button class="pwa-install-prompt-btn dismiss" onclick="dismissInstallPrompt()">Più tardi</button>
            </div>
        </div>
    `;
    document.body.appendChild(prompt);
    
    // Auto-dismiss dopo 10 secondi
    setTimeout(() => {
        if (prompt.parentNode) {
            prompt.remove();
        }
    }, 10000);
}

function installPWA() {
    if (!deferredPrompt) {
        console.error('[PWA] No install prompt available');
        return;
    }
    
    deferredPrompt.prompt();
    deferredPrompt.userChoice.then((choiceResult) => {
        if (choiceResult.outcome === 'accepted') {
            console.log('[PWA] User accepted install');
        } else {
            console.log('[PWA] User dismissed install');
        }
        deferredPrompt = null;
        
        // Rimuovi prompt
        const prompt = document.querySelector('.pwa-install-prompt');
        if (prompt) prompt.remove();
    });
}

function dismissInstallPrompt() {
    const prompt = document.querySelector('.pwa-install-prompt');
    if (prompt) prompt.remove();
}

// Bottom navigation bar per mobile
function createBottomNav() {
    // Solo su mobile
    if (window.innerWidth > 1024) return;
    
    const nav = document.createElement('nav');
    nav.className = 'bottom-nav';
    
    const currentPath = window.location.pathname;
    
    const items = [
        { icon: '🏠', label: 'Home', path: '/' },
        { icon: '🛡️', label: 'SOAR', path: '/soar' },
        { icon: '🗺️', label: 'Mappe', path: '/threat-map' },
        { icon: '⚙️', label: 'Config', path: '/rules' }
    ];
    
    items.forEach(item => {
        const link = document.createElement('a');
        link.href = item.path;
        link.className = 'bottom-nav-item' + (currentPath === item.path ? ' active' : '');
        link.innerHTML = `
            <span class="bottom-nav-item-icon">${item.icon}</span>
            <span>${item.label}</span>
        `;
        nav.appendChild(link);
    });
    
    document.body.appendChild(nav);
}

// Richiedi permessi notifiche
function requestNotificationPermission() {
    if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission().then(permission => {
            console.log('[PWA] Notification permission:', permission);
        });
    }
}

// Inizializza PWA
window.addEventListener('DOMContentLoaded', () => {
    createBottomNav();
    
    // Richiedi permessi notifiche dopo 5 secondi
    setTimeout(requestNotificationPermission, 5000);
});

// Ricrea bottom nav su resize
window.addEventListener('resize', () => {
    const existingNav = document.querySelector('.bottom-nav');
    if (existingNav) existingNav.remove();
    createBottomNav();
});
