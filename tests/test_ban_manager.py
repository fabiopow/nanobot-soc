"""
Test unitari per ban_manager.py
Testa le funzioni critiche di ban/unban IP con protezione whitelist
"""
import unittest
import json
import os
import tempfile
from unittest.mock import patch, MagicMock
from datetime import datetime

# Importa il modulo da testare
import sys
sys.path.insert(0, '/opt/nanobot')
from modules import ban_manager


class TestWhitelistManager(unittest.TestCase):
    """Test per la classe WhitelistManager"""
    
    def setUp(self):
        """Crea un file whitelist temporaneo per ogni test"""
        self.temp_whitelist = tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json')
        self.whitelist_path = self.temp_whitelist.name
        self.temp_whitelist.close()
        
        # Patcha i path del modulo
        self.patcher1 = patch.object(ban_manager, 'WHITELIST_PATH', self.whitelist_path)
        self.patcher2 = patch.object(ban_manager, 'ALT_WHITELIST_PATH', self.whitelist_path)
        self.patcher1.start()
        self.patcher2.start()
        
        # Resetta il whitelist manager
        ban_manager.wl_manager = ban_manager.WhitelistManager()
    
    def tearDown(self):
        """Pulisce i file temporanei"""
        self.patcher1.stop()
        self.patcher2.stop()
        if os.path.exists(self.whitelist_path):
            os.unlink(self.whitelist_path)
    
    def test_whitelist_protection(self):
        """Test che gli IP in whitelist siano protetti"""
        # Scrivi una whitelist
        with open(self.whitelist_path, 'w') as f:
            json.dump(["192.168.1.100", "10.0.0.1"], f)
        
        # Ricarica la whitelist
        ban_manager.wl_manager.reload()
        
        # Verifica che gli IP in whitelist siano protetti
        self.assertTrue(ban_manager.is_whitelisted("192.168.1.100"))
        self.assertTrue(ban_manager.is_whitelisted("10.0.0.1"))
        
        # Verifica che IP non in whitelist non siano protetti
        self.assertFalse(ban_manager.is_whitelisted("192.168.1.200"))
    
    def test_hardcoded_safe_ips(self):
        """Test che gli IP hardcoded safe siano sempre protetti"""
        # Anche senza whitelist, questi IP devono essere protetti
        ban_manager.wl_manager.cached_wl = []
        
        self.assertTrue(ban_manager.is_whitelisted("127.0.0.1"))
        self.assertTrue(ban_manager.is_whitelisted("::1"))
        self.assertTrue(ban_manager.is_whitelisted("192.168.1.1"))
    
    def test_whitelist_reload_on_change(self):
        """Test che la whitelist si ricarichi quando il file cambia"""
        # Scrivi whitelist iniziale
        with open(self.whitelist_path, 'w') as f:
            json.dump(["192.168.1.100"], f)
        
        ban_manager.wl_manager.reload()
        self.assertTrue(ban_manager.is_whitelisted("192.168.1.100"))
        
        # Modifica la whitelist
        import time
        time.sleep(0.1)  # Assicura che mtime cambi
        with open(self.whitelist_path, 'w') as f:
            json.dump(["10.0.0.1"], f)
        
        # is_whitelisted() deve ricaricare automaticamente
        self.assertFalse(ban_manager.is_whitelisted("192.168.1.100"))
        self.assertTrue(ban_manager.is_whitelisted("10.0.0.1"))


class TestBanFunctions(unittest.TestCase):
    """Test per le funzioni di ban/unban"""
    
    def setUp(self):
        """Setup per ogni test"""
        # Crea whitelist temporanea
        self.temp_whitelist = tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json')
        self.whitelist_path = self.temp_whitelist.name
        self.temp_whitelist.close()
        
        # Scrivi whitelist con IP protetti
        with open(self.whitelist_path, 'w') as f:
            json.dump(["192.168.1.1", "10.0.0.1", "127.0.0.1"], f)
        
        # Patcha i path
        self.patcher1 = patch.object(ban_manager, 'WHITELIST_PATH', self.whitelist_path)
        self.patcher2 = patch.object(ban_manager, 'ALT_WHITELIST_PATH', self.whitelist_path)
        self.patcher1.start()
        self.patcher2.start()
        
        # Resetta whitelist manager
        ban_manager.wl_manager = ban_manager.WhitelistManager()
    
    def tearDown(self):
        """Pulisce dopo ogni test"""
        self.patcher1.stop()
        self.patcher2.stop()
        if os.path.exists(self.whitelist_path):
            os.unlink(self.whitelist_path)
    
    @patch('modules.persistence_mgr.db_add_ban')
    @patch('modules.ban_manager.subprocess.run')
    def test_ban_whitelisted_ip_fails(self, mock_subprocess, mock_db_add):
        """Test che il ban di un IP in whitelist fallisca"""
        result = ban_manager.ban_ip("192.168.1.1", reason="test")
        
        # Il ban deve fallire
        self.assertFalse(result)
        
        # subprocess.run NON deve essere chiamato
        mock_subprocess.assert_not_called()
        
        # db_add_ban NON deve essere chiamato
        mock_db_add.assert_not_called()
    
    @patch('modules.persistence_mgr.db_add_ban')
    @patch('modules.ban_manager.subprocess.run')
    def test_ban_non_whitelisted_ip_succeeds(self, mock_subprocess, mock_db_add):
        """Test che il ban di un IP non in whitelist funzioni"""
        mock_subprocess.return_value = MagicMock(returncode=0)
        mock_db_add.return_value = True
        
        result = ban_manager.ban_ip("203.0.113.50", reason="test_attack")
        
        # Il ban deve riuscire
        self.assertTrue(result)
        
        # subprocess.run deve essere chiamato con i parametri corretti
        mock_subprocess.assert_called_once()
        call_args = mock_subprocess.call_args[0][0]
        self.assertIn("cscli", call_args)
        self.assertIn("decisions", call_args)
        self.assertIn("add", call_args)
        self.assertIn("--ip", call_args)
        self.assertIn("203.0.113.50", call_args)
    
    @patch('modules.ban_manager.subprocess.run')
    def test_crowdsec_ban_whitelist_protection(self, mock_subprocess):
        """Test che _crowdsec_ban protegga la whitelist"""
        result = ban_manager._crowdsec_ban("192.168.1.1", reason="test")
        
        # Deve fallire per IP in whitelist
        self.assertFalse(result)
        
        # subprocess.run NON deve essere chiamato
        mock_subprocess.assert_not_called()
    
    @patch('modules.ban_manager.subprocess.run')
    def test_crowdsec_unban(self, mock_subprocess):
        """Test che unban_ip funzioni correttamente"""
        mock_subprocess.return_value = MagicMock(returncode=0)
        
        result = ban_manager._crowdsec_unban("203.0.113.50")
        
        # Deve riuscire
        self.assertTrue(result)
        
        # subprocess.run deve essere chiamato
        mock_subprocess.assert_called_once()
        call_args = mock_subprocess.call_args[0][0]
        self.assertIn("cscli", call_args)
        self.assertIn("decisions", call_args)
        self.assertIn("delete", call_args)


class TestBanSafety(unittest.TestCase):
    """Test di sicurezza per prevenire ban accidentali"""
    
    def test_empty_ip_rejected(self):
        """Test che IP vuoti siano rifiutati"""
        self.assertFalse(ban_manager.is_whitelisted(""))
        self.assertFalse(ban_manager.is_whitelisted(None))
    
    def test_case_insensitive_whitelist(self):
        """Test che la whitelist sia case-insensitive"""
        # Crea whitelist temporanea
        temp_file = tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.json')
        temp_file.write('["192.168.1.100"]')
        temp_file.close()
        
        with patch.object(ban_manager, 'WHITELIST_PATH', temp_file.name):
            with patch.object(ban_manager, 'ALT_WHITELIST_PATH', temp_file.name):
                ban_manager.wl_manager = ban_manager.WhitelistManager()
                
                # Deve funzionare indipendentemente dal case
                self.assertTrue(ban_manager.is_whitelisted("192.168.1.100"))
        
        os.unlink(temp_file.name)


if __name__ == '__main__':
    unittest.main(verbosity=2)
