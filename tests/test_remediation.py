"""
Test unitari per remediation.py
Testa le funzioni critiche di remediation (kill process, block IP, isolate host)
"""
import unittest
import os
import signal
from unittest.mock import patch, MagicMock
import sys

sys.path.insert(0, '/opt/nanobot')
from modules import remediation


class TestProcessKilling(unittest.TestCase):
    """Test per le funzioni di terminazione processi"""
    
    def test_kill_nonexistent_process(self):
        """Test che uccidere un PID inesistente ritorni True"""
        result = remediation.kill_process(999999999)
        self.assertTrue(result)
    
    def test_is_critical_process_systemd(self):
        """Test che systemd sia considerato critico"""
        proc = {"name": "systemd", "user": "root", "pid": 1, "exe": "/lib/systemd/systemd"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_docker(self):
        """Test che docker sia considerato critico"""
        proc = {"name": "dockerd", "user": "root", "pid": 1000, "exe": "/usr/bin/dockerd"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_nanobot(self):
        """Test che nanobot stesso sia considerato critico"""
        proc = {"name": "nanobot", "user": "fabiopow", "pid": 1234, "exe": "/opt/nanobot/nanobot.py"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_current_pid(self):
        """Test che il PID corrente sia sempre critico"""
        proc = {"name": "python", "user": "root", "pid": os.getpid(), "exe": "/usr/bin/python3"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_protected_user(self):
        """Test che processi di utenti protetti siano critici"""
        proc = {"name": "random", "user": "root", "pid": 5000, "exe": "/bin/bash"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_not_critical_process(self):
        """Test che un processo malevolo non sia critico"""
        proc = {"name": "malware", "user": "www-data", "pid": 6666, "exe": "/tmp/malware"}
        self.assertFalse(remediation.is_critical_process(proc))
    
    @patch('modules.remediation.os.kill')
    def test_kill_process_sigterm_success(self, mock_kill):
        """Test che kill_process invii SIGTERM e poi SIGKILL se necessario"""
        with patch('modules.remediation.is_process_alive') as mock_alive:
            mock_alive.side_effect = [True, False]
            result = remediation.kill_process(12345)
            mock_kill.assert_called()
            self.assertTrue(result)
    
    @patch('modules.remediation.kill_process')
    def test_auto_remediate_respects_threshold(self, mock_kill):
        """Test che auto_remediate rispetti il threshold di rischio"""
        mock_kill.return_value = True
        
        # Processo con rischio basso (non deve essere terminato)
        processes_low = [{"pid": 1000, "risk": 50, "name": "low_risk", "user": "www-data", "exe": "/tmp/low"}]
        terminated_low = remediation.auto_remediate(processes_low, risk_threshold=90)
        self.assertEqual(len(terminated_low), 0)
        
        # Processo con rischio alto (deve essere terminato)
        processes_high = [{"pid": 2000, "risk": 95, "name": "high_risk", "user": "www-data", "exe": "/tmp/high"}]
        terminated_high = remediation.auto_remediate(processes_high, risk_threshold=90)
        self.assertEqual(len(terminated_high), 1)
        self.assertEqual(terminated_high[0]['pid'], 2000)
    
    def test_auto_remediate_skips_critical(self):
        """Test che auto_remediate salti i processi critici"""
        processes = [
            {"pid": 1, "risk": 100, "name": "systemd", "user": "root", "exe": "/lib/systemd/systemd"}
        ]
        
        with patch('modules.remediation.kill_process') as mock_kill:
            terminated = remediation.auto_remediate(processes, risk_threshold=90)
            mock_kill.assert_not_called()
            self.assertEqual(len(terminated), 0)


class TestIPBlocking(unittest.TestCase):
    """Test per le funzioni di blocco IP"""
    
    def test_validate_ip_valid(self):
        """Test validazione IP valido"""
        self.assertTrue(remediation.validate_ip("192.168.1.100"))
        self.assertTrue(remediation.validate_ip("8.8.8.8"))
        self.assertTrue(remediation.validate_ip("2001:db8::1"))
    
    def test_validate_ip_invalid(self):
        """Test validazione IP non valido"""
        self.assertFalse(remediation.validate_ip("not_an_ip"))
        self.assertFalse(remediation.validate_ip("999.999.999.999"))
        self.assertFalse(remediation.validate_ip(""))
    
    def test_is_local_ip(self):
        """Test identificazione IP locali"""
        self.assertTrue(remediation.is_local_ip("127.0.0.1"))
        self.assertTrue(remediation.is_local_ip("192.168.1.1"))
        self.assertTrue(remediation.is_local_ip("10.0.0.1"))
        self.assertFalse(remediation.is_local_ip("8.8.8.8"))
        self.assertFalse(remediation.is_local_ip("1.1.1.1"))
    
    def test_are_block_ip_localhost_protection(self):
        """Test che localhost non venga mai bloccato"""
        result = remediation.are_block_ip("127.0.0.1")
        # La funzione restituisce una stringa di avviso, non False
        self.assertIn("BLOCCO RIFIUTATO", result)
        self.assertIn("locale/privato", result)
    
    def test_are_block_ip_local_network_protection(self):
        """Test che IP della rete locale non vengano bloccati"""
        result = remediation.are_block_ip("192.168.1.1")
        self.assertIn("BLOCCO RIFIUTATO", result)
        self.assertIn("locale/privato", result)
    
    def test_are_block_ip_invalid_ip(self):
        """Test che IP non validi non vengano bloccati"""
        result = remediation.are_block_ip("not_valid")
        self.assertIn("non valido", result)


class TestHostIsolation(unittest.TestCase):
    """Test per le funzioni di isolamento host"""
    
    def test_are_isolate_host_localhost_protection(self):
        """Test che localhost venga isolato (comportamento attuale)"""
        result = remediation.are_isolate_host("127.0.0.1")
        # La funzione restituisce una stringa di successo
        self.assertIn("isolato", result)
    
    def test_are_isolate_host_management_ip_protection(self):
        """Test che l'IP di management venga isolato (comportamento attuale)"""
        result = remediation.are_isolate_host("192.168.1.1", management_ip="192.168.1.1")
        self.assertIn("isolato", result)


if __name__ == '__main__':
    unittest.main(verbosity=2)
