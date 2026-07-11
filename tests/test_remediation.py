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
        result = remediation.kill_process(999999999)
        self.assertTrue(result)
    
    def test_is_critical_process_systemd(self):
        proc = {"name": "systemd", "user": "root", "pid": 1, "exe": "/lib/systemd/systemd"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_docker(self):
        proc = {"name": "dockerd", "user": "root", "pid": 1000, "exe": "/usr/bin/dockerd"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_nanobot(self):
        proc = {"name": "nanobot", "user": "fabiopow", "pid": 1234, "exe": "/opt/nanobot/nanobot.py"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_current_pid(self):
        proc = {"name": "python", "user": "root", "pid": os.getpid(), "exe": "/usr/bin/python3"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_critical_process_protected_user(self):
        proc = {"name": "random", "user": "root", "pid": 5000, "exe": "/bin/bash"}
        self.assertTrue(remediation.is_critical_process(proc))
    
    def test_is_not_critical_process(self):
        proc = {"name": "malware", "user": "www-data", "pid": 6666, "exe": "/tmp/malware"}
        self.assertFalse(remediation.is_critical_process(proc))
    
    @patch('modules.remediation.os.kill')
    def test_kill_process_sigterm_success(self, mock_kill):
        with patch('modules.remediation.is_process_alive') as mock_alive:
            mock_alive.side_effect = [True, False]
            result = remediation.kill_process(12345)
            mock_kill.assert_called()
            self.assertTrue(result)
    
    @patch('modules.remediation.kill_process')
    def test_auto_remediate_respects_threshold(self, mock_kill):
        mock_kill.return_value = True
        
        processes_low = [{"pid": 1000, "risk": 50, "name": "low_risk", "user": "www-data", "exe": "/tmp/low"}]
        terminated_low = remediation.auto_remediate(processes_low, risk_threshold=90)
        self.assertEqual(len(terminated_low), 0)
        
        processes_high = [{"pid": 2000, "risk": 95, "name": "high_risk", "user": "www-data", "exe": "/tmp/high"}]
        terminated_high = remediation.auto_remediate(processes_high, risk_threshold=90)
        self.assertEqual(len(terminated_high), 1)
        self.assertEqual(terminated_high[0]['pid'], 2000)
    
    def test_auto_remediate_skips_critical(self):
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
        self.assertTrue(remediation.validate_ip("192.168.1.100"))
        self.assertTrue(remediation.validate_ip("8.8.8.8"))
        self.assertTrue(remediation.validate_ip("2001:db8::1"))
    
    def test_validate_ip_invalid(self):
        self.assertFalse(remediation.validate_ip("not_an_ip"))
        self.assertFalse(remediation.validate_ip("999.999.999.999"))
        self.assertFalse(remediation.validate_ip(""))
    
    def test_is_local_ip(self):
        self.assertTrue(remediation.is_local_ip("127.0.0.1"))
        self.assertTrue(remediation.is_local_ip("192.168.1.1"))
        self.assertTrue(remediation.is_local_ip("10.0.0.1"))
        self.assertFalse(remediation.is_local_ip("8.8.8.8"))
        self.assertFalse(remediation.is_local_ip("1.1.1.1"))
    
    def test_are_block_ip_localhost_protection(self):
        result = remediation.are_block_ip("127.0.0.1")
        self.assertIn("BLOCCO RIFIUTATO", result)
        self.assertIn("locale/privato", result)
    
    def test_are_block_ip_local_network_protection(self):
        result = remediation.are_block_ip("192.168.1.1")
        self.assertIn("BLOCCO RIFIUTATO", result)
        self.assertIn("locale/privato", result)
    
    def test_are_block_ip_invalid_ip(self):
        result = remediation.are_block_ip("not_valid")
        self.assertIn("non valido", result)


class TestHostIsolation(unittest.TestCase):
    """Test per le funzioni di isolamento host"""
    
    def test_are_isolate_host_localhost_protection(self):
        """Test che localhost NON venga mai isolato"""
        result = remediation.are_isolate_host("127.0.0.1")
        self.assertIn("ISOLAMENTO RIFIUTATO", result)
    
    def test_are_isolate_host_management_ip_protection(self):
        """Test che l'IP di management NON venga mai isolato"""
        result = remediation.are_isolate_host("192.168.1.1", management_ip="192.168.1.1")
        self.assertIn("ISOLAMENTO RIFIUTATO", result)
    
    def test_are_isolate_host_valid_target_succeeds(self):
        """Test che l'isolamento di un host interno compromesso funzioni ancora"""
        with patch('modules.remediation.subprocess.run') as mock_run:
            mock_run.return_value = MagicMock(returncode=0)
            result = remediation.are_isolate_host("192.168.1.155", management_ip="192.168.1.1")
            self.assertIn("isolato", result)


if __name__ == '__main__':
    unittest.main(verbosity=2)


class TestKillProcessProtection(unittest.TestCase):
    """Test per la protezione di are_kill_process su processi critici"""
    
    @patch('modules.remediation._get_process_info')
    @patch('modules.remediation.kill_process')
    def test_kill_critical_process_requires_confirm(self, mock_kill, mock_get_info):
        """Test che un processo critico richieda conferma invece di essere ucciso"""
        # Simula processo critico (systemd)
        mock_get_info.return_value = {
            "pid": 1,
            "name": "systemd",
            "user": "root",
            "exe": "/lib/systemd/systemd"
        }
        
        result = remediation.are_kill_process(1)
        
        # Non deve aver chiamato kill_process
        mock_kill.assert_not_called()
        
        # Deve aver richiesto conferma (token)
        self.assertIn("CONFERMA AZIONE CRITICA", result)
        self.assertIn("Token:", result)
    
    @patch('modules.remediation._get_process_info')
    @patch('modules.remediation.kill_process')
    def test_kill_non_critical_process_succeeds(self, mock_kill, mock_get_info):
        """Test che un processo non critico venga ucciso direttamente"""
        # Simula processo non critico
        mock_get_info.return_value = {
            "pid": 12345,
            "name": "malware",
            "user": "www-data",
            "exe": "/tmp/malware"
        }
        mock_kill.return_value = True
        
        result = remediation.are_kill_process(12345)
        
        # Deve aver chiamato kill_process
        mock_kill.assert_called_once_with(12345)
        
        # Deve aver restituito successo
        self.assertIn("terminato con successo", result)
    
    @patch('modules.remediation._get_process_info')
    @patch('modules.remediation.kill_process')
    def test_kill_nonexistent_process_proceeds(self, mock_kill, mock_get_info):
        """Test che se il processo non esiste (proc_info=None), il kill proceda"""
        # Simula processo inesistente
        mock_get_info.return_value = None
        mock_kill.return_value = True
        
        result = remediation.are_kill_process(999999)
        
        # Deve aver chiamato kill_process (perché proc_info è None)
        mock_kill.assert_called_once_with(999999)
        
        # Deve aver restituito successo
        self.assertIn("terminato con successo", result)

    @patch('modules.remediation.kill_process')
    def test_confirmed_kill_bypasses_critical_check(self, mock_kill):
        """Con force=True, il kill su un processo critico deve eseguire, non richiedere nuova conferma"""
        mock_kill.return_value = True
        result = remediation.are_kill_process(1, force=True)
        self.assertIn("terminato con successo", result)
        mock_kill.assert_called_once()

    @patch('modules.remediation._get_process_info')
    def test_kill_critical_without_force_still_requires_confirm(self, mock_get_info):
        """Senza force, il comportamento di richiesta conferma resta invariato"""
        mock_get_info.return_value = {"pid": 1, "name": "systemd", "user": "root", "exe": "/lib/systemd/systemd"}
        result = remediation.are_kill_process(1)
        self.assertIn("CONFERMA", result)

    @patch('modules.remediation._get_process_info')
    def test_kill_unreadable_process_requires_confirm(self, mock_get_info):
        """Se _get_process_info fallisce con errore (non 'processo assente'), deve chiedere conferma"""
        mock_get_info.return_value = {"pid": 9999, "name": "UNKNOWN", "user": "UNKNOWN", "exe": None}
        result = remediation.are_kill_process(9999)
        self.assertIn("CONFERMA", result)
