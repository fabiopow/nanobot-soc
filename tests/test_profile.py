import unittest
import sys
import os

# Aggiungiamo la root del progetto al path per importare i moduli
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules.profile import profile_handler

class TestProfileResilience(unittest.TestCase):

    def test_rfc1918_ip(self):
        """Testa se un IP privato causa il crash 'NoneType'"""
        print("\n--- Test 1: IP Privato (192.168.1.155) ---")
        parts = ["/profile", "192.168.1.155"]
        try:
            result = profile_handler(parts)
            self.assertIsNotNone(result, "Il profiler ha restituito None per un IP privato.")
            self.assertIsInstance(result, str, "Il risultato deve essere una stringa, non un oggetto.")
            print("✅ Passato: L'IP privato è stato gestito senza crash.")
        except TypeError as e:
            self.fail(f"💀 CRASH RILEVATO: {e}")

    def test_null_input(self):
        """Testa se il passaggio di None o liste vuote rompe il modulo"""
        print("--- Test 2: Input Malformato ---")
        try:
            # Test con lista incompleta
            result = profile_handler(["/profile"])
            self.assertIsInstance(result, str)
            print("✅ Passato: Input incompleto gestito correttamente.")
        except Exception as e:
            self.fail(f"❌ Fallito su input incompleto: {e}")

    def test_public_ip(self):
        """Testa il comportamento standard su IP pubblico"""
        print("--- Test 3: IP Pubblico (8.8.8.8) ---")
        parts = ["/profile", "8.8.8.8"]
        result = profile_handler(parts)
        self.assertIn("8.8.8.8", result)
        print("✅ Passato: IP pubblico profilato correttamente.")

if __name__ == '__main__':
    unittest.main()
