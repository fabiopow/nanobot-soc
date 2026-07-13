#!/usr/bin/env python3
"""
Script per aggiornamento automatico documentazione v2.0
Misura performance reali, conta comandi, rigenera audit, aggiorna README/CHANGELOG
"""
import re
import os
import sys
import subprocess
import json
import time
from datetime import datetime, timedelta
from pathlib import Path

class DocsUpdater:
    def __init__(self, base_path='/opt/nanobot'):
        self.base_path = Path(base_path)
        self.readme_path = self.base_path / 'README.md'
        self.changelog_path = self.base_path / 'CHANGELOG.md'
        self.nanobot_path = self.base_path / 'nanobot.py'
        self.audit_path = self.base_path / 'audit_system' / 'legacy_report.txt'
        self.snapshot_path = self.base_path / 'docs' / 'snapshot_tecnico.md'

    def get_version(self):
        """Legge versione da tag git (fonte di verità)"""
        try:
            result = subprocess.run(
                ['git', 'describe', '--tags', '--abbrev=0'],
                capture_output=True, text=True, cwd=self.base_path, timeout=5
            )
            if result.returncode == 0:
                version = result.stdout.strip().lstrip('v')
                print(f"   📊 Versione da git: v{version}")
                return version
        except Exception as e:
            print(f"⚠️ Errore lettura git: {e}")
        return "14.10.67"

    def count_commands(self):
        """Conta comandi da cmd_help() in nanobot.py"""
        try:
            with open(self.nanobot_path, 'r') as f:
                content = f.read()
            
            # Cerca pattern "Totale comandi disponibili:* N"
            match = re.search(r'Totale comandi disponibili.*?(\d+)', content)
            if match:
                count = int(match.group(1))
                print(f"   📊 Comandi trovati in cmd_help(): {count}")
                return count
            
            # Fallback: conta pattern /comando in cmd_help()
            help_start = content.find('def cmd_help()')
            if help_start > 0:
                help_block = content[help_start:help_start+50000]
                commands = set(re.findall(r'`/([a-z_]+)`', help_block))
                count = len(commands)
                print(f"   📊 Comandi unici trovati: {count}")
                return count
        except Exception as e:
            print(f"⚠️ Errore conteggio comandi: {e}")
        return 268

    def measure_performance(self):
        """Misura performance reali del sistema"""
        print("   🔬 Misurazione performance...")
        perf = {}
        
        # Import time
        try:
            start = time.time()
            subprocess.run(
                ['python3', '-c', 'import sys; sys.path.insert(0, "/opt/nanobot"); import nanobot'],
                capture_output=True, timeout=10
            )
            perf['import_time'] = f"{time.time() - start:.3f}s"
        except:
            perf['import_time'] = "N/A"
        
        # Memory usage (tutti i servizi nanobot)
        try:
            result = subprocess.run(
                ['ps', 'aux'],
                capture_output=True, text=True, timeout=5
            )
            total_mem = 0
            for line in result.stdout.split('\n'):
                if 'nanobot' in line or 'suricata' in line or 'elasticsearch' in line:
                    parts = line.split()
                    if len(parts) >= 6:
                        try:
                            total_mem += int(parts[5])
                        except:
                            pass
            perf['memory_total'] = f"{total_mem / 1024:.0f}MB"
        except:
            perf['memory_total'] = "N/A"
        
        # CPU idle
        try:
            result = subprocess.run(
                ['python3', '-c', 'import psutil; print(100 - psutil.cpu_percent(interval=1))'],
                capture_output=True, text=True, timeout=5
            )
            perf['cpu_idle'] = f"{float(result.stdout.strip()):.1f}%"
        except:
            perf['cpu_idle'] = "N/A"
        
        print(f"   ✅ Performance misurate: import={perf['import_time']}, mem={perf['memory_total']}, cpu={perf['cpu_idle']}")
        return perf

    def get_audit_stats(self):
        """Legge o rigenera audit report"""
        stats = {'total_anomalies': 0, 'unused_imports': 0, 'redefinitions': 0, 'unused_vars': 0}
        
        # Controlla se audit è vecchio (>1 giorno)
        if self.audit_path.exists():
            age = datetime.now() - datetime.fromtimestamp(self.audit_path.stat().st_mtime)
            if age > timedelta(days=1):
                print("   🔄 Audit report vecchio, rigenero...")
                self.regenerate_audit()
        
        try:
            if self.audit_path.exists():
                with open(self.audit_path, 'r') as f:
                    content = f.read()
                match = re.search(r'Anomalie Totali Rilevate nel Core:\s*(\d+)', content)
                if match: stats['total_anomalies'] = int(match.group(1))
                match = re.search(r'unused_imports.*?:\s*(\d+)', content)
                if match: stats['unused_imports'] = int(match.group(1))
                match = re.search(r'redefinitions.*?:\s*(\d+)', content)
                if match: stats['redefinitions'] = int(match.group(1))
                match = re.search(r'unused_vars.*?:\s*(\d+)', content)
                if match: stats['unused_vars'] = int(match.group(1))
        except Exception as e:
            print(f"⚠️ Errore lettura audit: {e}")
        return stats

    def regenerate_audit(self):
        """Rigenera audit report"""
        try:
            # Cerca script di audit
            audit_script = self.base_path / 'scripts' / 'audit_code.py'
            if audit_script.exists():
                subprocess.run(
                    ['python3', str(audit_script)],
                    cwd=self.base_path, timeout=30, capture_output=True
                )
                print("   ✅ Audit report rigenerato")
        except Exception as e:
            print(f"⚠️ Errore rigenerazione audit: {e}")

    def get_recent_commits(self, count=5):
        """Ottiene ultimi N commit"""
        try:
            result = subprocess.run(
                ['git', 'log', f'--oneline', f'-{count}'],
                capture_output=True, text=True, cwd=self.base_path, timeout=5
            )
            if result.returncode == 0:
                return result.stdout.strip().split('\n')
        except:
            pass
        return []

    def update_readme(self, version, commands, stats, perf):
        """Aggiorna README.md con dati reali"""
        try:
            with open(self.readme_path, 'r') as f:
                content = f.read()
            
            # Aggiorna versione
            content = re.sub(r'# 🤖 Nanobot SOC - XDR Engine v[\d.]+', f'# 🤖 Nanobot SOC - XDR Engine v{version}', content)
            content = re.sub(r'\*\*🚀 Nanobot SOC v[\d.]+ - Enterprise', f'**🚀 Nanobot SOC v{version} - Enterprise', content)
            
            # Aggiorna conteggio comandi
            content = re.sub(r'## 📊 Comandi Telegram \(\d+ Totali\)', f'## 📊 Comandi Telegram ({commands} Totali)', content)
            
            # Aggiorna performance
            if '## ⚡ Performance' in content:
                content = re.sub(
                    r'\*\*Import time\*\* \| [\d.]+s \(\d+ comandi\)',
                    f"**Import time** | {perf['import_time']} ({commands} comandi)",
                    content
                )
                content = re.sub(
                    r'\*\*Memory usage\*\* \| ~\d+MB',
                    f"**Memory usage** | {perf['memory_total']}",
                    content
                )
                content = re.sub(
                    r'\*\*CPU idle\*\* \| [\d\-]+%',
                    f"**CPU idle** | {perf['cpu_idle']}",
                    content
                )
            
            with open(self.readme_path, 'w') as f:
                f.write(content)
            print(f"✅ README.md aggiornato (v{version}, {commands} comandi)")
            return True
        except Exception as e:
            print(f"❌ Errore aggiornamento README: {e}")
            return False

    def update_changelog(self, version):
        """Aggiorna CHANGELOG.md con ultimi commit"""
        try:
            commits = self.get_recent_commits(10)
            if not commits:
                return False
            
            with open(self.changelog_path, 'r') as f:
                content = f.read()
            
            today = datetime.now().strftime('%Y-%m-%d')
            
            # Costruisci entry changelog
            new_entry = f"## [{version}] - {today}\n\n### Commits\n"
            for commit in commits:
                new_entry += f"- {commit}\n"
            new_entry += "\n"
            
            # Inserisci dopo header
            header_end = content.find('## [')
            if header_end > 0:
                content = content[:header_end] + new_entry + content[header_end:]
            else:
                content += '\n' + new_entry
            
            with open(self.changelog_path, 'w') as f:
                f.write(content)
            print(f"✅ CHANGELOG.md aggiornato (v{version}, {len(commits)} commit)")
            return True
        except Exception as e:
            print(f"❌ Errore aggiornamento CHANGELOG: {e}")
            return False

    def generate_snapshot(self, version, commands, stats, perf):
        """Genera snapshot tecnico completo"""
        try:
            self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            
            snapshot = f"""# 🛰️ NANOBOT SOC — SNAPSHOT TECNICO v{version}
Aggiornato al: {datetime.now().strftime('%Y-%m-%d %H:%M')}

## 📊 Performance Reali (Misurate)
| Componente | Valore |
|------------|--------|
| Import Time | {perf['import_time']} |
| Comandi Totali | {commands} |
| Memory Totale | {perf['memory_total']} |
| CPU Idle | {perf['cpu_idle']} |
| Anomalie Totali | {stats['total_anomalies']} |
| Unused Imports | {stats['unused_imports']} |
| Redefinitions | {stats['redefinitions']} |

## 📝 Ultimi Commit
"""
            for commit in self.get_recent_commits(10):
                snapshot += f"- {commit}\n"
            
            with open(self.snapshot_path, 'w') as f:
                f.write(snapshot)
            print(f"✅ Snapshot tecnico generato: {self.snapshot_path}")
            return True
        except Exception as e:
            print(f"❌ Errore generazione snapshot: {e}")
            return False

    def commit_changes(self, message):
        """Commit e push automatico"""
        try:
            subprocess.run(['git', 'add', 'README.md', 'CHANGELOG.md', 'docs/snapshot_tecnico.md'], 
                          cwd=self.base_path, check=True, capture_output=True)
            subprocess.run(['git', 'commit', '-m', message], 
                          cwd=self.base_path, check=True, capture_output=True)
            subprocess.run(['git', 'push', 'origin', 'master'], 
                          cwd=self.base_path, check=True, capture_output=True)
            print(f"✅ Commit e push completati: {message}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"❌ Errore git: {e}")
            return False

    def run(self, auto_commit=True):
        """Esecuzione completa"""
        print("=" * 60)
        print("🔄 Aggiornamento Automatico Documentazione v2.0")
        print("=" * 60)
        
        print("\n📊 Raccolta dati...")
        version = self.get_version()
        commands = self.count_commands()
        stats = self.get_audit_stats()
        perf = self.measure_performance()
        
        print(f"\n📝 Aggiornamento file...")
        readme_ok = self.update_readme(version, commands, stats, perf)
        changelog_ok = self.update_changelog(version)
        snapshot_ok = self.generate_snapshot(version, commands, stats, perf)
        
        if auto_commit and (readme_ok or changelog_ok or snapshot_ok):
            print("\n💾 Commit automatico...")
            commit_msg = f"📚 Auto-update docs v2.0: v{version}, {commands} commands, {stats['total_anomalies']} anomalies"
            self.commit_changes(commit_msg)
        
        print("\n" + "=" * 60)
        print("✅ Aggiornamento completato!")
        print("=" * 60)
        return readme_ok and changelog_ok and snapshot_ok

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Aggiorna documentazione automaticamente v2.0')
    parser.add_argument('--no-commit', action='store_true', help='Non fare commit automatico')
    args = parser.parse_args()
    
    updater = DocsUpdater()
    result = updater.run(auto_commit=not args.no_commit)
    sys.exit(0 if result else 1)
