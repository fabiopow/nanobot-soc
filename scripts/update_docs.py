#!/usr/bin/env python3
"""
Script per aggiornamento automatico documentazione.
Usa cmd_help() come fonte di verità per il conteggio comandi.
"""
import re
import os
import sys
import subprocess
from datetime import datetime
from pathlib import Path

class DocsUpdater:
    def __init__(self, base_path='/opt/nanobot'):
        self.base_path = Path(base_path)
        self.readme_path = self.base_path / 'README.md'
        self.changelog_path = self.base_path / 'CHANGELOG.md'
        self.nanobot_path = self.base_path / 'nanobot.py'
        self.audit_path = self.base_path / 'audit_system' / 'legacy_report.txt'
        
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
        
        # Fallback: leggi da nanobot.py
        try:
            with open(self.nanobot_path, 'r') as f:
                content = f.read()
                match = re.search(r'VERSION\s*=\s*["\']([^"\']+)["\']', content)
                if match: return match.group(1)
        except:
            pass
        return "14.10.66"
    
    def count_commands(self):
        """Estrae il numero di comandi da cmd_help()"""
        try:
            with open(self.nanobot_path, 'r') as f:
                content = f.read()
            
            # Cerca il pattern "Totale comandi disponibili:* N"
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
        return 252

    def get_audit_stats(self):
        stats = {'total_anomalies': 0, 'unused_imports': 0, 'redefinitions': 0, 'unused_vars': 0}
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
    
    def update_readme(self, version, commands, stats):
        try:
            with open(self.readme_path, 'r') as f:
                content = f.read()
            content = re.sub(r'# 🤖 Nanobot SOC - XDR Engine v[\d.]+', f'# 🤖 Nanobot SOC - XDR Engine v{version}', content)
            content = re.sub(r'\*\*🚀 Nanobot SOC v[\d.]+ - Enterprise', f'**🚀 Nanobot SOC v{version} - Enterprise', content)
            content = re.sub(r'## 📊 Comandi Telegram \(\d+ Totali\)', f'## 📊 Comandi Telegram ({commands} Totali)', content)
            if '## ⚡ Performance' in content:
                content = re.sub(r'\*\*Import time\*\* \| [\d.]+s \(\d+ comandi\)', f'**Import time** | 0.9s ({commands} comandi)', content)
            with open(self.readme_path, 'w') as f:
                f.write(content)
            print(f"✅ README.md aggiornato (v{version}, {commands} comandi)")
            return True
        except Exception as e:
            print(f"❌ Errore aggiornamento README: {e}")
            return False
    
    def add_changelog_entry(self, version, changes):
        try:
            with open(self.changelog_path, 'r') as f:
                content = f.read()
            today = datetime.now().strftime('%Y-%m-%d')
            new_entry = f"""## [{version}] - {today}

### Added
{changes.get('added', '- Aggiornamento automatico documentazione\n- Script update_docs.py')}

### Changed
{changes.get('changed', '- Migliorato workflow release')}

### Fixed
{changes.get('fixed', '- Fix conteggio comandi')}

"""
            header_end = content.find('## [')
            if header_end > 0:
                content = content[:header_end] + new_entry + content[header_end:]
            else:
                content += '\n' + new_entry
            with open(self.changelog_path, 'w') as f:
                f.write(content)
            print(f"✅ CHANGELOG.md aggiornato (v{version})")
            return True
        except Exception as e:
            print(f"❌ Errore aggiornamento CHANGELOG: {e}")
            return False
    
    def commit_changes(self, message):
        try:
            subprocess.run(['git', 'add', 'README.md', 'CHANGELOG.md'], cwd=self.base_path, check=True, capture_output=True)
            subprocess.run(['git', 'commit', '-m', message], cwd=self.base_path, check=True, capture_output=True)
            subprocess.run(['git', 'push', 'origin', 'master'], cwd=self.base_path, check=True, capture_output=True)
            print(f"✅ Commit e push completati: {message}")
            return True
        except subprocess.CalledProcessError as e:
            print(f"❌ Errore git: {e}")
            return False
    
    def run(self, auto_commit=True, changelog_changes=None):
        print("=" * 60)
        print("🔄 Aggiornamento Automatico Documentazione")
        print("=" * 60)
        print("\n📊 Raccolta dati...")
        version = self.get_version()
        commands = self.count_commands()
        stats = self.get_audit_stats()
        print(f"   Versione: v{version}")
        print(f"   Comandi: {commands}")
        print(f"   Anomalie totali: {stats['total_anomalies']}")
        print(f"   - Unused imports: {stats['unused_imports']}")
        print(f"   - Redefinitions: {stats['redefinitions']}")
        print(f"   - Unused vars: {stats['unused_vars']}")
        
        print("\n📝 Aggiornamento README.md...")
        readme_ok = self.update_readme(version, commands, stats)
        
        changelog_ok = True
        if changelog_changes:
            print("\n📝 Aggiornamento CHANGELOG.md...")
            changelog_ok = self.add_changelog_entry(version, changelog_changes)
        
        if auto_commit and (readme_ok or changelog_ok):
            print("\n💾 Commit automatico...")
            commit_msg = f"📚 Auto-update docs: v{version}, {commands} commands, {stats['total_anomalies']} anomalies"
            self.commit_changes(commit_msg)
        
        print("\n" + "=" * 60)
        print("✅ Aggiornamento completato!")
        print("=" * 60)
        return readme_ok and changelog_ok

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Aggiorna documentazione automaticamente')
    parser.add_argument('--no-commit', action='store_true', help='Non fare commit automatico')
    args = parser.parse_args()
    
    updater = DocsUpdater()
    changelog_changes = {
        'added': '- Aggiornamento automatico documentazione\n- Script update_docs.py',
        'changed': '- Migliorato workflow release',
        'fixed': '- Fix conteggio comandi'
    }
    result = updater.run(auto_commit=not args.no_commit, changelog_changes=changelog_changes)
    sys.exit(0 if result else 1)
