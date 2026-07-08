#!/usr/bin/env python3
import sys, re
changelog = sys.stdin.read()
output = []
for line in changelog.splitlines():
    if line.strip().startswith('```') or line.strip() == '---':
        continue
    if 'Installazione' in line and '###' in line:
        break
    if line.startswith('|'):
        if 'Status' in line or '---' in line:
            continue
        cells = [c.strip() for c in line.split('|') if c.strip()]
        if len(cells) >= 2:
            line = f"• {cells[0]} {cells[1].replace('`', '')}"
        else:
            continue
    if not line.strip():
        if output and output[-1] == '':
            continue
    line = re.sub(r'\*\*([^*]+)\*\*', r'<b>\1</b>', line)
    line = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'<a href="\2">\1</a>', line)
    if line.startswith('- '):
        line = '• ' + line[2:]
    output.append(line)
print('\n'.join(output).strip())
