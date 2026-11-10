from pathlib import Path
import subprocess
p=Path('/etc/caddy/Caddyfile');old=p.read_text();anchor='panel.netping.tr, panel.1c3.ir {\n'
assert old.count(anchor)==1
new=old.replace(anchor,anchor+'\tredir /dashboard /dashboard/ 308\n')
backup=Path('/var/backups/netping-canary-20261110/Caddyfile.before-dashboard-redirect')
if not backup.exists():backup.write_text(old);backup.chmod(0o600)
p.write_text(new)
r=subprocess.run(['caddy','validate','--config',str(p)],capture_output=True,text=True)
if r.returncode:p.write_text(old);raise RuntimeError('Caddy validation failed')
subprocess.run(['systemctl','reload','caddy'],check=True)
print('Netping dashboard redirect fixed; Caddy reloaded')
