from pathlib import Path
import subprocess
p=Path('/var/lib/panels/netping/v2ray.py');old=p.read_text();needle='payload["extra"] = json.dumps(extra)';assert old.count(needle)==2
b=Path('/var/backups/netping-canary-20261110/v2ray.before-extra-encoding.py')
if not b.exists():b.write_text(old);b.chmod(0o600)
new=old.replace(needle,'payload["extra"] = json.dumps(extra, separators=(",", ":"))')
compile(new,str(p),'exec');p.write_text(new)
# The subscription builder is bind-mounted; restart only this panel to reload it.
r=subprocess.run(['docker','restart','--time','10','netping_marzban_1'],capture_output=True,text=True,timeout=45)
assert r.returncode==0,r.stderr
print('Patched both share-link exporters to compact XHTTP extra JSON; Netping restarted')
