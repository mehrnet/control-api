from pathlib import Path
import subprocess
p=Path('/var/lib/panels/netping/v2ray.py');old=p.read_text()
needle='match = re.search(r"\\[NP:([A-Z0-9]+)\\]", remark)';assert needle in old
new=old.replace(needle,'match = re.search(r"(?:\\[NP:|\\|\\s*)(BASE|PLOW|PWIDE|U256K|KA15|MUX1|MUX4|REUSE32)(?:\\]|$)", remark)')
new=new.replace('if "[NP:" in remark:', 'if "[NP:" in remark or remark.rsplit("|", 1)[-1].strip() in ("BASE", "PLOW", "PWIDE", "U256K", "KA15", "MUX1", "MUX4", "REUSE32"):')
compile(new,str(p),'exec');b=Path('/var/backups/netping-canary-20261110/v2ray.before-simple-labels.py');b.write_text(old);b.chmod(0o600);p.write_text(new)
subprocess.run(['docker','restart','--timeout','10','netping_marzban_1'],check=True,timeout=45,stdout=subprocess.DEVNULL)
print('Exporter supports short profile code names')
