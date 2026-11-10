from pathlib import Path
import subprocess
p=Path('/var/lib/panels/netping/v2ray.py');old=p.read_text()
helper='''
# Netping canary: explicit host-label profile applies equally to URI and JSON exports.
def _netping_debug_extra(remark, extra):
    import copy
    profiles = {
        "BASE": {},
        "PLOW": {"xPaddingBytes": "1-100"},
        "PWIDE": {"xPaddingBytes": "100-1000"},
        "U256K": {"scMaxEachPostBytes": 256000},
        "KA15": {"xmux": {"hKeepAlivePeriod": 15}},
        "MUX1": {"xmux": {"maxConcurrency": 1}},
        "MUX4": {"xmux": {"maxConcurrency": 4}},
        "REUSE32": {"xmux": {"hMaxRequestTimes": 32}},
    }
    import re
    match = re.search(r"\\[NP:([A-Z0-9]+)\\]", remark)
    if not match:
        return extra
    key = match.group(1)
    if key not in profiles:
        raise ValueError("Unknown Netping debug profile: " + key)
    value = {"scMaxEachPostBytes": 1000000, "scMinPostsIntervalMs": 30,
             "xPaddingBytes": "50-250", "noGRPCHeader": False,
             "uplinkHTTPMethod": "POST", "xmux": {"hKeepAlivePeriod": 25}}
    for name, setting in profiles[key].items():
        if name == "xmux":
            value["xmux"].update(setting)
        else:
            value[name] = setting
    return value

'''
assert '_netping_debug_extra' not in old
# Insert after imports, before first class, preserving future imports.
pos=old.index('\nclass ');new=old[:pos]+'\n'+helper+old[pos:]
needle='payload["extra"] = json.dumps(extra, separators=(",", ":"))';assert new.count(needle)==2
new=new.replace(needle,'payload["extra"] = json.dumps(_netping_debug_extra(remark, extra), separators=(",", ":"))')
needle='        self.add_config(remarks=remark, outbounds=outbounds)';assert new.count(needle)==1
new=new.replace(needle,'''        for outbound in outbounds:
            stream = outbound.get("streamSettings", {})
            if stream.get("network") in ("xhttp", "splithttp"):
                settings = stream.get("xhttpSettings", stream.get("splithttpSettings", {}))
                if "[NP:" in remark:
                    settings["extra"] = _netping_debug_extra(remark, settings.get("extra", {}))
'''+needle)
compile(new,str(p),'exec')
b=Path('/var/backups/netping-canary-20261110/v2ray.before-debug-profiles.py');b.write_text(old);b.chmod(0o600);p.write_text(new)
print('Profile support patched for URI and JSON exports')
