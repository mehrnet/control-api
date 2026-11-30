"""Patch the pinned PasarGuard subscription entry point during image build."""
from __future__ import annotations

import sys
import re
from pathlib import Path


IMPORT = "from app.subscription.shared_o3 import cache_manifest_signature, install_shared_render_hook\n"
CACHE_LINE = "    cache_key = make_sub_config_key(user, config_format, as_base64, randomize_order)\n"
PROCESS_LINE = re.compile(r"^(?P<indent>[ \t]+)config = await process_inbounds_and_tags\(\n", re.MULTILINE)


def patch(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    if IMPORT in source:
        return
    cache_count = source.count(CACHE_LINE)
    if cache_count not in (0, 1) or len(PROCESS_LINE.findall(source)) != 1:
        raise SystemExit("unsupported PasarGuard subscription source; refusing partial patch")

    if cache_count:
        source = source.replace(
            CACHE_LINE,
            CACHE_LINE + "    cache_key = (*cache_key, cache_manifest_signature())\n",
            1,
        )
    source = PROCESS_LINE.sub(
        lambda match: match.group("indent") + "install_shared_render_hook(conf, user)\n" + match.group(0),
        source, count=1,
    )
    source = IMPORT + source
    path.write_text(source, encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_source.py /code/app/subscription/share.py")
    patch(Path(sys.argv[1]))
