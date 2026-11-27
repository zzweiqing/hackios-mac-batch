"""Bind opt-in nabu DPU hardware VBlank initialization into BSD startup."""
import argparse
import hashlib
import json
from pathlib import Path

STARTUP_TARGET = 'bsd/kern/bsd_init.c'
STARTUP_ANCHOR = '\tbsd_autoconf();\n'
STARTUP_MARKER = '\t/* NABU_DPU_VBLANK_START_V1 */\n'
STARTUP = STARTUP_MARKER + '''\t{
\t\textern void nabu_dpu_vblank_start(void);
\t\tnabu_dpu_vblank_start();
\t}
\t/* NABU_DPU_VBLANK_START_END_V1 */
'''
MACRO = 'XNU_NABU_DPU_VBLANK'
CONTRACT = {
    'version': 1,
    'macro': MACRO,
    'default': 'off',
    'boot_arg': 'nabu-dpu-vblank=1',
    'symbol': '_nabu_dpu_vblank_start',
    'intid': 115,
    'runtime_qualified': False,
}


def identity():
    return hashlib.sha256(Path(__file__).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def patch_startup(text, *, enabled=True, restore=False):
    if type(enabled) is not bool or type(restore) is not bool:
        raise ValueError('DPU VBlank flags must be boolean')
    if 'NABU_DPU_VBLANK_START' in text:
        if text.count(STARTUP) != 1 or text.count('NABU_DPU_VBLANK_START') != 2:
            raise ValueError('DPU VBlank startup patch changed')
        text = text.replace(STARTUP, '', 1)
    if text.count(STARTUP_ANCHOR) != 1 or 'nabu_dpu_vblank_start' in text:
        raise ValueError('Pinned BSD startup anchor changed')
    if restore or not enabled:
        return text
    return text.replace(STARTUP_ANCHOR, STARTUP_ANCHOR + STARTUP, 1)


def apply(root, *, enabled=False, restore=False):
    root = Path(root)
    startup = root / '.cache/xnu-work' / STARTUP_TARGET
    bsd_before = startup.read_text(encoding='utf-8')
    bsd_after = patch_startup(bsd_before, enabled=enabled, restore=restore)
    if bsd_before != bsd_after:
        startup.write_text(bsd_after, encoding='utf-8')
    metadata = {
        'enabled': enabled and not restore,
        'contract': CONTRACT,
        'generator_sha256': identity(),
        'bsd_before_sha256': hashlib.sha256(bsd_before.encode()).hexdigest(),
        'bsd_after_sha256': hashlib.sha256(bsd_after.encode()).hexdigest(),
        'runtime_qualified': False,
        'hardware_tested': False,
    }
    if not restore:
        out = root / 'build/nabu-dpu-vblank'
        out.mkdir(parents=True, exist_ok=True)
        (out / 'source-report.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    return metadata


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True)
    group = p.add_mutually_exclusive_group()
    group.add_argument('--enable', action='store_true')
    group.add_argument('--restore', action='store_true')
    a = p.parse_args()
    print(json.dumps(apply(a.root, enabled=a.enable, restore=a.restore)))
