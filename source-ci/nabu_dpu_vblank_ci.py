"""Wire and statically qualify the opt-in D3 hardware VBlank integration."""
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import shutil
import struct

from nabu_idle_ci import _image, require
from nabu_backlight_ci import archive_member, bl_calls, compile_gate, unique
from nabu_peripheral_qualification import APPLE_CC1_OPTIONS, constant, marker_pair, xnu_recipe

BASE = 'outputs/tree/build/armdt-platform/dpu-vblank/'
ARMCPU_REPORT = 'outputs/tree/build/armcpu/build-report.json'
DT_REPORT = 'outputs/tree/build/armdt-platform/build-report.json'
ARCHIVE = 'outputs/tree/build/armdt-platform/libArmDTPlatform.a'
SOURCES = (
    'platform/NabuDpuVBlank.h',
    'platform/NabuDpuVBlank.cpp',
    'scripts/nabu_dpu_vblank_source.py',
)
SPI_EXPORTS = (
    '_armcpu_spi_attach_deferred',
    '_armcpu_spi_mask',
    '_armcpu_spi_unmask',
    '_armcpu_spi_detach',
)
START = '_nabu_dpu_vblank_start'
IDENTITY = '_nabu_dpu_vblank_identity'
POLICY = '_nabu_dpu_vblank_build_policy'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def replace_once(text, before, after):
    if text.count(before) != 1:
        raise ValueError('DPU VBlank build anchor missing or ambiguous: ' + before)
    return text.replace(before, after, 1)


def wire_build(text):
    if 'scripts/nabu_dpu_vblank_source.py' in text:
        raise ValueError('DPU VBlank build already wired')
    anchor = ('if [ "${NABU_CAPTURE_LOG:-0}" = 1 ]; then\n'
              '  python3 scripts/nabu_capture_source.py --root "$ROOT" --device "$UNIXNU_DEVICE" --restore-data-progress\n'
              'fi\n')
    text = replace_once(text, anchor,
        'python3 scripts/nabu_dpu_vblank_source.py --root "$ROOT" --restore\n' + anchor)
    anchor = '  python3 scripts/nabu_capture_source.py --root "$ROOT" --device "$UNIXNU_DEVICE"\nfi\n'
    text = replace_once(text, anchor, anchor +
        'python3 scripts/nabu_dpu_vblank_source.py --root "$ROOT" --enable\n'
        'python3 scripts/nabu_capture_source.py --root "$ROOT" --device "$UNIXNU_DEVICE"\n')
    anchor = 'EXTRA_MAKE_ARGS=()\n'
    return replace_once(text, anchor, anchor +
        'rm -f "$ROOT/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/bsd_init.o"\n')


def enable_dpu_vblank(upstream, device):
    upstream, device = Path(upstream).resolve(), Path(device).resolve()
    kernel = upstream / 'scripts/unixnu/kernel.py'
    text = kernel.read_text(encoding='utf-8')
    kernel.write_text(replace_once(text, '    env = dict(os.environ)\n',
                                   "    env = dict(os.environ)\n    env['NABU_DPU_VBLANK'] = '1'\n"),
                      encoding='utf-8')
    build = upstream / 'scripts/build-xnu-4k-baseline.sh'
    build.write_text(wire_build(build.read_text(encoding='utf-8')), encoding='utf-8')
    shutil.copyfile(device / 'scripts/nabu_dpu_vblank_source.py',
                    upstream / 'scripts/nabu_dpu_vblank_source.py')
    return {
        'build_gate': 'NABU_DPU_VBLANK=1',
        'boot_arg': 'nabu-dpu-vblank=1',
        'interval_arg': 'nabu-dpu-vblank-ms=N (1000..60000, default 5000)',
        'default': 'off',
        'intid': 115,
        'runtime_qualified': False,
        'hardware_tested': False,
        'sources': {name: hashlib.sha256((device / name).read_bytes()).hexdigest()
                    for name in SOURCES},
    }


def recorded_path(path):
    require(isinstance(path, str), 'DPU VBlank record path is missing')
    value = path.replace('\\', '/')
    if value.startswith(BASE):
        suffix = value[len(BASE):]
    elif '/build/armdt-platform/dpu-vblank/' in value:
        suffix = value.split('/build/armdt-platform/dpu-vblank/', 1)[1]
    else:
        raise ValueError('DPU VBlank record path is outside its output directory')
    require(suffix and not PurePosixPath(suffix).is_absolute() and '..' not in PurePosixPath(suffix).parts,
            'DPU VBlank record path escapes its output directory')
    return BASE + suffix


def source_identity(data):
    digest = hashlib.sha256()
    for name in sorted(SOURCES):
        digest.update(name.encode('utf-8') + b'\0' + data[name].replace(b'\r\n', b'\n'))
    return digest.hexdigest()


def dpu_vblank_generator(data):
    path = Path(__file__).resolve().parents[1] / 'nabu-device/scripts/nabu_dpu_vblank_source.py'
    require(path.read_bytes().replace(b'\r\n', b'\n') == data['scripts/nabu_dpu_vblank_source.py'].replace(b'\r\n', b'\n'),
            'DPU VBlank startup generator differs from qualifier')
    spec = importlib.util.spec_from_file_location('nabu_dpu_vblank_source_qualify', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def qualify(read, candidate, intent):
    final = _image(candidate, 2)
    dt_report = json.loads(read(DT_REPORT))
    armcpu_report = json.loads(read(ARMCPU_REPORT))
    block = dt_report.get('dpu_vblank') or {}
    if intent is None:
        require(not block.get('enabled', False) and START not in final['names'] and IDENTITY not in final['names'],
                'DPU VBlank differs from the disabled build intent')
        return {'compiled': False, 'runtime_qualified': False}
    require(isinstance(intent, dict) and intent.get('runtime_qualified') is False and
            isinstance(intent.get('sources'), dict) and set(intent['sources']) == set(SOURCES),
            'DPU VBlank intent lacks exact source inventory')
    require(block.get('enabled') is True and block.get('default') == 'off' and
            block.get('build_gate') == 'NABU_DPU_VBLANK=1' and
            block.get('boot_arg') == 'nabu-dpu-vblank=1' and
            block.get('intid') == 115 and block.get('runtime_qualified') is False and
            block.get('hardware_tested') is False,
            'Missing explicit compiled DPU VBlank contract')
    cpu_id = armcpu_report.get('armcpu_identity') or {}
    require(cpu_id.get('spi_lifecycle_enabled') is True,
            'DPU VBlank requires ArmCpu deferred SPI lifecycle support')
    for sym in SPI_EXPORTS:
        unique(final, sym)
    data = {}
    for path in SOURCES:
        data[path] = read(BASE + 'source/' + path)
        raw_digest = sha(data[path])
        lf_digest = sha(data[path].replace(b'\r\n', b'\n'))
        require(raw_digest == intent['sources'][path], 'DPU VBlank staged source differs from intent: ' + path)
        item = block.get('sources', {}).get(path, {})
        require(item.get('sha256') == raw_digest and item.get('lf_sha256') == lf_digest and
                item.get('bytes') == len(data[path]), 'DPU VBlank source receipt mismatch: ' + path)
    identity = source_identity(data)
    require(block.get('source_identity') == identity, 'DPU VBlank source identity mismatch')
    obj_path = recorded_path(block.get('object'))
    require(PurePosixPath(obj_path).name == 'NabuDpuVBlank.o', 'DPU VBlank object filename mismatch')
    obj_bytes = read(obj_path)
    at, deployment = 32, []
    count = struct.unpack_from('<I', obj_bytes, 16)[0] if len(obj_bytes) >= 32 else 0
    for _ in range(count):
        require(at + 8 <= len(obj_bytes), 'DPU VBlank deployment command truncated')
        cmd, length = struct.unpack_from('<II', obj_bytes, at)
        require(length >= 8 and at + length <= len(obj_bytes), 'DPU VBlank deployment command bounds')
        if cmd == 0x32:
            require(length >= 24, 'DPU VBlank deployment command size')
            deployment.append(struct.unpack_from('<II', obj_bytes, at + 8))
        at += length
    require(deployment == [(2, 0x110000)], 'DPU VBlank object does not target iOS 17')
    require(sha(obj_bytes) == block.get('object_sha256'), 'DPU VBlank object hash mismatch')
    archive = read(ARCHIVE)
    member = archive_member(archive, 'NabuDpuVBlank.o')
    padding = (-len(obj_bytes)) % 8
    require(member == obj_bytes or (padding and member == obj_bytes + b'\n' * padding),
            'ArmDTPlatform archive differs from NabuDpuVBlank object')
    command = block.get('compile_command')
    require(isinstance(command, list) and command and all(isinstance(x, str) for x in command),
            'DPU VBlank compilation requires recorded argv')
    require('-mkernel' in command and '-mgeneral-regs-only' in command and
            not any(arg.startswith(('-Xpreprocessor', '-Xclang=')) for arg in command),
            'DPU VBlank command lacks kernel/no-SIMD flags or forwards preprocessing')
    forwarded = []
    for index, arg in enumerate(command):
        if arg == '-Xclang':
            require(index + 1 < len(command), 'DPU VBlank cc1 forwarding is truncated')
            forwarded.append(command[index + 1])
    require(not forwarded or forwarded == APPLE_CC1_OPTIONS,
            'DPU VBlank cc1 forwarding differs from pinned Apple compiler options')
    require(json.loads(read(recorded_path(block.get('compile_command_path')))) == command,
            'DPU VBlank command record differs from report')
    compile_gate(command, 'XNU_NABU_DPU_VBLANK', True)
    require([arg for arg in command if arg.startswith('-DNABU_DPU_VBLANK_SOURCE_ID=')] ==
            ['-DNABU_DPU_VBLANK_SOURCE_ID="' + identity + '"'], 'DPU VBlank source identity compile flag mismatch')
    require(sum(arg.replace('\\', '/').endswith('/source/platform/NabuDpuVBlank.cpp') for arg in command) == 1,
            'DPU VBlank command does not compile its staged source')
    require(command.count('-o') == 1 and command.index('-o') + 1 < len(command) and
            recorded_path(command[command.index('-o') + 1]) == obj_path,
            'DPU VBlank command output differs from bound object')
    require('-c' in command, 'DPU VBlank command is not compilation')
    obj = _image(obj_bytes, 1)
    marker_pair(obj, final, IDENTITY, ('NABUDPUVBLANK_SOURCE_SHA256=' + identity + '\0').encode())
    marker_pair(obj, final, POLICY, struct.pack('<4I', 1, 115, 0x0ae00000, 0x6c0b4))
    unique(obj, START)
    unique(final, START)
    module = dpu_vblank_generator(data)
    startup = read('outputs/tree/.cache/xnu-work/' + module.STARTUP_TARGET).decode()
    require(startup.count(module.STARTUP) == 1 and startup.count('NABU_DPU_VBLANK_START') == 2,
            'DPU VBlank startup hook missing or duplicated in bsd_init.c')
    restored = module.patch_startup(startup, restore=True)
    require('nabu_dpu_vblank_start' not in restored and 'NABU_DPU_VBLANK_START' not in restored,
            'DPU VBlank startup hook failed clean restoration')
    if 'NABU_CPUFREQ_START' not in startup:
        require(module.patch_startup(restored, enabled=True) == startup,
                'DPU VBlank BSD startup source is not the bound transform')
    source_report = json.loads(read('outputs/tree/build/nabu-dpu-vblank/source-report.json'))
    expected_before_cpufreq = startup
    if 'NABU_CPUFREQ_START_V1' in expected_before_cpufreq:
        cpufreq_start = expected_before_cpufreq.index('\t/* NABU_CPUFREQ_START_V1 */\n')
        cpufreq_end_tag = '\t/* NABU_CPUFREQ_START_END_V1 */\n'
        cpufreq_end = expected_before_cpufreq.index(cpufreq_end_tag, cpufreq_start) + len(cpufreq_end_tag)
        expected_before_cpufreq = expected_before_cpufreq[:cpufreq_start] + expected_before_cpufreq[cpufreq_end:]
    require(source_report.get('enabled') is True and source_report.get('runtime_qualified') is False and
            source_report.get('generator_sha256') == module.identity() and
            source_report.get('bsd_after_sha256') == sha(expected_before_cpufreq.encode()),
            'DPU VBlank source report mismatch')
    bsd = xnu_recipe(read, 'bsd/DEVELOPMENT/bsd_init.o', module.STARTUP_TARGET)
    require(bl_calls(bsd, '_bsd_init', START) and bl_calls(final, '_bsd_init', START),
            'BSD startup does not call DPU VBlank monitor')
    return {
        'compiled': True,
        'source_identity': identity,
        'intid': 115,
        'spi_lifecycle_enabled': True,
        'final_definition': hex(final['names'][START]),
        'candidate_sha256': sha(candidate),
        'runtime_qualified': False,
        'hardware_tested': False,
    }


def qualify_candidate(upstream, device, candidate, prepared):
    tree = Path(upstream) / 'out/nabu'
    return qualify(lambda name: (tree / name.removeprefix('outputs/')).read_bytes(),
                   Path(candidate).read_bytes(), prepared.get('dpu_vblank'))
