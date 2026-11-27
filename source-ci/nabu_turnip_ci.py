#!/usr/bin/env python3
"""Cross-build Turnip (Mesa freedreno Vulkan, darwin KMD) for iOS 17 against the A640 kernel ABI.

Runs only in macOS GitHub Actions. Pins the UniXNU revision that carries the recorded Mesa patch
series and the Mesa commit those patches name, applies the series in its recorded order, then runs
UniXNU's own scripts/build-turnip-darwin.py with --target ios and --abi-directory pointed at the
nabu A640 NativeAdrenoABI.h. A build only proves compilation and linking: no GPU is exercised.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

UNIXNU = 'https://github.com/UniXNU/UniXNU.git'
# The recorded 19-patch Turnip series (scripts/data/adreno-compiler-inputs.json) is at this revision;
# the kernel build's 245aca1a carries an older 9-patch series.
UNIXNU_COMMIT = 'cd2dd1bd0d79a441424f2bd014144bd719ba56f7'
MESA_COMMIT = '85fda3b36405bcaea8bffc64aa4f2651dc90770d'
MESA_TREE = 'b72ff1eb2138026ed6aba524770899faabf7d7c8'
# The AdrenoMetal revision UniXNU cd2dd1bd pins as drivers/AdrenoMetal: NativeTurnipSmoke.h and shaders/.
ADRENOMETAL = 'https://github.com/RigoLigoRLC/unixnu-adrenometal.git'
ADRENOMETAL_COMMIT = 'baad47ca22b181bf0ef0d08412d3ed1f96945e16'
# nabu patches applied after UniXNU's recorded-series identity check (paths relative to the device tree).
NABU_PATCHES = ('patches/mesa-turnip-a640-trace-guard.patch',)
# Opt-in donor-port patch (turnip-submit-range-dedup, markers stripped). Appended to the applied
# series only when --turnip-range-dedup is passed, so the default build produces the same library.
RANGE_DEDUP_PATCH = 'patches/turnip-nabu-submit-range-dedup.patch'
# Opt-in CS resource-range hash index + descriptor-set dedup patches. Appended only when
# --turnip-cs-dedup is passed, leaving default and --turnip-range-dedup builds unchanged.
CS_DEDUP_PATCHES = (
    'patches/turnip-nabu-cs-range-index.patch',
    'patches/turnip-nabu-descriptor-set-dedup.patch',
)
TURNIP_BUILDER_SHA256 = '16243c028683d3f7d1e654db7988d41d1651abe71b6525b127d27441912865ff'
PYTHON_PACKAGES = ('meson==1.6.1', 'mako==1.3.8', 'pyyaml==6.0.2', 'packaging==24.2')


def run(command, **kwargs):
    print('+ ' + ' '.join(map(str, command)), flush=True)
    return subprocess.run([str(c) for c in command], check=True, **kwargs)


def read(command, **kwargs):
    return subprocess.check_output([str(c) for c in command], text=True, **kwargs).strip()


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def bison(root, pins):
    """Bison 3.8.2 from the pinned tarball: the macOS system bison is 2.3, which Mesa refuses."""
    tools = root / '.cache/mesa-tools'
    if (tools / 'bin/bison').is_file():
        return
    item = pins['bison']
    archive = root / '.cache' / Path(item['url']).name
    run(['curl', '-fsSL', '--retry', '3', '-o', archive, item['url']])
    require(archive.stat().st_size == item['bytes'] and sha(archive) == item['sha256'], 'Bison tarball identity differs')
    work = root / '.cache/bison-src'
    work.mkdir(parents=True, exist_ok=True)
    run(['tar', '-xf', archive, '-C', work, '--strip-components', '1'])
    run(['./configure', '--prefix=' + str(tools), '--disable-nls'], cwd=work, stdout=subprocess.DEVNULL)
    run(['make', '-j6', 'install'], cwd=work, stdout=subprocess.DEVNULL)


def mesa(root, pins):
    source = root / '.cache/mesa-work'
    require(pins['mesa']['commit'] == MESA_COMMIT and pins['mesa']['tree'] == MESA_TREE, 'Pinned Mesa identity changed')
    run(['git', 'init', '-q', source])
    run(['git', '-C', source, 'remote', 'add', 'origin', pins['mesa']['mirror']])
    run(['git', '-C', source, 'fetch', '-q', '--depth', '1', '--filter=blob:none', 'origin', MESA_COMMIT])
    run(['git', '-C', source, 'sparse-checkout', 'set', '--cone', *pins['mesa']['sparse_directories']])
    run(['git', '-C', source, 'checkout', '-q', MESA_COMMIT])
    require(read(['git', '-C', source, 'rev-parse', 'HEAD^{tree}']) == MESA_TREE, 'Mesa tree differs')
    for patch in pins['patches']:
        path = root / patch
        # git apply rejects the new-file headers of turnip-darwin-perfetto-capture; patch -p1 accepts them.
        if subprocess.run(['git', '-C', source, 'apply', '--check', path], capture_output=True).returncode == 0:
            run(['git', '-C', source, 'apply', path])
        else:
            run(['patch', '-p1', '--dry-run', '-s', '-f', '-i', path], cwd=source)
            run(['patch', '-p1', '-s', '-f', '-i', path], cwd=source)
    # UniXNU's own guard: the recorded series must reconstruct the pinned source exactly.
    sys.path.insert(0, str(root / 'scripts'))
    from mesa_patch_identity import validate_recorded_patches
    validate_recorded_patches(root, source, pins)


def prepare_shader_cache_build(root, device):
    builder = root / 'scripts/build-turnip-darwin.py'
    require(sha(builder) == TURNIP_BUILDER_SHA256, 'Pinned Turnip builder differs before cache preparation')
    patch = device / 'patches/turnip-cache-build-cd2.patch'
    for path in (patch, device / 'patches/adrenometal-nabu-private-shader-cache.patch',
                 device / 'platform/NabuPrivateShaderCache.h'):
        require(path.is_file() and not path.is_symlink(), 'Missing or linked cache input: ' + str(path))
    run(['git', '-C', root, 'apply', '--check', patch])
    run(['git', '-C', root, 'apply', patch])
    return dict(enabled=True, upstream_builder_sha256=TURNIP_BUILDER_SHA256,
                builder_sha256=sha(builder), patch_sha256=sha(patch),
                identity='source-derived TU_BUILD_ID_OVERRIDE', runtime_qualified=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--device', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--plugin', action='store_true',
                        help='also build NativeAdrenoMetal.bundle (nabu_metal_plugin_ci.py) on the built Turnip')
    parser.add_argument('--fps-opt', action='store_true',
                        help='build the bounded scanout-source cache experiment on the four-patch plugin baseline')
    parser.add_argument('--wallpaper-fix', action='store_true',
                        help='add CoreImage library/stitching support to --fps-opt; compile qualification only')
    parser.add_argument('--worker-opt', action='store_true',
                        help='build the opt-in lowering worker on the deployed nine-patch wallpaper baseline')
    parser.add_argument('--turnip-render-mode', choices=('sysmem', 'gmem'),
                        help='matched render-mode comparison with pass counters; requires --worker-opt; keeps nocb')
    parser.add_argument('--turnip-range-dedup', action='store_true',
                        help='opt-in exact raw submit-range dedup patch (markers stripped); default build unchanged')
    parser.add_argument('--turnip-cs-dedup', action='store_true',
                        help='opt-in CS resource range hash index + descriptor-set dedup patches; default build unchanged')
    parser.add_argument('--async-fix', action='store_true',
                        help='qualify and build asynchronous Metal creation on the four-patch plugin baseline')
    parser.add_argument('--completion-fix', action='store_true',
                        help='build the command-buffer completion-wait decoupling on the four-patch plugin baseline')
    parser.add_argument('--completion-observe', action='store_true',
                        help='observe completion delivery on the four-patch baseline without changing waits')
    args = parser.parse_args()
    require(not args.fps_opt or args.plugin, '--fps-opt requires --plugin')
    require(not args.wallpaper_fix or (args.plugin and args.fps_opt), '--wallpaper-fix requires --plugin --fps-opt')
    require(not args.worker_opt or (args.plugin and args.fps_opt and args.wallpaper_fix),
            '--worker-opt requires --plugin --fps-opt --wallpaper-fix')
    require(args.turnip_render_mode is None or args.worker_opt,
            '--turnip-render-mode requires --worker-opt and its matched observation recipe')
    require(not args.async_fix or args.plugin, '--async-fix requires --plugin')
    require(not args.completion_fix or args.plugin, '--completion-fix requires --plugin')
    require(not args.completion_observe or args.plugin, '--completion-observe requires --plugin')
    require(sum((args.fps_opt, args.async_fix, args.completion_fix, args.completion_observe)) <= 1,
            'Keep the async creation, FPS and completion-wait experiments separate')
    # --turnip-range-dedup rewrites the Mesa resource-collection source before the
    # recorded-series identity check. It is orthogonal to the plugin-level
    # experiments above and may be combined with them by design (e.g. dedup +
    # completion-observe): the dedup transform is semantically equivalent, so the
    # orthogonality here is intentional rather than an unguarded gap. It stays
    # default-off and is qualified only to host semantic equivalence, not device
    # behaviour.
    require(sys.platform == 'darwin' and os.environ.get('GITHUB_ACTIONS') == 'true', 'Run only in macOS GitHub Actions')
    device, root, output = args.device.resolve(), args.work.resolve(), args.output.resolve()
    abi = device / 'gpu/upstream/Adreno6xx'
    require((abi / 'NativeAdrenoABI.h').is_file(), 'A640 ABI header missing')
    require(not root.exists() and not output.exists(), 'Use new work and output directories')
    run(['git', 'init', '-q', root])
    run(['git', '-C', root, 'remote', 'add', 'origin', UNIXNU])
    run(['git', '-C', root, 'fetch', '-q', '--depth', '1', 'origin', UNIXNU_COMMIT])
    run(['git', '-C', root, 'checkout', '-q', UNIXNU_COMMIT])
    pins_path = root / 'scripts/data/adreno-compiler-inputs.json'
    pins = json.loads(pins_path.read_text())
    require(len(pins['patches']) == 19, 'Unexpected Mesa patch series length')
    upstream_pins_sha256 = sha(pins_path)
    # build-turnip-darwin.py re-runs the recorded-series identity check, so the nabu patches join the
    # recorded series (after the upstream 19) instead of being applied outside it.
    applied_nabu_patches = (
        NABU_PATCHES
        + ((RANGE_DEDUP_PATCH,) if args.turnip_range_dedup else ())
        + (CS_DEDUP_PATCHES if args.turnip_cs_dedup else ())
    )
    for patch in applied_nabu_patches:
        recorded = 'patches/mesa/' + Path(patch).name
        require(not (root / recorded).exists(), 'nabu patch name collides with an upstream patch')
        shutil.copyfile(device / patch, root / recorded)
        pins['patches'].append(recorded)
    pins_path.write_text(json.dumps(pins, indent=2) + '\n')
    (root / '.cache').mkdir()
    run([sys.executable, '-m', 'venv', root / '.cache/mesa-venv'])
    run([root / '.cache/mesa-venv/bin/pip', 'install', '-q', *PYTHON_PACKAGES])
    bison(root, pins)
    mesa(root, pins)
    private_cache = args.fps_opt and not args.worker_opt
    disk_cache = prepare_shader_cache_build(root, device) if private_cache else dict(enabled=False)
    env = dict(os.environ, PATH=str(root / '.cache/mesa-tools/bin') + ':' + os.environ['PATH'])
    require(shutil.which('glslangValidator', path=env['PATH']) and shutil.which('ninja', path=env['PATH']),
            'glslang and ninja are required')
    result = subprocess.run([sys.executable, root / 'scripts/build-turnip-darwin.py', '--target', 'ios',
                             '--abi-directory', abi], cwd=root, env=env)
    output.mkdir(parents=True)
    if private_cache:
        cache_source = output / 'cache-source'
        cache_source.mkdir()
        for path in (root / 'scripts/build-turnip-darwin.py', device / 'platform/NabuPrivateShaderCache.h',
                     device / 'patches/turnip-cache-build-cd2.patch'):
            shutil.copyfile(path, cache_source / path.name)
        disk_cache['source_files'] = {path.name: sha(path) for path in cache_source.iterdir()}
    for log in ('mesa-tu-ios-configure.log', 'mesa-tu-ios-build.log'):
        if (root / '.cache' / log).is_file():
            shutil.copyfile(root / '.cache' / log, output / log)
    library = root / 'build/mesa-tu-ios/src/freedreno/vulkan/libvulkan_freedreno.dylib'
    report = dict(unixnu_commit=UNIXNU_COMMIT, mesa_commit=MESA_COMMIT, mesa_tree=MESA_TREE,
                  patches=pins['patches'], patch_sha256={p: sha(root / p) for p in pins['patches']},
                  nabu_patches={p: sha(device / p) for p in applied_nabu_patches},
                  upstream_pins_sha256=upstream_pins_sha256, recorded_pins_sha256=sha(pins_path),
                  disk_cache=disk_cache, worker_opt=args.worker_opt, turnip_render_mode=args.turnip_render_mode,
                  turnip_range_dedup=args.turnip_range_dedup,
                  turnip_cs_dedup=args.turnip_cs_dedup,
                  abi_header_sha256=sha(abi / 'NativeAdrenoABI.h'), build_returncode=result.returncode,
                  library_built=library.is_file(), gpu_exercised=False, runtime_qualified=False)
    if library.is_file():
        shutil.copyfile(library, output / library.name)
        report.update(library_sha256=sha(library), library_bytes=library.stat().st_size,
                      library_file=read(['file', library]))
        profile = root / 'build/mesa-tu-ios/builtin-build-profile.json'
        if profile.is_file():
            shutil.copyfile(profile, output / profile.name)
        # The Turnip-enabled owner probe: the same probe plus the Vulkan known-image stage, built against this
        # exact library, its Mesa headers and the pinned AdrenoMetal smoke test.
        smoke = root / '.cache/adrenometal'
        run(['git', 'init', '-q', smoke])
        run(['git', '-C', smoke, 'remote', 'add', 'origin', ADRENOMETAL])
        run(['git', '-C', smoke, 'fetch', '-q', '--depth', '1', 'origin', ADRENOMETAL_COMMIT])
        run(['git', '-C', smoke, 'checkout', '-q', ADRENOMETAL_COMMIT])
        if private_cache:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import nabu_metal_plugin_ci
            report['probe_private_cache'] = nabu_metal_plugin_ci.prepare_private_shader_cache(smoke, device)
            require((smoke / 'NabuPrivateShaderCache.h').read_bytes() ==
                    (cache_source / 'NabuPrivateShaderCache.h').read_bytes(), 'Probe cache helper changed after Turnip build')
            for name in ('NativeTurnipSmoke.h', 'NativeAdrenoMetalConfig.h'):
                shutil.copyfile(smoke / name, cache_source / name)
                disk_cache['source_files'][name] = sha(cache_source / name)
        probe = subprocess.run([sys.executable, device / 'scripts/build-nabu-gpu-userprobe.py',
                                '--output', output / 'userprobe', '--turnip-library', library,
                                '--turnip-headers', root / '.cache/mesa-work/include', '--adrenometal', smoke], env=env)
        report.update(adrenometal_commit=ADRENOMETAL_COMMIT, probe_returncode=probe.returncode)
        if probe.returncode:
            result = probe
        # The Metal plugin (UniXNU step 4) on the same Turnip; its failure keeps the Turnip and probe outputs.
        if args.plugin:
            sys.path.insert(0, str(Path(__file__).resolve().parent))
            import nabu_metal_plugin_ci
            try:
                plugin = nabu_metal_plugin_ci.build(root, device, output / 'plugin', env,
                                                   fps_opt=args.fps_opt, async_fix=args.async_fix,
                                                   completion_fix=args.completion_fix,
                                                   completion_observe=args.completion_observe,
                                                   wallpaper_fix=args.wallpaper_fix,
                                                   worker_opt=args.worker_opt,
                                                   turnip_render_mode=args.turnip_render_mode)
            except (subprocess.CalledProcessError, SystemExit, OSError, ValueError, KeyError) as error:
                plugin = {'plugin_returncode': 1, 'bundle_built': False, 'error': str(error)[-2000:],
                          'gpu_exercised': False, 'runtime_qualified': False}
            report['plugin'] = plugin
            if plugin['plugin_returncode'] or not plugin['bundle_built']:
                result = subprocess.CompletedProcess(args=[], returncode=plugin['plugin_returncode'] or 1)
    (output / 'turnip-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report.get(k) for k in ('build_returncode', 'library_built', 'library_bytes')}))
    if 'plugin' in report:
        print(json.dumps({k: report['plugin'].get(k) for k in ('plugin_returncode', 'bundle_built', 'cdhash')}))
    return result.returncode


if __name__ == '__main__':
    sys.exit(main())
