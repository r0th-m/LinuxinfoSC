#!/usr/bin/env python3
"""Cross-platform release packager for LinuxInfoSC.

Usage (run from LinuxInfoSC/ repo root or anywhere with --repo):
  python scripts/build-release.py                     # runs cargo build --release musl first
  python scripts/build-release.py --skip-build        # uses existing musl release binary
  python scripts/build-release.py --binary /path/to/linuxinfosc

Outputs:
  dist/LinuxInfoSC_<version>_linux_<arch>/...
  dist/LinuxInfoSC_<version>_linux_<arch>.tar.gz   (recommended for Linux targets; preserves +x)
  dist/LinuxInfoSC_<version>_linux_<arch>.zip      (for Windows operators to unpack & copy to USB)
  dist/SHA256SUMS.txt                             (SHA-256 of the archives)
"""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib
import zipfile


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def toml_value(cargo_path: Path, section: str, key: str) -> str:
    data = tomllib.loads(cargo_path.read_text(encoding='utf-8'))
    cur = data
    for part in section.split('.'):
        cur = cur.get(part, {})
    val = cur.get(key, '0.1.0')
    if val == {'workspace': True} or val is True:
        return tomllib.loads(cargo_path.parent.parent.parent.joinpath('Cargo.toml').read_text(encoding='utf-8'))['workspace']['package']['version']
    return str(val)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument('--target', default='x86_64-unknown-linux-musl')
    ap.add_argument('--arch-label', default=None)
    ap.add_argument('--version', default=None)
    ap.add_argument('--skip-build', action='store_true')
    ap.add_argument('--binary', default=None)
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    version = args.version or toml_value(repo / 'crates/linuxinfosc-cli/Cargo.toml', 'package', 'version')
    arch_label = args.arch_label or ('x86_64' if 'x86_64' in args.target else args.target)

    if args.binary:
        bin_src = Path(args.binary).resolve()
    else:
        bin_src = repo / 'target' / args.target / 'release' / 'linuxinfosc'
        if not args.skip_build:
            subprocess.run(
                ['cargo', 'build', '--release', '--target', args.target, '-p', 'linuxinfosc-cli'],
                cwd=repo, check=True,
            )
    if not bin_src.is_file():
        print(f'ERROR: binary not found: {bin_src}', file=sys.stderr)
        return 2

    # Validate ELF static properties on raw bytes (no external tool required)
    elf = bin_src.read_bytes()
    if elf[:4] != b'\x7fELF' or elf[4] != 2:
        print('ERROR: binary is not a 64-bit ELF file', file=sys.stderr)
        return 2
    import struct
    phoff = struct.unpack_from('<Q', elf, 32)[0]
    phentsize, phnum = struct.unpack_from('<HH', elf, 54)
    ptypes = [struct.unpack_from('<I', elf, phoff + i * phentsize)[0] for i in range(phnum)]
    if 3 in ptypes:  # PT_INTERP
        print('ERROR: binary has PT_INTERP (dynamic loader) — not a pure static binary!', file=sys.stderr)
        return 3

    rustc_ver = 'unknown'
    try:
        rustc_ver = subprocess.run(['rustc', '--version'], capture_output=True, text=True, check=False).stdout.strip() or 'unknown'
    except Exception:
        pass

    dist = repo / 'dist'
    stage_name = f'LinuxInfoSC_{version}_linux_{arch_label}'
    stage = dist / stage_name
    if stage.exists():
        shutil.rmtree(stage)
    (stage / 'LICENSES').mkdir(parents=True)

    payload_files = [
        ('README.md', 0o644), ('USAGE.md', 0o644), ('LICENSE', 0o644),
    ]
    shutil.copy2(bin_src, stage / 'linuxinfosc')
    for f in ['LinuxInfoSC.sh', 'LinuxInfoSC-Legacy.sh']:
        data = (repo / 'scripts' / f).read_bytes()
        if b'\r' in data:
            print(f'ERROR: script {f} contains CR bytes (must be pure LF)', file=sys.stderr)
            return 4
        (stage / f).write_bytes(data)
    for rel, _ in payload_files:
        shutil.copy2(repo / rel, stage / rel)
    shutil.copy2(repo / 'LICENSES/NOTICE.md', stage / 'LICENSES/NOTICE.md')

    # Permissions on staged files (meaningful on POSIX hosts; also set in tar/zip entries explicitly)
    modes = {
        'linuxinfosc': 0o755,
        'LinuxInfoSC.sh': 0o755,
        'LinuxInfoSC-Legacy.sh': 0o755,
        'README.md': 0o644,
        'USAGE.md': 0o644,
        'LICENSE': 0o644,
        'LICENSES/NOTICE.md': 0o644,
    }
    for rel, m in modes.items():
        os.chmod(stage / rel, m)

    built_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    info_files = []
    for rel in sorted(modes.keys()):
        p = stage / rel
        info_files.append({'path': rel, 'sha256': sha256_file(p), 'size_bytes': p.stat().st_size})
    build_info = {
        'schema_version': '1.0',
        'product': 'LinuxInfoSC',
        'version': version,
        'arch': arch_label,
        'target_triple': args.target,
        'linkage': 'static musl PIE (no PT_INTERP, no DT_NEEDED shared libraries)',
        'built_at': built_at,
        'rustc': rustc_ver,
        'pure_collection': True,
        'external_exec_in_collect': False,
        'files': info_files,
    }
    (stage / 'build-info.json').write_text(json.dumps(build_info, ensure_ascii=False, indent=2) + '\n', encoding='utf-8', newline='\n')

    # Package-internal SHA256SUMS.txt (covers all staged files except itself)
    sums_lines = []
    all_files_sorted = sorted(modes.keys() | {'build-info.json'})
    for rel in all_files_sorted:
        sums_lines.append(f'{sha256_file(stage / rel)}  {rel}')
    (stage / 'SHA256SUMS.txt').write_text('\n'.join(sums_lines) + '\n', encoding='utf-8', newline='\n')

    tar_path = dist / f'{stage_name}.tar.gz'
    zip_path = dist / f'{stage_name}.zip'
    if tar_path.exists():
        tar_path.unlink()
    if zip_path.exists():
        zip_path.unlink()

    all_rel_in_stage = sorted(modes.keys() | {'build-info.json', 'SHA256SUMS.txt'})

    # tar.gz with deterministic ownership and explicit executable modes
    with tarfile.open(tar_path, 'w:gz', format=tarfile.PAX_FORMAT) as tf:
        # include top directory entry
        dinfo = tarfile.TarInfo(stage_name)
        dinfo.type = tarfile.DIRTYPE
        dinfo.mode = 0o755
        tf.addfile(dinfo)
        for rel in all_rel_in_stage:
            full = stage / rel
            ti = tarfile.TarInfo(f'{stage_name}/{rel}')
            ti.size = full.stat().st_size
            ti.mode = modes.get(rel, 0o644)
            ti.uid = 0
            ti.gid = 0
            ti.uname = ''
            ti.gname = ''
            with open(full, 'rb') as f:
                tf.addfile(ti, f)

    # zip with unix mode bits in external_attr
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel in all_rel_in_stage:
            full = stage / rel
            zi = zipfile.ZipInfo(f'{stage_name}/{rel}')
            m = modes.get(rel, 0o644)
            zi.external_attr = ((0o100000 | m) << 16)
            zi.create_system = 3
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, full.read_bytes())

    # Post-pack verification of tar & zip contents against stage bytes
    with tarfile.open(tar_path, 'r:gz') as tf:
        for rel in all_rel_in_stage:
            member = tf.getmember(f'{stage_name}/{rel}')
            data = tf.extractfile(member).read()
            assert data == (stage / rel).read_bytes(), f'tar mismatch for {rel}'
            if member.mode & 0o111 == 0 and rel in ('linuxinfosc', 'LinuxInfoSC.sh', 'LinuxInfoSC-Legacy.sh'):
                raise AssertionError(f'executable bit missing in tar for {rel}')

    with zipfile.ZipFile(zip_path, 'r') as zf:
        assert zf.testzip() is None
        for rel in all_rel_in_stage:
            assert zf.read(f'{stage_name}/{rel}') == (stage / rel).read_bytes()

    outer_sums = dist / 'SHA256SUMS.txt'
    outer_sums.write_text(
        f'{sha256_file(tar_path)}  {tar_path.name}\n{sha256_file(zip_path)}  {zip_path.name}\n',
        encoding='utf-8', newline='\n',
    )

    print(json.dumps({
        'stage_dir': str(stage),
        'tar_gz': str(tar_path),
        'tar_gz_sha256': sha256_file(tar_path),
        'zip': str(zip_path),
        'zip_sha256': sha256_file(zip_path),
        'elf_no_pt_interp': True,
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    sys.exit(main())
