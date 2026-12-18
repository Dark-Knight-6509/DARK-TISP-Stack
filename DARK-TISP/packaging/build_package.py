#!/usr/bin/env python3
"""Build the standalone DARK-TISP release package (folder + zip).

The package contains the tool, its launchers/installers, requirements, a README
and only the runtime files the tool deploys (compose stack, config templates,
analysis scripts, dashboards, governance documents for the policy gate).
Generated secrets, virtual environments, caches, reports and project
documentation are excluded.

    python DARK-TISP/packaging/build_package.py [--out D:\\CLAUDE\\DARK-TISP-release]
"""
from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent
ROOT = TOOL.parent
sys.path.insert(0, str(TOOL))
from darktisp import __version__  # noqa: E402

NAME = f"DARK-TISP-v{__version__}"

FILES = [
    "install.ps1", "install.cmd", "install.sh",
    "dark-tisp.ps1", "dark-tisp.cmd", "dark-tisp.sh",
    "bin/dark-tisp.cmd", ".gitignore",
    "01-Architecture/docker-compose.yml",
    "01-Architecture/.env.example",
    "02-Governance/Data-Sharing-Agreement-Template.md",
    "02-Governance/TLP-and-Trust-Model-Policy.md",
    "02-Governance/RBAC-Role-Matrix.md",
    "03-Configuration-Guides/nginx/nginx.conf",
    "03-Configuration-Guides/nginx/snippets/ssl-params.conf",
    "03-Configuration-Guides/mariadb/tisp.cnf",
    "03-Configuration-Guides/keycloak/realm-tisp.json",
    "03-Configuration-Guides/thehive/application.conf",
    "03-Configuration-Guides/cortex/application.conf",
    "03-Configuration-Guides/logstash/logstash.yml",
    "03-Configuration-Guides/logstash/pipeline/tisp.conf",
    "03-Configuration-Guides/anonymize_iocs.py",
    "04-Automated-Analysis/ioc_correlation.py",
    "04-Automated-Analysis/pattern_detection.py",
    "05-Integrations/export_suricata_rules.py",
    "06-Dashboards/filebeat.yml",
    "06-Dashboards/kibana-tisp-dashboards.ndjson",
]
TOOL_EXCLUDE_DIRS = {".venv", ".venv-posix", ".cache", "__pycache__", "packaging", "report"}
EXECUTABLE = {".sh"}


def tool_files() -> list[Path]:
    out = []
    for p in TOOL.rglob("*"):
        rel = p.relative_to(TOOL)
        if p.is_file() and not (set(rel.parts) & TOOL_EXCLUDE_DIRS) \
                and not rel.parts[0].startswith("darktisp-test-") and p.suffix not in (".pyc", ".tmp"):
            out.append(p)
    return sorted(out)


def build(out_dir: Path) -> tuple[Path, Path, int]:
    stage = out_dir / NAME
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)

    copied: list[Path] = []
    for rel in FILES:
        src = ROOT / rel
        if not src.exists():
            raise FileNotFoundError(f"required package file missing: {rel}")
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied.append(dst)
    for src in tool_files():
        dst = stage / "DARK-TISP" / src.relative_to(TOOL)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied.append(dst)

    shutil.copy2(HERE / "PACKAGE-README.md", stage / "README.md")
    shutil.copy2(TOOL / "requirements.txt", stage / "requirements.txt")
    copied += [stage / "README.md", stage / "requirements.txt"]

    # Never ship secrets or generated runtime material.
    forbidden = [p for p in stage.rglob("*") if p.name == ".env" or "runtime" in p.relative_to(stage).parts
                 or "credentials" in p.name or p.suffix in (".key",)]
    if forbidden:
        raise RuntimeError(f"secret material found in package: {forbidden}")

    zip_path = out_dir / f"{NAME}.zip"
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in sorted(p for p in stage.rglob("*") if p.is_file()):
            arc = f"{NAME}/{path.relative_to(stage).as_posix()}"
            info = zipfile.ZipInfo.from_file(path, arc)
            info.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if path.suffix in EXECUTABLE else 0o644
            info.external_attr = (mode | 0o100000) << 16
            zf.writestr(info, path.read_bytes())
    return stage, zip_path, len(copied)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the DARK-TISP release package")
    parser.add_argument("--out", default=str(ROOT.parent / "DARK-TISP-release"), help="output directory")
    args = parser.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    stage, zip_path, count = build(out_dir)
    print(f"package folder : {stage}")
    print(f"package zip    : {zip_path} ({zip_path.stat().st_size / 1024:.0f} KB, {count} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
