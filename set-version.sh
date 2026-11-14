#!/usr/bin/env bash
set -euo pipefail

# 一键同步套件自身版本、锁文件和镜像发布默认值，需要 Python 3.11 或更高版本。
if [[ $# -ne 1 ]]; then
  echo "用法：$0 <版本>，例如：$0 0.1.0-alpha.3" >&2
  exit 1
fi

REPOSITORY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
python3 - "$REPOSITORY_ROOT" "$1" <<'PYTHON'
"""校验全部版本文件后统一写入，保留依赖版本与文件格式。"""

import json
from pathlib import Path
import re
import sys
import tomllib

root = Path(sys.argv[1])
version = sys.argv[2]
manifests = [('crates/protocol-simulation/Cargo.toml', 'package'), ('crates/protocol-simulation-engine/Cargo.toml', 'package'), ('crates/protocol-simulation-common/Cargo.toml', 'package')]
workflows = ['.github/workflows/publish-image.yml', '.github/workflows/publish-engine-image.yml']


def replace_once(text, pattern, replacement, label):
    """只替换唯一目标，文件结构发生变化时中止。"""
    updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"{label}：预期 1 个版本字段，实际找到 {count} 个")
    return updated


def update(path, pattern, replacement):
    """暂存更新结果，所有文件检查完成前不写入。"""
    original = pending[path][0] if path in pending else (root / path).read_text()
    current = pending[path][1] if path in pending else original
    pending[path] = (original, replace_once(current, pattern, replacement, path))


try:
    match = re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?", version)
    if not match or len(version) > 128:
        raise ValueError("版本必须是 Docker 标签兼容的 SemVer，例如 0.1.0-alpha.3（不支持 + 构建元数据）")
    prerelease = match[4]
    if prerelease and any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in prerelease.split(".")):
        raise ValueError("预发布版本的纯数字标识不能有前导零")
    python_version = version
    if manifests[0][1] == "project" and prerelease:
        python_prerelease = re.fullmatch(r"(alpha|beta|rc|dev)\.(0|[1-9][0-9]*)", prerelease)
        if not python_prerelease:
            raise ValueError("Python 套件预发布版本须使用 alpha.N、beta.N、rc.N 或 dev.N")
        suffix = {"alpha": "a", "beta": "b", "rc": "rc", "dev": ".dev"}[python_prerelease[1]]
        python_version = version.split("-", 1)[0] + suffix + python_prerelease[2]

    pending = {}
    for path, section in manifests:
        manifest = tomllib.loads((root / path).read_text())
        name = manifest[section]["name"]
        manifest[section]["version"]
        pattern = rf'(^\[{section}\][^\S\n]*\n(?:(?!\[)[^\n]*\n)*?version\s*=\s*")[^"]+("[^\n]*$)'
        update(path, pattern, lambda m: m[1] + version + m[2])
        lock = "backend/uv.lock" if section == "project" else "Cargo.lock"
        lock_version = python_version if section == "project" else version
        pattern = rf'(^\[\[package\]\]\nname = "{re.escape(name)}"\nversion = ")[^"]+("$)'
        update(lock, pattern, lambda m: m[1] + lock_version + m[2])

    package = json.loads((root / "frontend/package.json").read_text())
    package["version"]
    update("frontend/package.json", r'^(  "version": ")[^"]+(",?)$', lambda m: m[1] + version + m[2])
    for workflow in workflows:
        update(workflow, r'^(        default: )[^\n]+$', lambda m: m[1] + version)

    # 检查修改后的清单与锁文件语法，不触发依赖下载或升级。
    for path, (_, updated) in pending.items():
        if path.endswith((".toml", ".lock")):
            tomllib.loads(updated)
        elif path.endswith(".json"):
            json.loads(updated)

    written = []
    try:
        for path, (original, updated) in pending.items():
            if original != updated:
                written.append(path)
                (root / path).write_text(updated)
    except OSError:
        for path in written:
            (root / path).write_text(pending[path][0])
        raise
    print(f"套件版本已同步为 {version}，更新 {len(written)} 个文件。")
    for path in written:
        print(f"  {path}")
except (OSError, ValueError, KeyError) as error:
    sys.exit(f"更新版本失败：{error}")
PYTHON
