#!/usr/bin/env bash
set -euo pipefail

# 一键同步套件自身版本和锁文件，需要 Python 3.11 或更高版本。
if [[ $# -ne 1 ]]; then
  echo "用法：$0 <版本> | --print" >&2
  exit 1
fi

REPOSITORY_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
python3 - "$REPOSITORY_ROOT" "$1" <<'PYTHON'
"""校验全部版本文件后统一写入，保留依赖版本与文件格式。"""

import re
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1])
version = sys.argv[2]
pending: dict[str, tuple[str, str]] = {}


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
    workspace = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]
    if version == "--print":
        version = workspace["package"]["version"]
    match = re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?", version)
    if not match or len(version) > 128:
        raise ValueError("版本必须是 Docker 标签兼容的 SemVer，例如 0.1.0-alpha.3（不支持 + 构建元数据）")
    prerelease = match[4]
    if prerelease and any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in prerelease.split(".")):
        raise ValueError("预发布版本的纯数字标识不能有前导零")
    if sys.argv[2] == "--print":
        print(version)
        sys.exit(0)

    pattern = r'(^\[workspace\.package\][^\S\n]*\n(?:(?!\[)[^\n]*\n)*?version\s*=\s*")[^"]+("[^\n]*$)'
    update("Cargo.toml", pattern, lambda m: m[1] + version + m[2])

    # 逐个同步继承工作区版本的成员，避免修改第三方依赖。
    for member in workspace["members"]:
        for directory in sorted(root.glob(member)):
            path = directory / "Cargo.toml"
            if not path.is_file():
                continue
            package = tomllib.loads(path.read_text())["package"]
            if package["version"] != {"workspace": True}:
                raise ValueError(f"{path} 未继承工作区版本")
            name = re.escape(package["name"])
            pattern = rf'(^\[\[package\]\]\nname = "{name}"\nversion = ")[^"]+("$)'
            update("Cargo.lock", pattern, lambda m: m[1] + version + m[2])

    # 检查修改后的清单与锁文件语法，不触发依赖下载或升级。
    for path, (_, updated) in pending.items():
        if path.endswith((".toml", ".lock")):
            tomllib.loads(updated)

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
