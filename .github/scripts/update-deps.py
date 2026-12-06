#!/usr/bin/env python3
"""Update sing-box (with aligned sagernet pins) and direct Go dependencies."""

from __future__ import annotations

import json
import os
import subprocess
import sys

SINGBOX_MODULE = "github.com/sagernet/sing-box"
PINNED_SAGERNET_MODULES = {
    "github.com/sagernet/sing",
    "github.com/sagernet/sing-quic",
    "github.com/sagernet/sing-shadowsocks",
    "github.com/sagernet/sing-vmess",
}


def run(cmd: list[str], capture: bool = True) -> str:
    res = subprocess.run(cmd, check=True, text=True, capture_output=capture)
    return res.stdout if capture else ""


def parse_json_stream(text: str) -> list[dict]:
    dec = json.JSONDecoder()
    objs = []
    idx = 0
    length = len(text)
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, idx = dec.raw_decode(text, idx)
        objs.append(obj)
    return objs


def current_direct_requires() -> dict[str, str]:
    raw = run(["go", "mod", "edit", "-json"])
    data = json.loads(raw)
    return {
        req["Path"]: req["Version"]
        for req in data.get("Require", [])
        if not req.get("Indirect", False)
    }


def latest_stable_singbox() -> str:
    raw = run(["go", "list", "-m", "-versions", "-json", SINGBOX_MODULE])
    data = json.loads(raw)
    stable = [v for v in data.get("Versions", []) if "-" not in v]
    if not stable:
        raise RuntimeError(f"No stable versions found for {SINGBOX_MODULE}")
    return stable[-1]


def singbox_pinned_versions(version: str) -> dict[str, str]:
    dl_raw = run(["go", "mod", "download", "-json", f"{SINGBOX_MODULE}@{version}"])
    gomod_path = json.loads(dl_raw)["GoMod"]
    mod_raw = run(["go", "mod", "edit", "-json", gomod_path])
    mod_data = json.loads(mod_raw)
    return {
        req["Path"]: req["Version"]
        for req in mod_data.get("Require", [])
        if req["Path"] in PINNED_SAGERNET_MODULES
    }


def direct_updates(paths: list[str]) -> dict[str, str]:
    if not paths:
        return {}
    raw = run(["go", "list", "-m", "-u", "-json", *paths])
    updates: dict[str, str] = {}
    for obj in parse_json_stream(raw):
        upd = obj.get("Update")
        if upd and "-" not in upd.get("Version", ""):
            updates[obj["Path"]] = upd["Version"]
    return updates


def set_output(name: str, value: str) -> None:
    out_file = os.environ.get("GITHUB_OUTPUT")
    if not out_file:
        return
    with open(out_file, "a", encoding="utf-8") as fh:
        fh.write(f"{name}={value}\n")


def main() -> int:
    current = current_direct_requires()
    current_sb = current.get(SINGBOX_MODULE)
    if not current_sb:
        raise RuntimeError(f"{SINGBOX_MODULE} not found in direct requires")

    target_sb = latest_stable_singbox()
    targets: list[str] = []
    summary_parts: list[str] = []

    if target_sb != current_sb:
        targets.append(f"{SINGBOX_MODULE}@{target_sb}")
        summary_parts.append(f"sing-box {target_sb.lstrip('v')}")

    pins = singbox_pinned_versions(target_sb)
    for mod, ver in sorted(pins.items()):
        if mod in current and current[mod] != ver:
            targets.append(f"{mod}@{ver}")

    other_direct = [
        mod
        for mod in current
        if mod != SINGBOX_MODULE and mod not in PINNED_SAGERNET_MODULES
    ]
    for mod, ver in sorted(direct_updates(other_direct).items()):
        targets.append(f"{mod}@{ver}")
        short_name = mod.rsplit("/", 1)[-1]
        summary_parts.append(f"{short_name} {ver.lstrip('v')}")

    if targets:
        print("Updating modules:", ", ".join(targets))
        run(["go", "get", *targets], capture=False)
        run(["go", "mod", "tidy"], capture=False)
    else:
        print("All tracked dependencies are already up to date.")

    diff = subprocess.run(["git", "diff", "--quiet", "go.mod", "go.sum"])
    changed = diff.returncode != 0

    if not summary_parts:
        summary_parts.append("go.mod/go.sum tidy")
    commit_msg = "chore(deps): update " + ", ".join(summary_parts)

    print(f"changed={str(changed).lower()}")
    print(f"commit_msg={commit_msg}")
    set_output("changed", str(changed).lower())
    set_output("commit_msg", commit_msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
