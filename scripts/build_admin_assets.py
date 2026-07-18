#!/usr/bin/env python3
"""Build content-hashed admin static assets into static/dist and rewrite HTML."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "static"
ADMIN = STATIC / "admin"
DIST = STATIC / "dist"

ASSETS = {
    "utils.js": STATIC / "js" / "utils.js",
    "api.js": STATIC / "js" / "api.js",
    "state.js": STATIC / "js" / "state.js",
    "auth.js": STATIC / "js" / "auth.js",
    "core.js": STATIC / "js" / "core.js",
    "admin-antd.css": STATIC / "css" / "admin-antd.css",
}


def _lf_bytes(data: bytes) -> bytes:
    """Canonicalize text assets so hashes are identical on every platform."""
    return data.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _asset_plan() -> tuple[dict[str, str], dict[Path, bytes]]:
    manifest: dict[str, str] = {}
    outputs: dict[Path, bytes] = {}
    for name, src in ASSETS.items():
        data = _lf_bytes(src.read_bytes())
        h = hashlib.sha1(data).hexdigest()[:10]
        out = DIST / (
            f"{name[:-3]}.{h}.js" if name.endswith(".js") else f"{name[:-4]}.{h}.css"
        )
        outputs[out] = data
        manifest[name] = f"/static/dist/{out.name}"
    return manifest, outputs


def _manifest_bytes(manifest: dict[str, str]) -> bytes:
    return (json.dumps(manifest, indent=2) + "\n").encode("utf-8")


def _render_html(data: bytes, manifest: dict[str, str]) -> bytes:
    html = _lf_bytes(data).decode("utf-8")
    html = re.sub(
        r'href="/static/css/admin-antd\.css[^"]*"',
        f'href="{manifest["admin-antd.css"]}"',
        html,
    )
    html = re.sub(
        r'href="/static/dist/admin-antd\.[^"]+\.css"',
        f'href="{manifest["admin-antd.css"]}"',
        html,
    )
    for logical, hashed in manifest.items():
        if not logical.endswith(".js"):
            continue
        base = logical[:-3]
        html = re.sub(
            rf'src="/static/js/{re.escape(logical)}[^"]*"',
            f'src="{hashed}"',
            html,
        )
        html = re.sub(
            rf'src="/static/dist/{re.escape(base)}\.[^"]+\.js"',
            f'src="{hashed}"',
            html,
        )
    return html.encode("utf-8")


def build() -> None:
    manifest, outputs = _asset_plan()
    DIST.mkdir(exist_ok=True)
    for name, target in manifest.items():
        out = ROOT / target.lstrip("/")
        out.write_bytes(outputs[out])
        print("built", name, "->", target)
    (DIST / "manifest.json").write_bytes(_manifest_bytes(manifest))

    for path in sorted(ADMIN.glob("*.html")):
        path.write_bytes(_render_html(path.read_bytes(), manifest))
        print("html", path.name)
    print("OK")


def check() -> bool:
    """Verify committed generated assets without mutating the worktree."""
    manifest, outputs = _asset_plan()
    errors: list[str] = []
    for out, expected in outputs.items():
        if not out.is_file():
            errors.append(f"missing {out.relative_to(ROOT)}")
        elif out.read_bytes() != expected:
            errors.append(f"content drift {out.relative_to(ROOT)}")

    manifest_path = DIST / "manifest.json"
    expected_manifest = _manifest_bytes(manifest)
    if not manifest_path.is_file():
        errors.append(f"missing {manifest_path.relative_to(ROOT)}")
    elif manifest_path.read_bytes() != expected_manifest:
        errors.append(f"content drift {manifest_path.relative_to(ROOT)}")

    for path in sorted(ADMIN.glob("*.html")):
        current = path.read_bytes()
        if current != _render_html(current, manifest):
            errors.append(f"asset references or line endings drifted in {path.relative_to(ROOT)}")

    if errors:
        print("Admin asset check failed:")
        for error in errors:
            print(" -", error)
        print("Run: python scripts/build_admin_assets.py")
        return False
    print("Admin assets are current and LF-stable")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify committed assets without modifying files",
    )
    args = parser.parse_args()
    if args.check:
        return 0 if check() else 1
    build()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
