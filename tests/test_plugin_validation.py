"""Validation tests for plugin manifest, MCP configs, SVG logo, and repo hygiene."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import validate_plugin  # noqa: E402


def test_validate_plugin_passes_cleanly():
    res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "validate_plugin.py"), str(REPO_ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    assert res.returncode == 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
    assert "0 error(s), 0 warning(s)" in res.stdout


def test_plugin_json_strict_schema_fields():
    manifest = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "home-assistant"
    assert manifest["displayName"] == "Home Assistant"
    assert 120 <= len(manifest["description"]) <= 160
    assert len(manifest["suggestedPrompts"]) == 3
    assert manifest["logo"] == "assets/logo.svg"
    assert manifest["license"] == "MIT"
    assert "category" not in manifest
    assert "mcpServers" not in manifest


def test_scripts_are_executable():
    if os.name != "posix":
        return
    for rel in (
        "skills/home-assistant/scripts/ha_mcp.py",
        "scripts/ha_mcp_stdio.py",
        "scripts/validate_plugin.py",
    ):
        mode = (REPO_ROOT / rel).stat().st_mode
        assert mode & stat.S_IXUSR, f"{rel} should be executable (0755)"


def test_validator_rejects_unsafe_svg_and_traversal(tmp_path: Path):
    # DOCTYPE/ENTITY SVG rejected
    bad_svg = tmp_path / "bad.svg"
    bad_svg.write_text('<!DOCTYPE svg [<!ENTITY x "y">]><svg viewBox="0 0 128 128"></svg>', encoding="utf-8")
    v = validate_plugin.Validator(tmp_path)
    v.validate_svg(bad_svg)
    assert any("DOCTYPE" in e for e in v.errors)

    # External/protocol-relative href, style url(), and presentation attr stroke=url() rejected
    bad_svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0,0,128,128" width="128px" height="128px">'
        '<a href="//evil.example.com"><rect style="fill:url(https://evil.example.com/x)" stroke="url(https://evil.example.com/s)"/></a>'
        '<style>rect{}</style></svg>',
        encoding="utf-8",
    )
    v = validate_plugin.Validator(tmp_path)
    v.validate_svg(bad_svg)
    assert any("href" in e for e in v.errors)
    assert any("style" in e for e in v.errors)
    assert any("stroke" in e and "url(" in e for e in v.errors)

    # Non-finite viewBox and width/height rejected
    bad_svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 nan inf" width="inf" height="nan"></svg>',
        encoding="utf-8",
    )
    v = validate_plugin.Validator(tmp_path)
    v.validate_svg(bad_svg)
    assert any("viewBox must contain finite" in e for e in v.errors)
    assert any("width and height must be finite" in e for e in v.errors)

    # SKILL.md relative link escape rejected
    skill_dir = tmp_path / "skills" / "demo"
    skill_dir.mkdir(parents=True)
    (tmp_path / "outside.md").write_text("hi", encoding="utf-8")
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo\ndescription: Demo skill\n---\n[escape](../../outside.md)\n",
        encoding="utf-8",
    )
    v = validate_plugin.Validator(tmp_path)
    v.validate_skills()
    assert any("escapes skill directory" in e for e in v.errors)

    # Case-insensitive secret variable check & disallowed cert extensions
    bad_mcp = tmp_path / "mcp_config.json"
    bad_mcp.write_text(
        json.dumps({"mcpServers": {"s": {"url": "https://home.example.com/api/mcp", "variables": [{"name": "api_token", "title": "t", "description": "d"}]}}}),
        encoding="utf-8",
    )
    v = validate_plugin.Validator(tmp_path)
    v.validate_mcp_file(bad_mcp)
    assert any("secret: true" in e for e in v.errors)

    (tmp_path / "leak.crt").write_text("dummy", encoding="utf-8")
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    v = validate_plugin.Validator(tmp_path)
    v.validate_hygiene()
    assert any("leak.crt" in e for e in v.errors)


def test_parse_frontmatter_preserves_inner_quotes_and_bom():
    fm = validate_plugin.parse_frontmatter('\ufeff---\nname: test\ndescription: "He said \'hi\'"\n---\n')
    assert fm is not None
    assert fm["description"] == "He said 'hi'"


def test_no_non_example_urls_in_code_or_docs():
    allowed_hosts = {
        "antigravity.google",
        "github.com",
        "www.home-assistant.io",
        "home.example.com",
        "homeassistant.example.com",
        "homeassistant.local",
        "attacker.example.com",
        "evil.example.com",
        "localhost",
        "127.0.0.1",
        "www.w3.org",
    }
    url_re = re.compile(r"https?://[^\s\"'`<>)\]]+")
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".pytest_cache", ".venv", "venv")]
        for fname in filenames:
            if fname == ".gitignore" and Path(dirpath) == REPO_ROOT:
                continue
            fpath = Path(dirpath) / fname
            try:
                text = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for match in url_re.findall(text):
                cleaned = match.split("\\n")[0].rstrip(".,;:)")
                if "${" in cleaned:
                    continue
                host = urllib.parse.urlsplit(cleaned).hostname
                if not host:
                    continue
                for part in host.split("\\\\"):
                    host_l = part.lower().rstrip(".")
                    if not host_l:
                        continue
                    assert host_l in allowed_hosts, f"Unexpected host '{host_l}' in {fpath.relative_to(REPO_ROOT)} ({cleaned})"
