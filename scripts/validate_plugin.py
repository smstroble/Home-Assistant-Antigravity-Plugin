#!/usr/bin/env python3
"""Offline validator for Antigravity plugin structure, manifests, SVGs, and hygiene."""

from __future__ import annotations

import json
import math
import os
import re
import stat
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from pathlib import Path

KEBAB_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
VAR_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")
RUNTIME_VARS = {"PLUGIN_ROOT", "PLUGIN_DATA"}
ALLOWED_PLUGIN_KEYS = {
    "$schema",
    "name",
    "displayName",
    "display_name",
    "description",
    "version",
    "disabled",
    "logo",
    "suggestedPrompts",
    "suggested_prompts",
    "skills",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
}
ALLOWED_AUTHOR_KEYS = {"name", "email", "url"}
ALLOWED_TRIGGERS = {"always_on", "model_decision", "glob", "manual"}
ALLOWED_SKILL_KEYS = {"name", "description", "disable-model-invocation", "license", "compatibility"}
REL_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]+)?\)")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
SVG_DISALLOWED_TAGS = {
    "script",
    "foreignobject",
    "image",
    "style",
    "feimage",
    "animate",
    "set",
    "iframe",
    "embed",
    "object",
}
SVG_CTRL_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]+")
CSS_URL_RE = re.compile(r"url\(\s*['\"]?([^)'\"]*)", re.IGNORECASE)
DISALLOWED_ARTIFACT_EXTS = (".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".keystore")
SECRET_NAME_TOKENS = ("TOKEN", "KEY", "SECRET", "PASSWORD")


def parse_frontmatter(text: str) -> dict[str, str] | None:
    text = text.lstrip("\ufeff")
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return None
    normalized = text.replace("\r\n", "\n")
    end = normalized.find("\n---\n", 4)
    if end == -1:
        end = normalized.find("\n---", 4)
        if end == -1 or end + 4 != len(normalized.rstrip()):
            return None
    out: dict[str, str] = {}
    key: str | None = None
    for line in normalized[4:end].splitlines():
        if not line.strip():
            continue
        if line[0] not in (" ", "\t") and ":" in line:
            k, _, val = line.partition(":")
            key = k.strip()
            val = val.strip()
            if val in (">-", ">", "|", "|-"):
                out[key] = ""
            else:
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                    val = val[1:-1]
                out[key] = val
        elif key is not None:
            out[key] = (out[key] + " " + line.strip()).strip()
    return out


class Validator:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def _safe_read_text(self, path: Path) -> str | None:
        try:
            return path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            self.err(f"Failed to read {path.relative_to(self.root)}: {exc}")
            return None

    def validate_https_url(self, label: str, url: object) -> None:
        if not isinstance(url, str):
            self.err(f"{label} must be an https:// URL string (got {type(url).__name__})")
            return
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.netloc:
            self.err(f"{label} must be an https:// URL (got '{url}')")

    def validate_svg(self, svg_path: Path) -> None:
        raw = self._safe_read_text(svg_path)
        if raw is None:
            return
        if not raw.strip():
            self.err(f"logo file {svg_path.relative_to(self.root)} is empty")
            return
        lower_raw = raw.lower()
        if "<!doctype" in lower_raw or "<!entity" in lower_raw:
            self.err("logo SVG must not contain DOCTYPE or ENTITY declarations")
            return
        try:
            tree = ET.fromstring(raw)
        except ET.ParseError as exc:
            self.err(f"logo SVG failed to parse: {exc}")
            return
        tag = tree.tag.split("}")[-1]
        if tag != "svg":
            self.err(f"logo root element must be <svg>, got <{tag}>")
            return

        vb = [part for part in re.split(r"[\s,]+", tree.attrib.get("viewBox", "").strip()) if part]
        if len(vb) == 4:
            try:
                vx, vy, w, h = (float(x) for x in vb)
                if not all(math.isfinite(val) for val in (vx, vy, w, h)):
                    self.err(f"logo viewBox must contain finite numbers (got '{tree.attrib.get('viewBox')}')")
                elif w <= 0 or h <= 0 or abs(w - h) > 1e-6:
                    self.err(
                        f"logo viewBox must be a positive 1:1 square (got '{tree.attrib.get('viewBox')}')"
                    )
            except ValueError:
                self.err(f"logo viewBox contains non-numeric values: '{tree.attrib.get('viewBox')}'")
        else:
            self.err("logo SVG must specify a 4-value square viewBox")

        width_attr = tree.attrib.get("width", "").strip().removesuffix("px")
        height_attr = tree.attrib.get("height", "").strip().removesuffix("px")
        if width_attr and height_attr:
            try:
                wf, hf = float(width_attr), float(height_attr)
                if not (math.isfinite(wf) and math.isfinite(hf)):
                    self.err("logo width and height must be finite numbers")
                else:
                    if wf < 128 or hf < 128:
                        self.warn("logo width/height should be at least 128x128")
                    if wf != hf:
                        self.err("logo width and height must be equal (1:1)")
            except ValueError:
                self.warn("logo width/height attributes are non-numeric")

        for elem in tree.iter():
            local = elem.tag.split("}")[-1].lower()
            if local in SVG_DISALLOWED_TAGS:
                self.err(f"logo SVG contains disallowed element <{local}>")
            for attr, val in elem.attrib.items():
                attr_local = attr.split("}")[-1].lower()
                if attr_local.startswith("on"):
                    self.err(f"logo SVG contains disallowed event attribute '{attr}'")
                if attr_local == "href":
                    cleaned = SVG_CTRL_WS_RE.sub("", val).lower()
                    if cleaned and not cleaned.startswith("#"):
                        self.err(f"logo SVG contains disallowed external/non-fragment href '{val}'")
                if attr_local == "style" and "@import" in val.lower():
                    self.err("logo SVG style attribute must not contain @import")
                for target in CSS_URL_RE.findall(val):
                    t_clean = SVG_CTRL_WS_RE.sub("", target).lower()
                    if t_clean and not t_clean.startswith("#"):
                        self.err(f"logo SVG attribute '{attr}' contains disallowed url('{target}')")

    def validate_manifest(self) -> dict:
        manifest_path = self.root / ".antigravity-plugin" / "plugin.json"
        if not manifest_path.exists():
            manifest_path = self.root / "plugin.json"
        if not manifest_path.exists():
            self.err("Missing plugin.json at plugin root or .antigravity-plugin/")
            return {}

        raw = self._safe_read_text(manifest_path)
        if raw is None:
            return {}
        try:
            manifest = json.loads(raw)
        except json.JSONDecodeError as exc:
            self.err(f"Invalid JSON in {manifest_path.relative_to(self.root)}: {exc}")
            return {}

        if not isinstance(manifest, dict):
            self.err("plugin.json root must be a JSON object")
            return {}

        unknown = set(manifest) - ALLOWED_PLUGIN_KEYS
        if unknown:
            self.err(f"plugin.json has unrecognized key(s) (additionalProperties: false): {sorted(unknown)}")

        name = manifest.get("name", "")
        if not isinstance(name, str) or not KEBAB_RE.match(name) or not (1 <= len(name) <= 64):
            self.err(f"plugin.json name '{name}' must be lowercase kebab-case (1-64 chars)")

        display_name = manifest.get("displayName") or manifest.get("display_name") or ""
        if not isinstance(display_name, str) or not display_name.strip():
            self.err("plugin.json displayName is required for Marketplace")
        else:
            if re.search(r"\b(plugin|mcp)\b", display_name, re.I):
                self.warn(f"displayName '{display_name}' should omit 'Plugin' and 'MCP'")
            if re.match(r"^(antigravity|gemini|claude|cursor)\b", display_name, re.I):
                self.warn(f"displayName '{display_name}' should not start with a host/model brand")

        version = manifest.get("version", "")
        if not isinstance(version, str) or not SEMVER_RE.match(version):
            self.err(f"plugin.json version '{version}' must follow MAJOR.MINOR.PATCH")

        desc = manifest.get("description", "")
        if not isinstance(desc, str) or not desc.strip():
            self.err("plugin.json description is required")
        elif not (120 <= len(desc) <= 160):
            self.warn(f"plugin.json description is {len(desc)} chars (120-160 recommended)")

        prompts = manifest.get("suggestedPrompts")
        if prompts is None:
            prompts = manifest.get("suggested_prompts")
        if not isinstance(prompts, list) or not prompts:
            self.err("plugin.json suggestedPrompts must be a non-empty array")
        elif len(prompts) > 3:
            self.err(f"plugin.json suggestedPrompts has {len(prompts)} items (max 3)")
        else:
            for p in prompts:
                if not isinstance(p, str) or not p.strip():
                    self.err("plugin.json suggestedPrompts entries must be non-empty strings")

        author = manifest.get("author")
        if isinstance(author, dict):
            bad_author = set(author) - ALLOWED_AUTHOR_KEYS
            if bad_author:
                self.err(f"plugin.json author has unrecognized key(s): {sorted(bad_author)}")
            if not isinstance(author.get("name"), str) or not author["name"].strip():
                self.err("plugin.json author.name is required")
            if "url" in author:
                self.validate_https_url("plugin.json author.url", author["url"])
        elif not isinstance(author, str) or not author.strip():
            self.err("plugin.json author is required")

        for url_key in ("homepage", "repository"):
            val = manifest.get(url_key)
            if val is not None:
                self.validate_https_url(f"plugin.json {url_key}", val)

        keywords = manifest.get("keywords")
        if keywords is not None:
            if not isinstance(keywords, list) or not all(
                isinstance(k, str) and k == k.lower() and k.strip() for k in keywords
            ):
                self.err("plugin.json keywords must be an array of non-empty lowercase strings")

        if not manifest.get("license"):
            self.warn("plugin.json license is recommended")

        logo = manifest.get("logo", "")
        if not isinstance(logo, str) or not logo.strip():
            self.err("plugin.json logo is required for Marketplace")
        elif logo.startswith(("http://", "https://", "/")):
            self.err("plugin.json logo should be a relative path bundled inside the plugin")
        else:
            logo_path = (self.root / logo).resolve()
            try:
                logo_path.relative_to(self.root)
            except ValueError:
                self.err(f"plugin.json logo escapes plugin root: {logo}")
                return manifest
            if not logo_path.is_file():
                self.err(f"plugin.json logo file not found: {logo}")
            elif logo_path.suffix.lower() == ".svg":
                self.validate_svg(logo_path)

        return manifest

    def validate_mcp_file(self, path: Path, is_example: bool = False) -> None:
        rel = path.relative_to(self.root)
        raw = self._safe_read_text(path)
        if raw is None:
            return
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            self.err(f"Invalid JSON in {rel}: {exc}")
            return
        if not isinstance(data, dict):
            self.err(f"{rel} root must be a JSON object")
            return
        if "variables" in data:
            self.err(f"{rel} must not declare top-level 'variables'; put them inside mcpServers.<server>.variables")
        servers = data.get("mcpServers")
        if not isinstance(servers, dict) or not servers:
            self.err(f"{rel} must contain a non-empty mcpServers object")
            return

        for key, server in servers.items():
            if not KEBAB_RE.match(key):
                self.warn(f"{rel}: server key '{key}' is not kebab-case")
            if not isinstance(server, dict):
                self.err(f"{rel}: server '{key}' must be an object")
                continue

            url = server.get("url") or server.get("serverUrl")
            cmd = server.get("command")
            if url is not None:
                if not isinstance(url, str) or not url.startswith("https://"):
                    self.err(f"{rel}: server '{key}' remote URL must start with https://")
            elif cmd is not None:
                if not isinstance(cmd, str) or not cmd.strip():
                    self.err(f"{rel}: server '{key}' command must be a non-empty string")
                if not is_example:
                    env = server.get("env", {})
                    if isinstance(env, dict) and (set(env) & RUNTIME_VARS):
                        self.warn(f"{rel}: server '{key}' duplicates PLUGIN_ROOT/PLUGIN_DATA in env")
            else:
                self.err(f"{rel}: server '{key}' must declare url/serverUrl or command")

            server_vars = server.get("variables", [])
            if not isinstance(server_vars, list):
                self.err(f"{rel}: server '{key}' variables must be an array")
                continue

            declared: set[str] = set()
            for v in server_vars:
                if not isinstance(v, dict) or not isinstance(v.get("name"), str) or not v["name"].strip():
                    self.err(f"{rel}: server '{key}' contains a variable entry missing a string 'name'")
                    continue
                vname = v["name"]
                declared.add(vname)
                if not v.get("title"):
                    self.warn(f"{rel}: server '{key}' variable '{vname}' has no title")
                if not v.get("description"):
                    self.warn(f"{rel}: server '{key}' variable '{vname}' has no description")
                if any(tok in vname.upper() for tok in SECRET_NAME_TOKENS) and v.get("secret") is not True:
                    self.err(f"{rel}: server '{key}' variable '{vname}' must set secret: true")
                if "link" in v:
                    self.validate_https_url(f"{rel}: {key}.{vname}.link", v["link"])

            payload_without_vars = {k: val for k, val in server.items() if k != "variables"}
            used = set(VAR_RE.findall(json.dumps(payload_without_vars))) - RUNTIME_VARS
            missing = sorted(used - declared)
            if missing:
                self.err(f"{rel}: server '{key}' uses undeclared variable(s): {missing}")

    def validate_skills(self) -> None:
        skills_dir = self.root / "skills"
        if not skills_dir.is_dir():
            self.err("Missing skills/ directory")
            return
        found = 0
        for child in sorted(skills_dir.iterdir()):
            if not child.is_dir():
                continue
            skill_md = child / "SKILL.md"
            if not skill_md.is_file():
                self.warn(f"{child.relative_to(self.root)} has no SKILL.md")
                continue
            found += 1
            text = self._safe_read_text(skill_md)
            if text is None:
                continue
            fm = parse_frontmatter(text)
            if fm is None:
                self.err(f"{skill_md.relative_to(self.root)} missing valid YAML frontmatter")
                continue
            sname = fm.get("name", "")
            if sname != child.name:
                self.err(f"{skill_md.relative_to(self.root)} name '{sname}' does not match folder '{child.name}'")
            if not KEBAB_RE.match(sname) or len(sname) > 64:
                self.err(f"{skill_md.relative_to(self.root)} name '{sname}' must be kebab-case (1-64 chars)")
            sdesc = fm.get("description", "")
            if not (1 <= len(sdesc) <= 1024):
                self.err(f"{skill_md.relative_to(self.root)} description length {len(sdesc)} outside 1-1024")
            unknown = set(fm) - ALLOWED_SKILL_KEYS
            if unknown:
                self.warn(f"{skill_md.relative_to(self.root)} has unexpected frontmatter keys: {sorted(unknown)}")

            child_resolved = child.resolve()
            for target in REL_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (child / target).resolve()
                try:
                    resolved.relative_to(child_resolved)
                except ValueError:
                    self.err(f"{skill_md.relative_to(self.root)} relative link escapes skill directory: {target}")
                    continue
                if not resolved.exists():
                    self.err(f"{skill_md.relative_to(self.root)} has broken relative link: {target}")

            scripts_dir = child / "scripts"
            if scripts_dir.is_dir():
                for script in sorted(scripts_dir.iterdir()):
                    if script.is_file() and script.suffix in (".py", ".sh"):
                        mode = script.stat().st_mode
                        if os.name == "posix" and not (mode & stat.S_IXUSR):
                            self.err(f"Skill script is not executable (chmod 0755): {script.relative_to(self.root)}")
        if found == 0:
            self.err("No valid skills found under skills/")

    def validate_rules(self) -> None:
        rules_dir = self.root / "rules"
        if not rules_dir.is_dir():
            return
        for rule_file in sorted(rules_dir.glob("*.md")):
            if rule_file.name in ("AGENTS.md", "GEMINI.md"):
                continue
            text = self._safe_read_text(rule_file)
            if text is None:
                continue
            fm = parse_frontmatter(text)
            if fm is None:
                self.err(f"{rule_file.relative_to(self.root)} missing YAML frontmatter")
                continue
            trigger = fm.get("trigger", "")
            if trigger not in ALLOWED_TRIGGERS:
                self.err(f"{rule_file.relative_to(self.root)} invalid trigger '{trigger}'")
            if trigger == "model_decision" and not fm.get("description"):
                self.err(f"{rule_file.relative_to(self.root)} model_decision trigger requires description")
            if trigger == "glob":
                globs = fm.get("globs", "")
                if not globs or globs.startswith("["):
                    self.err(f"{rule_file.relative_to(self.root)} globs must be a comma-separated string")

    def validate_hygiene(self) -> None:
        if not (self.root / "README.md").is_file():
            self.err("Missing README.md at plugin root")

        scripts_dir = self.root / "scripts"
        if scripts_dir.is_dir() and os.name == "posix":
            for script in sorted(scripts_dir.iterdir()):
                if script.is_file() and script.suffix in (".py", ".sh"):
                    if not (script.stat().st_mode & stat.S_IXUSR):
                        self.err(f"Script is not executable (chmod 0755): {script.relative_to(self.root)}")

        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__", ".pytest_cache", ".venv", "venv")]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                rel = fpath.relative_to(self.root)
                if fname == ".env" or (fname.startswith(".env.") and fname != ".env.example"):
                    self.err(f"Committed environment file found: {rel}")
                if fpath.suffix.lower() in DISALLOWED_ARTIFACT_EXTS:
                    self.err(f"Certificate/key artifact found in repo: {rel}")
                try:
                    content = fpath.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                if PRIVATE_KEY_RE.search(content):
                    self.err(f"Embedded PEM private key detected in {rel}")
                if JWT_RE.search(content):
                    self.err(f"JWT-like token detected in {rel}")

    def run(self) -> None:
        self.validate_manifest()
        mcp_path = self.root / "mcp_config.json"
        if mcp_path.is_file():
            self.validate_mcp_file(mcp_path)
        else:
            self.warn("No mcp_config.json found at plugin root")
        examples_dir = self.root / "examples"
        if examples_dir.is_dir():
            for ex in sorted(examples_dir.glob("mcp_config*.json")):
                self.validate_mcp_file(ex, is_example=True)
        self.validate_skills()
        self.validate_rules()
        self.validate_hygiene()


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    root = Path(args[0]) if args else Path(".")
    validator = Validator(root)
    validator.run()

    for w in validator.warnings:
        print(f"WARN  {w}")
    for e in validator.errors:
        print(f"ERROR {e}")
    print(f"{len(validator.errors)} error(s), {len(validator.warnings)} warning(s)")
    return 1 if validator.errors else 0


if __name__ == "__main__":
    sys.exit(main())
