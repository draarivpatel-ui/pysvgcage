"""Repository packaging and hygiene tests."""
from __future__ import annotations

import importlib.util
import io
import os
import subprocess
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from helpers import add_generated_tests

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FILES = [
    "pyproject.toml",
    "README.md",
    "LICENSE",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "CHANGELOG.md",
    "MANIFEST.in",
    ".gitignore",
    ".gitattributes",
    ".github/workflows/ci.yml",
    ".github/workflows/publish.yml",
    "scripts/check_dist.py",
    "src/pysvgcage/py.typed",
    "src/pysvgcage/__init__.py",
    "src/pysvgcage/parser.py",
    "src/pysvgcage/sanitizer.py",
    "src/pysvgcage/css.py",
    "src/pysvgcage/uri.py",
    "src/pysvgcage/cli.py",
]


def tracked_files():
    try:
        completed = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if completed.returncode == 0 and completed.stdout:
            names = [name for name in completed.stdout.decode("utf-8").split("\0") if name]
            return [ROOT / name for name in names]
    except (OSError, ValueError):
        pass
    # Source tree fallback used before repository initialization or when a
    # release sdist is unpacked without git metadata.
    output = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
            continue
        if path.suffix in (".pyc", ".pyo"):
            continue
        output.append(path)
    return sorted(output)


def read_bytes(path):
    return path.read_bytes()


class GeneratedRequiredFileTests(unittest.TestCase):
    pass


def _required_body(self, relative):
    path = ROOT / relative
    self.assertTrue(path.is_file(), relative)
    self.assertGreaterEqual(path.stat().st_size, 0, relative)
    self.assertIsNotNone(read_bytes(path))


add_generated_tests(GeneratedRequiredFileTests, "required_file", REQUIRED_FILES, _required_body)


class RepositoryHygieneTests(unittest.TestCase):
    def test_file_inventory_is_nonempty(self):
        self.assertGreater(len(tracked_files()), 20)

    def test_inventory_prefers_git_ls_files_or_sdist_fallback(self):
        files = tracked_files()
        self.assertIn(ROOT / "pyproject.toml", files)
        self.assertIn(ROOT / "src" / "pysvgcage" / "__init__.py", files)

    def test_no_unicode_em_or_en_dashes(self):
        em = bytes.fromhex("e28094")
        en = bytes.fromhex("e28093")
        offenders = [str(path) for path in tracked_files() if em in read_bytes(path) or en in read_bytes(path)]
        self.assertEqual(offenders, [])

    def test_no_home_directory_paths(self):
        token = ("/" + "Users" + "/").encode()
        offenders = [str(path) for path in tracked_files() if token in read_bytes(path)]
        self.assertEqual(offenders, [])

    def test_no_gmail_addresses(self):
        token = ("@" + "gmail" + ".com").encode()
        offenders = [str(path) for path in tracked_files() if token.lower() in read_bytes(path).lower()]
        self.assertEqual(offenders, [])

    def test_no_vendor_secret_prefixes(self):
        prefixes = [
            b"sk" + b"-",
            b"ghp" + b"_",
            b"github" + b"_pat_",
            b"AK" + b"IA",
            b"xox" + b"b-",
            b"AI" + b"za",
            b"tskey" + b"-",
        ]
        offenders = []
        for path in tracked_files():
            data = read_bytes(path)
            if any(prefix in data for prefix in prefixes):
                offenders.append(str(path))
        self.assertEqual(offenders, [])

    def test_pyproject_has_zero_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)

    def test_pyproject_requires_python_39_plus(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('requires-python = ">=3.9"', text)

    def test_pyproject_version_is_1_0_0(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('version = "1.0.0"', text)

    def test_console_script_is_declared(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('pysvgcage = "pysvgcage.cli:main"', text)

    def test_license_copyright_holder(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Copyright (c) 2026 draarivpatel-ui", text)

    def test_ci_uses_ubuntu_24_04(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("ubuntu-24.04", text)

    def test_ci_covers_python_39_to_313(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn(version, text)

    def test_publish_uses_oidc_permission(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("id-token: write", text)

    def test_publish_uses_pypi_environment(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("name: pypi", text)

    def test_publish_uses_official_action(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("pypa/gh-action-pypi-publish@release/v1", text)

    def test_no_coauthored_trailers_in_files(self):
        token = ("Co" + "-Authored" + "-By").encode()
        offenders = [str(path) for path in tracked_files() if token in read_bytes(path)]
        self.assertEqual(offenders, [])

    def test_sanitizer_does_not_use_regex_replacement_as_security_mechanism(self):
        for relative in ("src/pysvgcage/sanitizer.py", "src/pysvgcage/css.py", "src/pysvgcage/parser.py"):
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn("re.sub", text, relative)

    def test_py_typed_is_present(self):
        self.assertTrue((ROOT / "src" / "pysvgcage" / "py.typed").is_file())

    def test_safe_example_sanitizes(self):
        import sys
        sys.path.insert(0, str(ROOT / "src"))
        from pysvgcage import sanitize_svg
        source = (ROOT / "examples" / "safe.svg").read_text(encoding="utf-8")
        self.assertTrue(sanitize_svg(source).svg.startswith("<svg"))

    def test_unsafe_example_is_unsafe(self):
        import sys
        sys.path.insert(0, str(ROOT / "src"))
        from pysvgcage import audit_svg
        source = (ROOT / "examples" / "unsafe.svg").read_text(encoding="utf-8")
        self.assertFalse(audit_svg(source).safe)

    def test_check_dist_script_compiles(self):
        source = (ROOT / "scripts" / "check_dist.py").read_text(encoding="utf-8")
        compile(source, "scripts/check_dist.py", "exec")

    def test_check_dist_rejects_sdist_without_tests(self):
        spec = importlib.util.spec_from_file_location("pysvgcage_check_dist", ROOT / "scripts" / "check_dist.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        metadata = b"Metadata-Version: 2.1\nName: pysvgcage\nVersion: 1.0.0\nRequires-Python: >=3.9\n"

        def make_fixture(dist, include_tests):
            with zipfile.ZipFile(str(dist / "pysvgcage-1.0.0-py3-none-any.whl"), "w") as wheel:
                wheel.writestr("pysvgcage/__init__.py", "")
                wheel.writestr("pysvgcage/py.typed", "")
                wheel.writestr("pysvgcage-1.0.0.dist-info/METADATA", metadata)
            with tarfile.open(str(dist / "pysvgcage-1.0.0.tar.gz"), "w:gz") as sdist:
                def add(name, data):
                    encoded = data.encode("utf-8")
                    info = tarfile.TarInfo("pysvgcage-1.0.0/" + name)
                    info.size = len(encoded)
                    sdist.addfile(info, io.BytesIO(encoded))
                add("PKG-INFO", metadata.decode("utf-8"))
                add("README.md", "readme")
                add("pyproject.toml", "[project]")
                add("src/pysvgcage/__init__.py", "")
                add("src/pysvgcage/py.typed", "")
                if include_tests:
                    add("tests/test_api.py", "import unittest")

        with tempfile.TemporaryDirectory() as missing_folder:
            missing_dist = Path(missing_folder)
            make_fixture(missing_dist, False)
            missing_errors = module.check_dist(missing_dist)
            self.assertTrue(any("test suite" in error for error in missing_errors), missing_errors)
        with tempfile.TemporaryDirectory() as complete_folder:
            complete_dist = Path(complete_folder)
            make_fixture(complete_dist, True)
            self.assertEqual(module.check_dist(complete_dist), [])

    def test_all_python_files_compile(self):
        for path in tracked_files():
            if path.suffix == ".py":
                compile(path.read_text(encoding="utf-8"), str(path), "exec")

    def test_no_bytecode_caches_in_inventory(self):
        offenders = [str(path) for path in tracked_files() if "__pycache__" in path.parts or path.suffix in (".pyc", ".pyo")]
        self.assertEqual(offenders, [])

    def test_tracked_files_are_utf8_text_or_empty(self):
        for path in tracked_files():
            data = read_bytes(path)
            self.assertNotIn(b"\x00", data, str(path))
            data.decode("utf-8")


if __name__ == "__main__":
    unittest.main()
