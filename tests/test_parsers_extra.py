"""The `parsers` extra: the basic install pulls in nothing, `xaidr[parsers]`
pulls in ada-url and nothing else, and URL reading works with or without it.

The dependency checks read the METADATA of a wheel built here from this tree,
because that file, not pyproject.toml, is what pip resolves.
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import zipfile

import pytest

REPO = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def requires_dist(tmp_path_factory):
    """Every Requires-Dist line of a wheel built from this tree."""
    from hatchling.build import build_wheel     # refuses, never skips, without the dev extra

    out = tmp_path_factory.mktemp("wheel")
    cwd = os.getcwd()
    os.chdir(REPO)
    try:
        name = build_wheel(str(out))
    finally:
        os.chdir(cwd)
    with zipfile.ZipFile(out / name) as zf:
        meta = next(n for n in zf.namelist() if n.endswith(".dist-info/METADATA"))
        text = zf.read(meta).decode("utf-8")
    return [line.split(":", 1)[1].strip() for line in text.splitlines()
            if line.startswith("Requires-Dist:")]


def _extra_of(requirement):
    m = re.search(r"""extra\s*==\s*['"]([^'"]+)['"]""", requirement)
    return m.group(1) if m else None


@pytest.mark.requires_dev_extra
def test_the_basic_install_requires_nothing(requires_dist):
    required = [r for r in requires_dist if _extra_of(r) is None]
    assert required == [], f"`pip install xaidr` would pull in: {required}"


@pytest.mark.requires_dev_extra
def test_the_parsers_extra_requires_ada_url_only(requires_dist):
    parsers = [r.split(";")[0].replace(" ", "") for r in requires_dist
               if _extra_of(r) == "parsers"]
    assert len(parsers) == 1, f"xaidr[parsers] pulls in {parsers}"
    name, spec = re.match(r"([A-Za-z0-9_.\-]+)(.*)", parsers[0]).groups()
    assert name.lower().replace("_", "-") == "ada-url", parsers
    assert sorted(spec.split(",")) == ["<5", ">=4.1"], parsers


@pytest.mark.requires_dev_extra
def test_the_test_oracle_and_the_parsers_extra_pin_the_same_ada_url(requires_dist):
    def spec(extra):
        return sorted(r.split(";")[0].replace(" ", "") for r in requires_dist
                      if _extra_of(r) == extra and r.lower().startswith("ada"))
    assert spec("dev") == spec("parsers"), (spec("dev"), spec("parsers"))


def _run(code):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONPATH"] = str(REPO)
    return subprocess.run([sys.executable, "-c", code], capture_output=True,
                          text=True, env=env, timeout=120)


def test_urls_are_read_without_the_parsers_extra():
    """With ada-url unimportable, the stdlib reader reads WHATWG spellings."""
    r = _run(
        "import sys; sys.modules['ada_url'] = None\n"
        "import xaidr.scanner.url_parse as up\n"
        "from xaidr.authz.classifier import classify_url\n"
        "print(up.READER)\n"
        "print(up.parse_url('http://example.com\\\\path').host)\n"
        "print(classify_url('http://169.254.169.254\\\\latest'))\n")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split("\n")[:3] == [
        "stdlib", "example.com", "('credential_access', 'critical')"], r.stdout


@pytest.mark.requires_dev_extra
def test_urls_are_read_with_ada_url_when_the_parsers_extra_is_installed():
    r = _run(
        "import ada_url\n"
        "import xaidr.scanner.url_parse as up\n"
        "print(up.READER, up._ADA is ada_url)\n"
        "print(up.parse_url('http://b\\u00fccher.example/').host)\n")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split("\n")[:2] == ["ada-url True", "xn--bcher-kva.example"], r.stdout
