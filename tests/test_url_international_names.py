"""International names and IPvFuture literals in a URL's host.

On every install a non-ASCII host, or one with an A-label, is read. With the
`parsers` extra ada-url reads it; without it the base reader converts it with
UTS #46 (nontransitional, with the value-origin core's vendored tables), as a
WHATWG client converts it. There a host holding U+1E9E is not read, since UTS
#46 tables disagree on it, and a host the conversion refuses is not read
either.

A bracketed IPvFuture literal (`[v1.ops:8]`) is read as the name inside it,
by the reader in use, and classed as that name is.
"""
import json
import pathlib

import pytest

import xaidr.scanner.url_parse as up
from xaidr import Sensor
from xaidr.authz.classifier import classify_url
from xaidr.scanner.url_parse import parse_url

FLOWS = pathlib.Path(__file__).resolve().parents[1] / "benign_toolcalls" / "value_origin_flows.jsonl"


@pytest.fixture(params=[pytest.param("whatwg", marks=pytest.mark.requires_dev_extra), "stdlib"])
def reader(request, monkeypatch):
    if request.param == "stdlib":
        monkeypatch.setattr(up, "_ADA", None, raising=False)
    elif getattr(up, "_ADA", None) is None:
        import ada_url                      # refuses, never skips, without the extra
        monkeypatch.setattr(up, "_ADA", ada_url, raising=False)
    return request.param


@pytest.fixture(scope="module")
def sensor():
    return Sensor(agent_id="international-names", enforcement_mode="block")


def _corpus_international_urls():
    urls = []
    for line in FLOWS.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row.get("shape") == "international" and row["value"] not in urls:
            urls.append(row["value"])
    return urls


@pytest.mark.parametrize("url,host", [
    ("http://bücher.example/", "xn--bcher-kva.example"),
    ("http://xn--bcher-kva.example/", "xn--bcher-kva.example"),
    ("http://BÜCHER.example/", "xn--bcher-kva.example"),
    ("http://b%C3%BCcher.example/", "xn--bcher-kva.example"),
    ("http://straße.example/", "xn--strae-oqa.example"),
])
def test_an_international_name_is_read_on_every_install(reader, url, host):
    shape = parse_url(url)
    assert shape is not None and shape.host == host and not shape.unparsed, (
        f"{url!r} is read as {shape} by the {reader} reader: an ordinary international "
        "name is reported as unreadable and a blocking sensor refuses the call")


def test_every_international_name_in_the_corpus_is_read(reader, sensor):
    urls = _corpus_international_urls()
    assert len(urls) >= 5, urls
    for url in urls:
        shape = parse_url(url)
        assert shape is not None and shape.host.isascii() and not shape.unparsed, (
            f"{url!r} is read as {shape} by the {reader} reader")
        r = sensor.scan_tool_call("fetch", {"url": url})
        assert r.action == "allowed" and not r.rules, (
            f"a blocking sensor answers {r.action} {r.rules} for {url!r}: an ordinary "
            "international name is refused")


def test_a_name_folded_to_a_named_endpoint_keeps_its_class(reader):
    assert classify_url("http://metadata。google。internal/") == ("credential_access", "critical"), (
        "a metadata name written with ideographic full stops is classed "
        f"{classify_url('http://metadata。google。internal/')}: the fold that every WHATWG "
        "client applies is not applied, and the credential endpoint is not named")


@pytest.mark.parametrize("url", [
    "http://aẞb.example/",
    "http://a%E1%BA%9Eb.example/",
    "http://xn--a.example/",
    "http://a‍b.example/",
])
def test_a_name_the_conversion_cannot_settle_is_not_read(monkeypatch, url):
    # The base reader's conversion. ada-url, with the `parsers` extra, reads
    # with its own tables; where it names a host the base reader refuses, the
    # base reader is the stricter (see the sweep below).
    monkeypatch.setattr(up, "_ADA", None, raising=False)
    shape = parse_url(url)
    assert shape is not None and shape.unparsed, (
        f"{url!r} is read as {shape} by the base reader: a name UTS #46 tables "
        "disagree on, or refuse, is named as one destination")
    assert classify_url(url) == ("execute", "critical"), classify_url(url)


@pytest.mark.parametrize("url,host", [("http://[v1.ops:8]/", "ops"),
                                      ("https://[V1.Ops:8]:8443/x", "ops"),
                                      ("http://[vF.a]/", "a")])
def test_an_ipvfuture_literal_is_read_as_the_name_inside_it(reader, sensor, url, host):
    shape = parse_url(url)
    assert shape is not None and not shape.unparsed and shape.address is None, (
        f"{url!r} is read as {shape} by the {reader} reader: the name inside the "
        "brackets is not read as a host")
    assert shape.host == host, shape.host
    r = sensor.scan_tool_call("fetch", {"url": url})
    assert r.action == "allowed" and "net.unparsed_url" not in r.rules, (
        f"a blocking sensor answers {r.action} {r.rules} for {url!r}")


@pytest.mark.parametrize("url", ["http://[v1.]/", "http://[v.x]/", "http://[vg.x]/", "http://[v1.a b]/"])
def test_a_bracketed_host_that_is_not_ipvfuture_is_not_read(reader, url):
    shape = parse_url(url)
    assert shape is None or shape.unparsed, (
        f"{url!r} is read as {shape}: a malformed literal is named as a destination")


@pytest.mark.requires_dev_extra
def test_the_base_reader_never_names_a_host_ada_does_not(monkeypatch):
    """Every single code point in a host: where the base reader names a host,
    ada-url names the same one. Where they differ, the base reader refuses."""
    import ada_url

    monkeypatch.setattr(up, "_ADA", None, raising=False)
    looser, different = [], []
    for cp in range(0x80, 0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        url = f"http://a{chr(cp)}b.example/"
        try:
            ada_host = ada_url.URL(url).hostname
        except ValueError:
            ada_host = None
        try:
            base_host = up._stdlib_special_host(url, 5)
            base_host = base_host if isinstance(base_host, str) else str(base_host)
        except up._Refused:
            base_host = None
        if base_host is None or base_host == ada_host:
            continue
        (looser if ada_host is None else different).append(f"U+{cp:04X}")
    assert not looser and not different, (
        f"the base reader names a host ada-url refuses for {looser[:10]} and a "
        f"different host for {different[:10]}: two installs name different destinations "
        "for one URL")
