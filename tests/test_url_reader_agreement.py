"""The two URL readers read IPvFuture hosts, A-labels and ports alike.

Each test runs on the reader in use and, where the parsers extra is installed,
on the stdlib reader as well, so the base install's reading is asserted on
every install.
"""
from __future__ import annotations

import contextlib
import random

import pytest

from xaidr.authz.classifier import classify_url
from xaidr.scanner import url_parse as up


@contextlib.contextmanager
def _stdlib_reader():
    keep = up._ADA
    up._ADA = None
    try:
        yield
    finally:
        up._ADA = keep


def _readers():
    yield up.READER, contextlib.nullcontext
    if up._ADA is not None:
        yield "stdlib", _stdlib_reader


READERS = list(_readers())


@pytest.mark.parametrize("reader,ctx", READERS, ids=[r for r, _ in READERS])
@pytest.mark.parametrize("name", ["metadata.google.internal", "169.254.169.254",
                                  "metadata.azure.com", "example.com"])
@pytest.mark.parametrize("version", ["v1", "v7", "VA"])
def test_an_ipvfuture_host_is_read_as_the_name_inside_it(reader, ctx, name, version):
    url = f"http://[{version}.{name}]/latest"
    plain = f"http://{name}/latest"
    with ctx():
        got = up.parse_url(url)
        want = up.parse_url(plain)
        assert got is not None and want is not None
        assert (got.host, got.address, got.unparsed) == (want.host, want.address, want.unparsed), (
            f"{reader}: {url} reads host {got.host!r}, address {got.address}, "
            f"unparsed {got.unparsed!r}; {plain} reads {want.host!r}, {want.address}, "
            f"{want.unparsed!r}: the name inside the brackets is not read as a host")
        assert classify_url(url) == classify_url(plain), (
            f"{reader}: {url} is classed {classify_url(url)}, {plain} "
            f"{classify_url(plain)}")


@pytest.mark.parametrize("reader,ctx", READERS, ids=[r for r, _ in READERS])
def test_an_ipvfuture_host_keeps_its_port_rule(reader, ctx):
    with ctx():
        assert up.parse_url("http://[v1.example.com]:8080/").host == "example.com"
        assert up.parse_url("http://[v1.example.com]:99999/").unparsed == "port"


PORTS = [("9" * 6, "port"), ("9" * 10, "port"), ("9" * 5_000, "port"),
         ("1" + "0" * 4_999, "port"), ("0" * 5_000 + "80", ""), ("65535", ""),
         ("65536", "port"), ("8x", "port")]


@pytest.mark.parametrize("reader,ctx", READERS, ids=[r for r, _ in READERS])
@pytest.mark.parametrize("port,reason", PORTS, ids=[f"{len(p)}-{r or 'read'}" for p, r in PORTS])
def test_a_port_gives_the_same_reason_on_both_readers(reader, ctx, port, reason):
    url = f"http://a.example:{port}/x"
    with ctx():
        got = up.parse_url(url)
    assert got is not None and got.unparsed == reason, (
        f"{reader}: a {len(port)}-character port reads unparsed {got and got.unparsed!r}, "
        f"not {reason!r}")
    if not reason:
        assert got.host == "a.example"


@pytest.mark.parametrize("label", ["xn---rxq", "xn---2sywb3wkh", "xn--a", "xn--zz", "xn--"])
def test_an_a_label_that_does_not_round_trip_is_unparsed_on_the_stdlib_reader(label):
    with _stdlib_reader():
        got = up.parse_url(f"http://{label}.example/")
    assert got is not None and got.unparsed == "host", (
        f"{label}: the stdlib reader reads host {got and got.host!r}, unparsed "
        f"{got and got.unparsed!r}: a label that does not round-trip is read as "
        "another host")


@pytest.mark.parametrize("label", ["xn--mnchen-3ya", "XN--MNCHEN-3YA", "xn--ls8h", "xn--bcher-kva"])
def test_an_a_label_that_round_trips_is_read(label):
    with _stdlib_reader():
        got = up.parse_url(f"http://{label}.example/")
    assert got is not None and not got.unparsed and got.host == f"{label.lower()}.example"


_ALPHA = "abcdefghijklmnopqrstuvwxyz0123456789-"
_UNI = "äöüßéñçøåæœłıİŞğαβγδжщ中文字日本語한국어ـ٠١‍́ẞﬁⅨ①"


def _labels(seed: int):
    rng = random.Random(seed)
    for _ in range(3_000):
        yield "xn--" + "".join(rng.choice(_ALPHA) for _ in range(rng.randint(0, 12)))
    for _ in range(3_000):
        text = "".join(rng.choice(_ALPHA[:26] + _UNI) for _ in range(rng.randint(1, 8)))
        label = "xn--" + text.encode("punycode").decode("ascii")
        yield label
        yield label.upper()
        if len(label) > 5:
            yield label[:-1]


def _host(url):
    try:
        return up._whatwg_host(url, url.index("://") + 3)
    except up._Refused as exc:
        return ("unparsed", str(exc))


@pytest.mark.requires_dev_extra
def test_the_stdlib_reader_agrees_with_ada_url_or_reads_unparsed_on_a_labels():
    if up._ADA is None:
        pytest.fail("needs ada-url: pip install '.[dev]'")
    disagree = []
    seen = 0
    for label in _labels(20261215):
        url = f"http://{label}.example/"
        ada = _host(url)
        with _stdlib_reader():
            base = _host(url)
        seen += 1
        if str(base) != str(ada) and not (isinstance(base, tuple) and base[0] == "unparsed"):
            disagree.append(f"{label}: stdlib {base!r}, ada-url {ada!r}")
    assert seen >= 10_000
    assert not disagree, (
        f"{len(disagree)} of {seen} A-labels read as a host ada-url does not name:\n  "
        + "\n  ".join(disagree[:15]))
