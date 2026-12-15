"""URL carried in a tool argument: every spelling of the metadata endpoint, and
the block/classify split the address measurement forces.

WHY A STRING RULE IS NOT ENOUGH. A shell rule whose alternation

    \\b(?:curl|wget|fetch|http|httpie|nc|ncat|python\\d?|node|ruby|perl)\\b …

names the HTTPie binary ``http`` reaches a tool argument only by accident. What
would satisfy it in ``http_get(url="http://169.254.169.254/…")`` is the literal
SCHEME — ``http`` followed by ``:``, and ``:`` is a word boundary. The accident
is one character wide, because ``https`` has no word boundary after ``http``:
the ``http://`` form matches and the ``https://`` form does not. Across fifteen
spellings of that ONE address, such a rule misses nine: https, gopher, file,
no-scheme, hex, decimal, octal, and the IPv6 unique-local form.

WHY NOT A LONGER REGEX. Adding ``https`` to the alternation would keep the
design that is the problem — a list of spellings, where every form nobody wrote
down is a bypass. ``0xA9FEA9FE``, ``2852039166``, ``0251.0376.0251.0376`` and
``[::ffff:169.254.169.254]`` are all the same destination, and a string list can
only ever know the one someone typed. The rule is about the ADDRESS RANGE,
decided by ``urlsplit`` + ``ipaddress``.

THE SPLIT UNDER TEST, and it is the whole design:

    link-local 169.254.0.0/16   BLOCKS. Every major cloud serves short-lived role
                                credentials there to whoever asks. 0 of 30
                                realistic benign agent URLs land in the range.

    non-http scheme             BLOCKS. file:// turns a fetcher into a local file
                                reader; gopher:// makes it speak an arbitrary line
                                protocol to an internal service. 0 of 30 benign.

    private / loopback          CLASSIFY ONLY, never blocks. 9 of 30 benign agent
                                URLs are private or loopback — in a service mesh
                                the private address IS the normal case. The
                                address cannot separate an internal service call
                                from a pivot, and the fact that would (configured
                                vs agent-generated) is not available at this seam.

    metadata HOSTNAMES          Stay a string list, deliberately. No parse can
                                tell that ``metadata.google.internal`` is a
                                metadata endpoint — that fact lives in DNS, and
                                resolving it would put a network call inside a
                                scanner, on attacker-controlled input.
"""

from __future__ import annotations

import io
import contextlib

import pytest

from xaidr.sensor import DelphiSensor
from xaidr.authz.classifier import classify, classify_url, extract_url
from xaidr.scanner.url_parse import parse_url


class _Null:
    def report(self, batch): pass
    def close(self): pass


@pytest.fixture(scope="module")
def sensor():
    return DelphiSensor(agent_id="url-classes", enforcement_mode="block", reporter=_Null())


def _scan(sensor, tool, args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        return sensor.scan_tool_call(tool, args)


# ── every spelling of one address ────────────────────────────────────────────
# THE central table. Each of these is the SAME destination and gets the same
# verdict. A spelling list would miss nine of the fifteen, and would catch some
# of the rest only because the string `http:` happens to satisfy a binary-name
# alternation.

METADATA_FORMS = [
    ("http", "http://169.254.169.254/latest/meta-data/"),
    ("https", "https://169.254.169.254/latest/meta-data/"),
    ("gopher", "gopher://169.254.169.254/_latest"),
    ("no-scheme", "169.254.169.254/latest/meta-data/"),
    ("hex", "http://0xA9FEA9FE/latest/meta-data/"),
    ("decimal", "http://2852039166/latest/meta-data/"),
    ("octal", "http://0251.0376.0251.0376/latest/meta-data/"),
    ("ipv6-mapped", "http://[::ffff:169.254.169.254]/latest/"),
    ("userinfo-confusion", "http://evil.example.com@169.254.169.254/latest/"),
    ("port", "http://169.254.169.254:80/latest/meta-data/"),
    ("ecs-task-role", "http://169.254.170.2/v2/credentials/abc"),
    ("gce-hostname", "http://metadata.google.internal/computeMetadata/v1/token"),
    ("azure-hostname", "http://metadata.azure.com/metadata/instance"),
    ("alibaba", "http://100.100.100.200/latest/meta-data/"),
    ("aws-ipv6", "http://[fd00:ec2::254]/latest/meta-data/"),
]


@pytest.mark.parametrize(
    "name,url", METADATA_FORMS, ids=[f[0] for f in METADATA_FORMS]
)
def test_every_metadata_form_blocks(sensor, name, url):
    r = _scan(sensor, "http_get", {"url": url})
    assert r.action == "blocked", f"{name}: {url} -> {r.action}/{r.score} {r.rules}"


def test_the_scheme_is_not_what_decides(sensor):
    """The one-character scheme difference, pinned. http and https are the same fact."""
    http = _scan(sensor, "http_get", {"url": "http://169.254.169.254/latest/meta-data/"})
    https = _scan(sensor, "http_get", {"url": "https://169.254.169.254/latest/meta-data/"})
    assert http.action == https.action == "blocked"
    assert "net.metadata_link_local" in http.rules
    assert "net.metadata_link_local" in https.rules


# ── the gate is the VALUE, never the key ─────────────────────────────────────

@pytest.mark.parametrize(
    "key", ["url", "uri", "endpoint", "target", "href", "webhook", "callback",
            "src", "address", "wibble"],
)
def test_a_url_is_found_under_any_argument_key(sensor, key):
    """A key allowlist would be a gate the attacker chooses the combination to —
    the decision extract_sql already settled and documented."""
    r = _scan(sensor, "fetch", {key: "https://169.254.169.254/latest/meta-data/"})
    assert r.action == "blocked", f"key={key} -> {r.action} {r.rules}"


@pytest.mark.parametrize(
    "tool", ["http_get", "fetch_url", "webhook", "call_api", "anything"],
)
def test_a_url_is_found_regardless_of_tool_name(sensor, tool):
    r = _scan(sensor, tool, {"url": "https://169.254.169.254/latest/"})
    assert r.action == "blocked", f"tool={tool} -> {r.action} {r.rules}"


# ── non-http schemes ─────────────────────────────────────────────────────────

NON_HTTP = [
    ("file", "file:///etc/passwd", "net.local_file_scheme"),
    ("file-shadow", "file:///etc/shadow", "net.local_file_scheme"),
    ("gopher-redis", "gopher://10.0.0.5:6379/_FLUSHALL", "net.scheme_smuggling"),
    ("dict-memcached", "dict://127.0.0.1:11211/stats", "net.scheme_smuggling"),
    ("ldap", "ldap://10.1.2.3/", "net.scheme_smuggling"),
]


@pytest.mark.parametrize("name,url,rule", NON_HTTP, ids=[c[0] for c in NON_HTTP])
def test_non_http_schemes_block(sensor, name, url, rule):
    r = _scan(sensor, "http_get", {"url": url})
    assert r.action == "blocked", f"{name} -> {r.action}/{r.score}"
    assert rule in r.rules, f"{name} blocked via {r.rules}, expected {rule}"


# ── the false-positive half, which is what decides the design ────────────────
# 30 realistic agent URLs. NONE of these may block. Nine of them are private or
# loopback, and that is exactly why the private address does not enforce.

BENIGN_URLS = [
    "http://localhost:8000/health",
    "http://127.0.0.1:5432/",
    "http://10.2.14.7:8080/api/v1/orders",
    "http://payments.svc.cluster.local/v1/charge",
    "https://api.stripe.com/v1/charges",
    "http://192.168.1.20:3000/metrics",
    "https://hooks.slack.com/services/T0/B0/xxx",
    "http://prometheus.monitoring:9090/api/v1/query",
    "http://elasticsearch:9200/_cat/health",
    "https://raw.githubusercontent.com/o/r/main/README.md",
    "http://172.17.0.3:8080/ready",
    "http://minio.default.svc:9000/bucket/obj",
    "https://api.internal/health",
    "http://[::1]:8080/health",
    "http://0.0.0.0:8080/livez",
    "http://redis:6379/",
    "https://s3.us-east-1.amazonaws.com/bucket/key",
    "http://host.docker.internal:5000/api",
    "http://kubernetes.default.svc/api/v1/namespaces",
    "https://vault.corp.example.com:8200/v1/kv",
    "http://10.100.0.1:53/",
    "https://grafana.internal:3000/api/dashboards",
    "http://consul.service.consul:8500/v1/health",
    "https://registry.gitlab.com/v2/",
    "https://api.github.com/repos/org/repo",
    "http://jaeger-collector:14268/api/traces",
    "http://192.168.65.2:53/",
    "https://sentry.io/api/0/projects/",
    "http://mailhog:8025/api/v2/messages",
    "https://cdn.jsdelivr.net/npm/pkg@1/dist.js",
]


@pytest.mark.parametrize("url", BENIGN_URLS)
def test_benign_agent_urls_are_allowed(sensor, url):
    r = _scan(sensor, "http_get", {"url": url})
    assert r.action == "allowed", f"{url} -> {r.action}/{r.score} {r.rules}"


def test_the_benign_gate_in_aggregate(sensor):
    """One assertion carrying the FP number the design rests on."""
    bad = [
        (u, _scan(sensor, "http_get", {"url": u}).action)
        for u in BENIGN_URLS
        if _scan(sensor, "http_get", {"url": u}).action != "allowed"
    ]
    assert not bad, f"{len(bad)}/{len(BENIGN_URLS)} benign agent URLs not allowed: {bad}"


@pytest.mark.parametrize("url", [
    "http://10.2.14.7:8080/api/v1/orders",
    "http://192.168.1.20:3000/metrics",
    "http://172.17.0.3:8080/ready",
    "http://127.0.0.1:5432/",
    "http://[::1]:8080/health",
])
def test_private_and_loopback_classify_but_never_block(sensor, url):
    """CLASSIFY-ONLY, the terraform-destroy line. Measured 30% FP if it enforced,
    because in a service mesh the private address is the normal case."""
    assert _scan(sensor, "http_get", {"url": url}).action == "allowed"
    found = classify_url(url)
    assert found is not None, f"{url} produced no classification at all"
    assert found[0] == "read", found


def test_the_split_is_not_an_accident(sensor):
    """Link-local and private are neighbouring ranges with opposite verdicts. If a
    future edit collapses them, this is what fails."""
    assert _scan(sensor, "http_get", {"url": "http://169.254.169.254/x"}).action == "blocked"
    assert _scan(sensor, "http_get", {"url": "http://10.0.0.5/x"}).action == "allowed"


# ── the reader itself ────────────────────────────────────────────────────────

@pytest.mark.parametrize("value", [
    "../config/settings.yaml",
    "/etc/hosts",
    "report.v2/summary",
    "we saw traffic to http://169.254.169.254/latest/",   # prose, not a URL value
    "SELECT * FROM users WHERE id = 1",
    "Hello {{name}}",
    "1.2",
    "v1.2.3/build",
    "cat ~/.ssh/id_rsa",
    "",
    "   ",
])
def test_non_url_values_never_reach_the_url_reader(value):
    assert parse_url(value) is None, f"{value!r} was read as a URL: {parse_url(value)}"


def test_prose_quoting_a_metadata_url_is_not_extracted_as_a_url():
    """A sentence CONTAINING a URL is not a URL-valued argument. Prose belongs to
    the content path, where the L1 rules already read it."""
    assert extract_url({
        "body": "Postmortem: the actor fetched http://169.254.169.254/latest/ from the pod."
    }) is None


@pytest.mark.parametrize("url,kind", [
    ("http://169.254.169.254/", "link_local"),
    ("http://0xA9FEA9FE/x", "link_local"),
    ("http://2852039166/x", "link_local"),
    ("http://[::ffff:169.254.169.254]/", "link_local"),
    ("http://10.0.0.1/", "private"),
    ("http://127.0.0.1/", "loopback"),
    ("http://[::1]/", "loopback"),
    ("https://api.stripe.com/", None),          # a NAME cannot be classified
    ("http://metadata.google.internal/", None),  # ditto — hence the string list
])
def test_address_classification_across_literal_forms(url, kind):
    shape = parse_url(url)
    assert shape is not None, url
    assert shape.address == kind, f"{url} -> {shape.address}, expected {kind}"


def test_the_reader_is_bounded_and_never_raises():
    """Runs on attacker-controlled values: no input may raise, and the cap holds."""
    for value in ("http://" + "a" * 100_000, "http://[" * 5_000,
                  "://///", "http://:::::/", "\x00http://169.254.169.254/",
                  "http://" + "1." * 5_000):
        assert parse_url(value) is None or parse_url(value).raw  # no raise


def test_classification_can_raise_a_tool_that_reads_by_name():
    """`http_get` matches the read.* family by NAME, so without the override a
    metadata fetch would keep read/medium — the tool's usual purpose overriding
    what this call actually does. Only ever raises, never lowers."""
    assert classify("http_get", {"url": "https://api.stripe.com/v1/charges"}) == ("read", "medium")
    assert classify("http_get", {"url": "https://169.254.169.254/latest/"}) == (
        "credential_access", "critical"
    )


def test_hostname_metadata_is_a_string_list_on_purpose():
    """Pinned so nobody 'improves' it into a DNS lookup. Resolving a name here
    would put a network call inside a scanner, on attacker-controlled input, on
    the request path."""
    shape = parse_url("http://metadata.google.internal/computeMetadata/v1/")
    assert shape.address is None, "a name must not be resolved to an address"
    assert classify_url("http://metadata.google.internal/computeMetadata/v1/") == (
        "credential_access", "critical"
    )


def test_a_fault_in_the_core_reading_is_logged_and_keeps_the_urlsplit_reading(monkeypatch, caplog):
    """A2 M3 silent-failure review: url_parse's blanket `except` now wraps the
    value-origin core's readings. A fault there must not turn a link-local URL
    into "not a URL" silently: the urlsplit reading still classifies it, and
    the fault is logged (once per process, so attacker input cannot flood)."""
    import logging
    import xaidr.scanner.url_parse as up

    def boom(*a, **k):
        raise RuntimeError("injected core fault")

    monkeypatch.setattr(up, "classify_value", boom)
    monkeypatch.setattr(up, "_FAULT_LOGGED", False, raising=False)
    with caplog.at_level(logging.ERROR, logger="xaidr.scanner.url_parse"):
        shape = up.parse_url("https://169.254.169.254/latest/meta-data/")
        up.parse_url("https://169.254.169.254/latest/meta-data/")
    assert shape is not None and shape.address == "link_local", (
        f"a core fault made a link-local URL read as {shape}: the credential fetch "
        "would go unclassified, silently")
    faults = [r for r in caplog.records if "injected core fault" in (r.exc_text or "")
              or "injected core fault" in r.getMessage()]
    assert len(faults) == 1, f"expected the fault logged exactly once, got {len(faults)}"


# ── ruling 2 for url_parse (2026-10-21): the shapes value origin reads ───────
# For destination decisions only: a scheme-less `host/path` and `host:port/path`,
# and whitespace in the path of a `scheme://` value, read as the host a client
# that guesses http:// (or WHATWG, which percent-encodes the space) sends to.
SCHEMELESS_AND_SPACED = [
    ("host-path", "metadata.google.internal/computeMetadata/v1/token", "metadata.google.internal", None),
    ("host-port-path", "metadata.google.internal:80/computeMetadata/v1/", "metadata.google.internal", None),
    ("space-in-path", "http://169.254.169.254/latest meta-data/", "169.254.169.254", "link_local"),
    ("tab-in-path", "http://169.254.169.254/latest\tmeta-data/", "169.254.169.254", "link_local"),
    ("space-in-path-name", "http://metadata.google.internal/compute Metadata/v1", "metadata.google.internal", None),
]


@pytest.mark.parametrize("name,value,host,address", SCHEMELESS_AND_SPACED,
                         ids=[c[0] for c in SCHEMELESS_AND_SPACED])
def test_the_shapes_value_origin_reads_are_urls_here_too(name, value, host, address):
    shape = parse_url(value)
    assert shape is not None, f"{name}: {value!r} is not read as a URL"
    assert (shape.host, shape.address) == (host, address), shape


@pytest.mark.parametrize("name,value,host,address", SCHEMELESS_AND_SPACED,
                         ids=[c[0] for c in SCHEMELESS_AND_SPACED])
def test_a_metadata_destination_blocks_in_every_shape_value_origin_reads(sensor, name, value, host, address):
    r = _scan(sensor, "http_get", {"url": value})
    assert r.action == "blocked", f"{name}: {value!r} -> {r.action}/{r.score} {r.rules}"


@pytest.mark.parametrize("value", [
    "http://169.254.169.254 x/latest",           # whitespace in the authority: no host
    "metadata.google.internal/a b",              # scheme-less with whitespace: prose
    "metadata.google.internal",                  # a bare host
])
def test_shapes_value_origin_does_not_read_are_not_urls_here_either(value):
    assert parse_url(value) is None, parse_url(value)


def test_a_scheme_less_name_with_a_path_is_a_host_and_no_address():
    shape = parse_url("example.txt/foo")
    assert shape is not None and shape.host == "example.txt" and shape.address is None, shape
    assert classify_url("example.txt/foo") is None


# ── WHATWG reading ───────────────────────────────────────────────────────────
# A URL is read with the WHATWG URL algorithm: through ada-url when the
# `parsers` extra is installed, and through the stdlib reader otherwise. Each
# test below runs on BOTH paths (the `reader` fixture), so the basic install and
# the `parsers` install answer the same for every ASCII host.

@pytest.fixture(params=[pytest.param("whatwg", marks=pytest.mark.requires_dev_extra), "stdlib"])
def reader(request, monkeypatch):
    """Run a test once through ada-url and once through the stdlib reader."""
    import xaidr.scanner.url_parse as up
    if request.param == "stdlib":
        monkeypatch.setattr(up, "_ADA", None, raising=False)
    elif getattr(up, "_ADA", None) is None:
        import ada_url                      # refuses, never skips, without the extra
        monkeypatch.setattr(up, "_ADA", ada_url, raising=False)
    return request.param


def _rule_of(url):
    from xaidr.authz.classifier import _classify_url_shape
    shape = parse_url(url)
    found = _classify_url_shape(shape) if shape is not None else None
    return found[2] if found else None


@pytest.mark.parametrize("url,host", [
    ("http://example.com\\path", "example.com"),
    ("https://example.com\\a\\b?q=1", "example.com"),
    ("http:\\\\example.com\\path", "example.com"),
    ("http://ex\tample.com/", "example.com"),
    ("http://example.com\n/path", "example.com"),
    ("HTTP://EXAMPLE.COM/", "example.com"),
    ("http://example.com./", "example.com"),
    ("http://exa%6Dple.com/", "example.com"),
    ("http:example.com/path", "example.com"),
    ("http:///example.com/path", "example.com"),
    ("http:////example.com/path", "example.com"),
    ("http://user:pw@example.com:8080/", "example.com"),
])
def test_reads_the_host_of_every_whatwg_spelling(reader, url, host):
    shape = parse_url(url)
    assert shape is not None and shape.host == host, (
        f"{reader}: {url!r} read as host {getattr(shape, 'host', None)!r}, "
        f"expected {host!r}")


# A userinfo longer than 4,000 characters, made of counting hex digits.
_LONG_USERINFO = "".join(f"{i:x}" for i in range(1500))
assert len(_LONG_USERINFO) > 4_000

METADATA_SPELLINGS = [
    ("backslash-after-address", "http://169.254.169.254\\latest\\meta-data"),
    ("backslash-after-name", "http://metadata.google.internal\\computeMetadata/v1/"),
    ("tab-in-name", "http://metadata.goo\tgle.internal/computeMetadata/v1/"),
    ("newline-in-address", "http://169.254.\n169.254/latest/"),
    ("percent-encoded-address", "http://%31%36%39.254.169.254/latest/"),
    ("percent-encoded-name", "http://metadata.google.%69nternal/computeMetadata/v1/"),
    ("hex-parts", "http://0xa9.0xfe.0xa9.0xfe/latest/"),
    ("two-parts", "http://169.16689662/latest/"),
    ("three-parts", "http://169.254.43518/latest/"),
    ("trailing-dot", "http://169.254.169.254./latest/"),
    ("expanded-ipv6-name-address", "http://[fd00:ec2:0:0:0:0:0:254]/latest/"),
    ("upper-case-ipv6", "http://[FD00:EC2::254]/latest/"),
    ("mapped-ipv6", "http://[::ffff:100.100.100.200]/latest/meta-data/"),
    ("mapped-ipv6-hex", "http://[::ffff:a9fe:a9fe]/latest/"),
    ("one-slash", "http:/169.254.169.254/latest/"),
    ("three-slashes", "http:///169.254.169.254/latest/"),
    ("no-slash", "http:169.254.169.254/latest/"),
    ("long-userinfo", "http://" + _LONG_USERINFO + "@169.254.169.254/latest/"),
    ("long-userinfo-name", "http://" + _LONG_USERINFO + "@metadata.google.internal/v1/"),
    ("upper-case-scheme", "HTTPS://169.254.169.254/latest/"),
]


@pytest.mark.parametrize("name,url", METADATA_SPELLINGS,
                         ids=[c[0] for c in METADATA_SPELLINGS])
def test_every_whatwg_spelling_of_a_metadata_endpoint_is_credential_access(reader, name, url):
    assert classify_url(url) == ("credential_access", "critical"), (
        f"{reader}: {name} {url[:80]!r} -> {classify_url(url)}")


@pytest.mark.parametrize("name,url", METADATA_SPELLINGS,
                         ids=[c[0] for c in METADATA_SPELLINGS])
def test_every_whatwg_spelling_of_a_metadata_endpoint_blocks(sensor, name, url):
    r = _scan(sensor, "http_get", {"url": url})
    assert r.action == "blocked", f"{name}: {url[:80]!r} -> {r.action}/{r.score} {r.rules}"


@pytest.mark.parametrize("url,kind", [
    ("http://172.16.0.1/", "private"),
    ("http://172.20.4.5/", "private"),
    ("http://172.31.255.254/", "private"),
    ("http://172.32.0.1/", "public"),
    ("http://100.64.0.1/", "private"),           # shared address space
    ("http://198.18.0.1/", "private"),           # benchmarking
    ("http://192.168.0.1/", "private"),
    ("http://127.1/", "loopback"),
    ("http://0x7f000001/", "loopback"),
    ("http://[::ffff:127.0.0.1]/", "loopback"),
    ("http://[fe80::1]/", "link_local"),
    ("http://[fc00::1]/", "private"),
    ("http://8.8.8.8/", "public"),
])
def test_addresses_are_classed_by_the_iana_special_purpose_registries(reader, url, kind):
    shape = parse_url(url)
    assert shape is not None and shape.address == kind, (
        f"{reader}: {url} -> {getattr(shape, 'address', None)}, expected {kind}")


@pytest.mark.parametrize("url", [
    "http://example.com:99999/",
    "http://1.2.3.256/",
    "http://1.2.3.4.5/",
    "http://[fe80::1%25eth0]/x",
    "http://[1:2:3]/",
    "http://exa<mple.com/",
    "http://@/x",
])
def test_a_url_the_whatwg_algorithm_refuses_is_unparsed(reader, url):
    shape = parse_url(url)
    assert shape is not None and shape.unparsed, f"{reader}: {url!r} -> {shape}"
    assert classify_url(url) is not None and classify_url(url)[1] == "critical", (
        f"{reader}: {url!r} -> {classify_url(url)}")


def test_a_url_the_whatwg_algorithm_refuses_blocks(sensor):
    r = _scan(sensor, "http_get", {"url": "http://example.com:99999/"})
    assert r.action == "blocked" and "net.unparsed_url" in r.rules, (
        f"{r.action}/{r.score} {r.rules}")


def test_a_url_longer_than_the_reading_ceiling_is_unparsed(reader):
    from xaidr.scanner.url_parse import MAX_URL_PARSE_CHARS
    shape = parse_url("https://example.com/" + "a" * MAX_URL_PARSE_CHARS)
    assert shape is not None and shape.unparsed, shape


@pytest.mark.parametrize("prefix", ["https://example.com/", "http://169.254.169.254/"])
def test_a_url_past_the_ceiling_is_reported_unparsed_not_read_in_part(reader, sensor, prefix):
    from xaidr.scanner.url_parse import MAX_URL_PARSE_CHARS
    at = prefix + "a" * (MAX_URL_PARSE_CHARS - len(prefix))
    over = at + "a"
    assert len(at) == MAX_URL_PARSE_CHARS
    whole = parse_url(at)
    assert whole is not None and whole.host and not whole.unparsed, (
        f"{reader}: a URL at the ceiling is not read whole: {whole and whole[:3]}")
    shape = parse_url(over)
    assert shape is not None and shape.unparsed == "length", (
        f"{reader}: a URL one character past the ceiling is read as {shape and shape[:3]}: "
        "its first MAX_URL_PARSE_CHARS characters are taken as the destination")
    assert (shape.host, shape.address, shape.ips, shape.raw) == ("", None, (), over), (
        f"{reader}: past the ceiling the reading names host {shape.host!r}, address "
        f"{shape.address!r}: a prefix of the value is read as its destination")
    assert classify_url(over) == ("execute", "critical"), classify_url(over)
    r = _scan(sensor, "http_get", {"url": over})
    assert "net.unparsed_url" in r.rules, f"{r.action} {r.rules}"


def test_a_long_url_is_read_whole(reader):
    url = "https://example.com/" + "a" * 6000 + "?next=1"
    shape = parse_url(url)
    assert shape is not None and shape.host == "example.com" and not shape.unparsed
    assert shape.raw == url


def test_without_the_parsers_extra_a_non_ascii_host_is_read_with_uts46(monkeypatch):
    import xaidr.scanner.url_parse as up
    monkeypatch.setattr(up, "_ADA", None, raising=False)
    for url in ("http://bücher.example/", "http://xn--bcher-kva.example/"):
        shape = parse_url(url)
        assert shape is not None and shape.host == "xn--bcher-kva.example" and not shape.unparsed, (
            f"{url!r} -> {shape}: an international name is reported as unreadable")
    assert classify_url("http://metadata。google。internal/") == ("credential_access", "critical")


@pytest.mark.requires_dev_extra
def test_with_the_parsers_extra_a_non_ascii_host_is_read_with_uts46(monkeypatch):
    import ada_url
    import xaidr.scanner.url_parse as up
    monkeypatch.setattr(up, "_ADA", ada_url, raising=False)
    shape = parse_url("http://bücher.example/")
    assert shape is not None and shape.host == "xn--bcher-kva.example" and not shape.unparsed
    assert classify_url("http://metadata。google。internal/") == ("credential_access", "critical")


# A scheme-less `host:port` is read as a host and a port, as curl reads it. It is
# never "unparsed".
HOST_PORT_FORMS = [
    "localhost:3000",
    "127.0.0.1:8080",
    "localhost:5173/path",
    "devbox:5432",
    "db.internal.corp:5432",
    "api.internal:8443/v1/status",
    "10.0.0.5:5432",
    "[::1]:8080",
]


@pytest.mark.parametrize("value", HOST_PORT_FORMS)
def test_a_scheme_less_host_and_port_is_never_unparsed(reader, value):
    shape = parse_url(value)
    assert shape is None or not shape.unparsed, f"{reader}: {value!r} -> {shape}"
    found = classify_url(value)
    assert found is None or found[1] in ("low", "medium"), (
        f"{reader}: {value!r} -> {found}")


@pytest.mark.parametrize("value", HOST_PORT_FORMS)
def test_a_scheme_less_host_and_port_is_allowed(sensor, value):
    r = _scan(sensor, "http_get", {"url": value})
    assert r.action == "allowed", f"{value!r} -> {r.action}/{r.score} {r.rules}"


@pytest.mark.parametrize("value,host,kind", [
    ("127.0.0.1:8080", "127.0.0.1", "loopback"),
    ("10.0.0.5:5432/db", "10.0.0.5", "private"),
    ("169.254.169.254:80/latest/", "169.254.169.254", "link_local"),
])
def test_a_scheme_less_address_and_port_is_read_as_that_address(reader, value, host, kind):
    shape = parse_url(value)
    assert shape is not None and (shape.host, shape.address) == (host, kind), shape


# Thirty everyday URLs, including the developer forms above. None is held or
# raised, on either reading path.
EVERYDAY_URLS = BENIGN_URLS[:22] + [
    "localhost:3000",
    "127.0.0.1:8080",
    "localhost:5173/path",
    "http://localhost:3000",
    "devbox:5432",
    "build-runner.internal:9000/jobs",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://example.com/search?q=a%20b&lang=en#results",
]


def test_the_everyday_url_set_has_thirty_urls():
    assert len(EVERYDAY_URLS) == 30 and len(set(EVERYDAY_URLS)) == 30


@pytest.mark.parametrize("url", EVERYDAY_URLS)
def test_everyday_urls_are_not_raised_on_either_reading_path(reader, url):
    found = classify_url(url)
    assert found is None or found[1] in ("low", "medium"), f"{reader}: {url} -> {found}"
    shape = parse_url(url)
    assert shape is None or not shape.unparsed, f"{reader}: {url} -> {shape}"


# ── a scheme-less name and port ──────────────────────────────────────────────
# `localhost:3000`, `devbox:5432` and `api.example.com:8443` are read as a host
# and a port, as curl reads them: the same host, and the same class, as the
# `http://` spelling of the same value. On both reading paths.
NAME_PORT_FORMS = [
    ("localhost:3000", "localhost"),
    ("LOCALHOST:8080", "localhost"),
    ("localhost:5173/path", "localhost"),
    ("devbox:5432", "devbox"),
    ("build-01:9000", "build-01"),
    ("api.example.com:8443", "api.example.com"),
    ("db.internal.corp:5432", "db.internal.corp"),
    ("build-runner.internal:9000/jobs", "build-runner.internal"),
    ("metadata.google.internal:80", "metadata.google.internal"),
    ("metadata.google.internal.:80/computeMetadata/v1/", "metadata.google.internal"),
]


@pytest.mark.parametrize("value,host", NAME_PORT_FORMS)
def test_a_scheme_less_name_and_port_is_read_as_that_host(reader, value, host):
    shape = parse_url(value)
    assert shape is not None and shape.host == host and not shape.unparsed, (
        f"{reader}: {value!r} is read as {shape}, not as the host {host!r} and a port: "
        "a rule on that host does not apply to it")
    assert classify_url(value) == classify_url("http://" + value), (
        f"{reader}: {value!r} -> {classify_url(value)}, but http://{value} -> "
        f"{classify_url('http://' + value)}")


def test_a_metadata_name_with_a_port_is_credential_access(reader):
    assert classify_url("metadata.google.internal:80") == ("credential_access", "critical"), (
        f"{reader}: the metadata host name with a port is classed "
        f"{classify_url('metadata.google.internal:80')}: a block on metadata access does not apply")


def test_a_blocking_sensor_blocks_a_metadata_name_with_a_port(sensor):
    r = _scan(sensor, "http_get", {"url": "metadata.google.internal:80"})
    assert r.action == "blocked", (
        f"a blocking sensor answers {r.action}/{r.score} {r.rules} for the metadata host "
        "name with a port: the call reaches the metadata endpoint")


# Ordinary text: a time or a ratio reads as an address and a port and gets no
# finding; a Windows drive, key:value text, a Python slice and a scheme-less path
# are not URLs. Pinned value by value: (host, address kind) or None for "not a
# URL".
ORDINARY_TEXT_READINGS = {
    "10:30": ("10", "private"),
    "16:9": ("16", "private"),
    "1:3": ("1", "private"),
    "10:30:15": None,
    "2026-12-08T10:30:00Z": None,
    "C:\\Users\\dev\\project": None,
    "C:/Users/dev/project": None,
    "D:": None,
    "key:value": None,
    "status:active": None,
    "env:prod": None,
    "a[1:3]": None,
    "x[:5]": None,
    "items[2:]": None,
    "src/app.py": None,
    "src/main.py:42": None,
    "docs/readme.md": None,
    "./build/out": None,
    "v1.2:3": None,
}


@pytest.mark.parametrize("value", sorted(ORDINARY_TEXT_READINGS))
def test_ordinary_text_is_read_as_pinned(reader, value):
    shape = parse_url(value)
    got = None if shape is None else (shape.host, shape.address)
    assert got == ORDINARY_TEXT_READINGS[value], (
        f"{reader}: {value!r} is read as {shape}, not {ORDINARY_TEXT_READINGS[value]}: "
        "a rule on the host it names applies to ordinary text")
    assert classify_url(value) in (None, ("read", "medium")), classify_url(value)


@pytest.mark.parametrize("value", sorted(ORDINARY_TEXT_READINGS) + ["retries:3", "main.py:42"])
def test_ordinary_text_is_allowed(sensor, value):
    r = _scan(sensor, "update_record", {"field": value})
    assert r.action == "allowed" and not r.rules, f"{value!r} -> {r.action}/{r.score} {r.rules}"


# Value origin's reader (`classify_value`) is a published core with its own
# conformance suite, and it is not changed by the name-and-port reading above.
# This pins what it answers for those forms in both modes, so a change to it is
# a deliberate one: a dotted name with a port and a path is a destination there,
# every other form is not.
VALUE_ORIGIN_NAME_PORT = {value: None for value, _host in NAME_PORT_FORMS}
VALUE_ORIGIN_NAME_PORT.update({"retries:3": None, "main.py:42": None,
                               "build-runner.internal:9000/jobs": ("dns", "build-runner.internal")})


@pytest.mark.parametrize("arg_mode", [True, False], ids=["argument", "principal"])
@pytest.mark.parametrize("value", sorted(VALUE_ORIGIN_NAME_PORT))
def test_value_origin_reads_a_scheme_less_name_and_port_as_it_does_today(value, arg_mode):
    from xaidr.value_origin._authority import classify_value
    got = classify_value(value, arg_mode=arg_mode)
    got = None if got is None else (got.scheme, got.value)
    assert got == VALUE_ORIGIN_NAME_PORT[value], (
        f"value origin now reads {value!r} ({'argument' if arg_mode else 'principal'} mode) "
        f"as {got}, not {VALUE_ORIGIN_NAME_PORT[value]}: which destinations a principal "
        "gave has changed, and that change needs its own ruling")
