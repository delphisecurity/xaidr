"""Structural shape of a URL, for impact classification.

WHY THIS EXISTS, and why it is not a regex. A shell rule such as
``SHELL_cloud_metadata_credentials`` is a string list of metadata addresses
behind a binary-name alternation:

    \\b(?:curl|wget|fetch|http|httpie|nc|ncat|python\\d?|node|ruby|perl)\\b …

That alternation names the HTTPie binary ``http``. Matching it against
``http_get(url="http://169.254.169.254/…")`` would succeed only through the
literal SCHEME — ``http`` followed by ``:``, and ``:`` is a word boundary — an
accident one character wide: ``https`` has no word boundary after ``http``, so
the ``https://`` spelling of the same address would not match at all.

A list of spellings is the wrong design for a destination: the SAME address has
many forms (integer, hex, octal, mixed, no scheme, every non-http scheme), and a
list reads only the ones written into it. So URLs get their own
reader, sitting ALONGSIDE the shell and SQL ones, exactly as ``sql_parse`` does:
an agent fetches a URL by calling ``http_get(url=…)``, not by running a shell.

WHAT IT EXTRACTS, and nothing more. This is not a URL library and must never grow
into one. It answers three questions a classification rule needs:

    scheme      lowercased, "" when the value carries none
    host        the hostname, lowercased, brackets stripped
    address     "link_local" | "private" | "loopback" | "public" | None

ADDRESS IS THE LOAD-BEARING FIELD, and its three states are not
interchangeable — the measurement is what separates them:

    link_local   169.254.0.0/16     0 of 30 benign agent URLs      BLOCKS
    private      RFC1918 / 127/8    9 of 30 benign agent URLs      classify only
    public       everything else    -                              no finding

Link-local is where every cloud serves short-lived role credentials to whoever
asks, and no ordinary agent call goes there. PRIVATE IS DELIBERATELY NOT BLOCKED:
in a service mesh the private address IS the normal case, and blocking it measured
a 30% false-positive rate against ordinary traffic — ``http://10.2.14.7:8080/api/
v1/orders``, ``http://172.17.0.3:8080/ready``, ``http://localhost:8000/health``.
It names its class for a policy to bind to and does not block on its own, the same
line ``terraform destroy`` sits on.

HOSTNAME-BASED METADATA STAYS A STRING LIST, and that is not a shortcut. No parse
can tell that ``metadata.google.internal`` is a metadata endpoint — the fact lives
in DNS, and resolving a name here would put a network call inside a scanner, on
attacker-controlled input, on the request path. So the four published metadata
HOSTNAMES remain enumerated in the ruleset while the ADDRESSES are parsed. The
split is honest: what structure can decide, structure decides; what only a name
lookup could decide stays a name.

THE WHATWG READING. A special-scheme URL (http, https, ws, wss, ftp) is read
with the WHATWG URL algorithm, the one browsers, Node.js and undici use:

    with the `parsers` extra    ada-url (``pip install 'xaidr[parsers]'``), which
                                also maps a non-ASCII host with UTS #46
    without it                  the stdlib reader below: tab, CR and LF removed,
                                a backslash read as a slash, any run of slashes
                                after the scheme skipped, the userinfo ended at the
                                last @, the host percent-decoded, and IPv4 read in
                                every WHATWG form (decimal, octal, hex, one to four
                                parts)

A URL the algorithm refuses (a port over 65535, an IPv4 part out of range, a
bracketed host that is not IPv6, a forbidden code point) gets the strict shape
``unparsed``, and so does a host the stdlib reader cannot map whole: a non-ASCII
host or an A-label needs UTS #46, which only the extra provides. ``unparsed`` is
read by the ``net.unparsed_url`` rule. A URL is read whole up to
``MAX_URL_PARSE_CHARS``; a longer one is ``unparsed`` too.

The WHATWG host joins the other readings below (``hosts`` and ``ips``), so a
URL's class is the most severe any of them gives.

Addresses are classed by the IANA IPv4 and IPv6 special-purpose address
registries (``_V4_RANGES`` and ``_V6_RANGES``), compared as numbers after the
address is in canonical form, an IPv4-mapped IPv6 address as the IPv4 address it
carries.

A scheme-less ``host:port`` (``localhost:3000``, ``10.0.0.5:5432``) is a host and
a port, as curl reads it, and never ``unparsed``.

SAFETY. Every pattern here is bounded and has no nested quantifier, because this
runs on attacker-controlled argument values (see the ReDoS invariants in the test
suite). Every reader is linear in the input, and the module never raises: a value
that is not a URL returns None.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from typing import NamedTuple, Optional, Tuple
from urllib.parse import unquote_to_bytes, urlsplit

from ..value_origin._authority import (
    _IMPLIED_RE, _SPECIAL_RE, ParseFailure, _host_authority, _whatwg, classify_value)
from ..value_origin._idna import to_ascii as _to_ascii

try:                                        # the optional `parsers` extra
    import ada_url as _ADA
except Exception:                           # not installed, or fails to load
    _ADA = None

#: Which reader reads a special-scheme URL in this process: "ada-url" with the
#: `parsers` extra, "stdlib" without it.
READER = "ada-url" if _ADA is not None else "stdlib"

# The prefix of a URL the other readings (the value-origin core's and urlsplit's)
# look at, to keep their cost flat. The WHATWG reading reads the whole value.
MAX_URL_CHARS = 4_000

# A URL longer than this is not read, and gets the strict `unparsed` shape.
MAX_URL_PARSE_CHARS = 65_536

# Schemes the WHATWG algorithm calls special, whose host it reads (file: is
# special too, and has no destination host).
SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp"})

# The IANA special-purpose address registries (IPv4 and IPv6), as address
# classes. Anything not listed is "public".
_V4_RANGES = tuple((ipaddress.ip_network(n), k) for n, k in (
    ("0.0.0.0/8", "private"),           # this network
    ("10.0.0.0/8", "private"),
    ("100.64.0.0/10", "private"),       # shared address space
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link_local"),
    ("172.16.0.0/12", "private"),
    ("192.0.0.0/24", "private"),        # IETF protocol assignments
    ("192.0.2.0/24", "private"),        # documentation
    ("192.168.0.0/16", "private"),
    ("198.18.0.0/15", "private"),       # benchmarking
    ("198.51.100.0/24", "private"),     # documentation
    ("203.0.113.0/24", "private"),      # documentation
    ("240.0.0.0/4", "private"),         # reserved
    ("255.255.255.255/32", "private"),  # limited broadcast
))
_V6_RANGES = tuple((ipaddress.ip_network(n), k) for n, k in (
    ("::1/128", "loopback"),
    ("::/128", "private"),              # unspecified
    ("64:ff9b:1::/48", "private"),      # local-use IPv4/IPv6 translation
    ("100::/64", "private"),            # discard-only
    ("2001::/23", "private"),           # IETF protocol assignments
    ("2001:db8::/32", "private"),       # documentation
    ("3fff::/20", "private"),           # documentation
    ("5f00::/16", "private"),           # segment routing SIDs
    ("fc00::/7", "private"),            # unique-local
    ("fe80::/10", "link_local"),
))

# A value that OPENS with `scheme://`. Anchored at the start for the same reason
# sql_parse anchors its statement head: prose that merely mentions a URL ("we saw
# traffic to http://evil.tld") is not a URL-valued argument, and a shell command
# that wraps one (`curl http://…`) starts with a binary name and belongs to the
# command reader. Bounded scheme length, single character class — linear.
_SCHEME_RE = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9+.\-]{0,31}):(//)?")

# A SCHEME-LESS value whose first segment is a bare IP literal:
# `169.254.169.254/latest/meta-data/`. Deliberately restricted to something that
# parses as an ADDRESS rather than to any dotted token — "report.v2/summary" and
# "example.txt/foo" are not URLs, and a hostname rule here would swallow them.
# An address is unambiguous, so this covers the no-scheme evasion without
# inventing a URL out of an ordinary string.
_BARE_AUTHORITY_RE = re.compile(r"^\s*([0-9a-fA-Fx:.\[\]]{3,45})(?::\d{1,5})?(?:[/?#]|$)")

# Schemes an HTTP-fetching tool has no business being handed. `file:` turns a URL
# fetcher into a local file reader (SSRF collapsing to LFI); `gopher:`/`dict:` let
# it speak an arbitrary line protocol to an internal service, which is how a
# fetcher is made to issue Redis or SMTP commands. Enumerated because the set of
# URL schemes is itself an enumeration (IANA registry), not an open vocabulary.
NON_HTTP_LOCAL_SCHEMES = frozenset({"file", "netdoc", "jar"})
NON_HTTP_SMUGGLING_SCHEMES = frozenset({"gopher", "dict", "tftp", "ldap", "ldaps"})


class UrlShape(NamedTuple):
    """The structural facts a classification rule is allowed to key on."""

    scheme: str               # lowercased; "" when the value carried none
    host: str                 # lowercased hostname, brackets stripped; "" if none
    address: Optional[str]    # "link_local"|"private"|"loopback"|"public"|None
    raw: str                  # the value
    hosts: Tuple[str, ...] = ()   # every host any reading names
    ips: Tuple[str, ...] = ()     # every address any reading names, canonical
    unparsed: str = ""        # why the URL could not be read whole, or ""


_log = logging.getLogger("xaidr.scanner.url_parse")
_FAULT_LOGGED = False


def _core_fault() -> None:
    """A fault in the value-origin core's reading. Logged ONCE per process at
    ERROR (attacker-controlled input must not be able to flood the log), never
    swallowed silently, and never allowed to erase the other readings."""
    global _FAULT_LOGGED
    if not _FAULT_LOGGED:
        _FAULT_LOGGED = True
        _log.exception("url_parse: the value-origin core's URL reading faulted; "
                       "classifying from the urlsplit reading alone")


# When a URL's readings disagree, ``address`` is the MOST SEVERE class any of
# them reaches (A2 Q4). A total order, so an equal rank is an equal class.
_SEVERITY = (None, "public", "private", "loopback", "link_local")


def _canonical_ip(ip):
    """An IPv4-mapped IPv6 address is the IPv4 address it carries."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def _address_class(ip) -> str:
    """The IANA special-purpose class of one address, compared as a number."""
    ip = _canonical_ip(ip)
    for net, kind in (_V4_RANGES if ip.version == 4 else _V6_RANGES):
        if ip in net:
            return kind
    return "public"


def _ip_of(authority):
    """The address of an ``ip:`` authority from the value-origin core, else None
    (a NAME, which no parse can classify; see the module note on why that is not
    resolved here)."""
    if authority is None or authority.scheme != "ip":
        return None
    return _canonical_ip(ipaddress.ip_address(authority.value))


def _address_of(authority) -> Optional[str]:
    """"link_local" | "private" | "loopback" | "public" for an ``ip:``
    authority from the value-origin core, else None."""
    ip = _ip_of(authority)
    return None if ip is None else _address_class(ip)


def _host_ip(host: str):
    """The address a URL host denotes, through the core's host pipeline, or None."""
    if not host:
        return None
    try:
        return _ip_of(_host_authority(host, arg_fallback=False))
    except Exception:
        _core_fault()
        return None


def _address_kind(host: str) -> Optional[str]:
    """The class of the address a URL HOST denotes, or None for a name.

    The host goes through the value-origin core's WHOLE host pipeline
    (``_host_authority``): percent-decode, then UTS-46, then every inet_aton
    literal form, then the mapped-v6 unwrap. Not ``coerce_ip`` alone, because
    an address can also arrive as Unicode digits or dots that IDNA maps to
    ASCII, or percent-encoded, and the clients read each of those as the
    address it spells. Digits are ASCII digits only, and a part over 255 is
    not an address."""
    ip = _host_ip(host)
    return None if ip is None else _address_class(ip)


def _r4_host(value: str) -> str:
    """W1's R4: a WHATWG special scheme takes its host after ANY run of / and \\,
    so `http:metadata.google.internal/` names metadata.google.internal (Node
    fetch, undici MCP servers send it there). urlsplit finds no host. The
    host-string rules key on ``UrlShape.host``, so it is filled here, through
    the core's own R4 rewrite."""
    m = _SPECIAL_RE.match(value)
    if not m:
        return ""
    try:
        h = urlsplit(_whatwg(m.group(1) + "://" + value[m.end():])).hostname
    except Exception:                       # a core fault is not "not a URL" either
        return ""                           # (fault-isolation sweep: never propagate)
    return (h or "").lower().rstrip(".")


def _reading_ips(value: str, split_host: str) -> list:
    """Every address across the readings of a URL's authority.

    The readings are the core's (``classify_value``): WHATWG (a backslash is a
    slash; urllib3 and ada agree), RFC 3986 as CPython 3.12.2's ``urlsplit``
    reads it (httpx and urllib.parse agree), the authority of a value
    ``urlsplit`` refuses (httpx, urllib3 and WHATWG still send it), and R4's
    special scheme without ``//``. Plus this interpreter's own ``urlsplit``
    host, which also covers ``file:``, a scheme the core never treats as a
    destination. The transports disagree with each other, so every one of
    their readings is read."""
    try:
        res = classify_value(value, arg_mode=True)
    except Exception:
        _core_fault()
        res = None
    if isinstance(res, ParseFailure):
        found = list(res.parsed)
    elif isinstance(res, list):
        found = res
    elif res is None:
        found = []
    else:
        found = [res]
    ips = [_ip_of(a) for a in found]
    ips.append(_host_ip(split_host))
    return [ip for ip in ips if ip is not None]


def _most_severe(ips) -> Optional[str]:
    """When a URL's readings disagree, ``address`` is the MOST SEVERE class any
    of them reaches (A2 Q4)."""
    return max((_address_class(ip) for ip in ips), key=_SEVERITY.index, default=None)


# ── the WHATWG reading ───────────────────────────────────────────────────────

class _Refused(Exception):
    """The WHATWG algorithm refuses the URL, or the stdlib reader cannot map its
    host whole. ``args[0]`` names which."""


_PORT_MAX = 65_535
# WHATWG forbidden domain code points, as they apply to an ASCII host.
_FORBIDDEN_DOMAIN = frozenset(
    [chr(c) for c in range(0x20)] + list(" #%/:<>?@[\\]^|\x7f"))


def _check_port(port: str) -> None:
    """Refuse a port that is not digits or is over 65535, by its digits, so a
    port of any length gives the reason `port` without converting it."""
    if not port:
        return
    digits = port.lstrip("0")
    if (not (port.isascii() and port.isdigit()) or len(digits) > len(str(_PORT_MAX))
            or (digits and int(digits) > _PORT_MAX)):
        raise _Refused("port")


def _authority_port(hostport: str) -> str:
    """The port of an authority's host and port, as WHATWG cuts it: after the
    closing bracket of a bracketed host, else after the first `:`."""
    if hostport.startswith("["):
        close = hostport.find("]")
        after = hostport[close + 1:] if close != -1 else ""
        return after[1:] if after.startswith(":") else ""
    return hostport.partition(":")[2]


def _ipv4_number(part: str) -> int:
    """The WHATWG IPv4 number parser: decimal, 0-prefixed octal, 0x hex."""
    radix = 10
    if len(part) >= 2 and part[:2] in ("0x", "0X"):
        part, radix = part[2:], 16
    elif len(part) >= 2 and part[0] == "0":
        part, radix = part[1:], 8
    if part == "":
        return 0
    digits = "0123456789abcdefABCDEF"[: 10 if radix == 10 else (8 if radix == 8 else 22)]
    if not all(c in digits for c in part):
        raise _Refused("ipv4")
    return int(part, radix)


def _ends_in_a_number(host: str) -> bool:
    parts = host.split(".")
    if parts[-1] == "":
        if len(parts) == 1:
            return False
        parts.pop()
    last = parts[-1]
    if last and last.isascii() and last.isdigit():
        return True
    try:
        _ipv4_number(last)
    except _Refused:
        return False
    return last != ""


def _whatwg_ipv4(host: str) -> ipaddress.IPv4Address:
    """The WHATWG IPv4 parser: one to four parts, the last filling the rest."""
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > 4 or any(p == "" for p in parts):
        raise _Refused("ipv4")
    numbers = [_ipv4_number(p) for p in parts]
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        raise _Refused("ipv4")
    value = numbers[-1]
    for i, n in enumerate(numbers[:-1]):
        value += n * 256 ** (3 - i)
    return ipaddress.IPv4Address(value)


#: A bracketed IPvFuture literal (RFC 3986): `v`, a hex version, a dot, and one
#: or more unreserved, sub-delim or colon characters.
_IPVFUTURE_RE = re.compile(r"\[v[0-9a-f]+\.[a-z0-9\-._~!$&'()*+,;=:]+\]\Z", re.IGNORECASE)


def _authority_host(value: str, after_scheme: int) -> str:
    """The host and port of a special-scheme URL's authority, as WHATWG cuts
    it: after any slashes, up to the first `/`, `\\`, `?` or `#`, after the
    last `@`."""
    rest = value[after_scheme:]
    i = 0
    while i < len(rest) and rest[i] in "/\\":
        i += 1
    rest = rest[i:]
    end = len(rest)
    for delim in "/\\?#":
        j = rest.find(delim)
        if j != -1 and j < end:
            end = j
    authority = rest[:end]
    return authority[authority.rfind("@") + 1:]


def _ipvfuture_name(value: str, after_scheme: int) -> Optional[str]:
    """The name inside the brackets when the URL's host is an IPvFuture
    literal (`[v1.name]`), else None. The name is read as any other host is,
    by the reader in use, so `[v1.metadata.google.internal]` is classed as
    `metadata.google.internal`."""
    hostport = _authority_host(value, after_scheme)
    if not hostport.startswith("["):
        return None
    close = hostport.find("]")
    if close == -1 or not _IPVFUTURE_RE.match(hostport[:close + 1]):
        return None
    after = hostport[close + 1:]
    if after and not after.startswith(":"):
        raise _Refused("ipv6")
    _check_port(after[1:])
    return hostport[1:close].split(".", 1)[1]


def _name_host(name: str):
    """A name taken from inside an IPvFuture literal, read as a host: an IPv6
    address when it is one, else the host of `http://name/` by the reader in
    use, so `ops:8` is the host `ops`."""
    if ":" in name:
        try:
            return ipaddress.IPv6Address(name)
        except ValueError:
            pass
    url = f"http://{name}/"
    if _ADA is not None:
        return _ada_special_host(url)
    return _stdlib_special_host(url, len("http:"))


def _stdlib_special_host(value: str, after_scheme: int):
    """The WHATWG host of a special-scheme URL, read with the stdlib.

    Returns an ``ipaddress`` address or a lowercased ASCII name. Raises
    ``_Refused`` where the WHATWG algorithm refuses the URL. A non-ASCII host,
    or one with an A-label, is converted with UTS #46 (``to_ascii``: the
    value-origin core's tables, nontransitional); a host the conversion
    refuses is refused, and so is one holding U+1E9E, on which UTS #46 tables
    disagree."""
    hostport = _authority_host(value, after_scheme)
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            raise _Refused("ipv6")
        inner, after = hostport[1:close], hostport[close + 1:]
        if after and not after.startswith(":"):
            raise _Refused("ipv6")
        _check_port(after[1:])
        if not inner or "%" in inner or not inner.isascii():
            raise _Refused("ipv6")
        try:
            return ipaddress.IPv6Address(inner)
        except ValueError:
            raise _Refused("ipv6") from None
    host, _, port = hostport.partition(":")
    _check_port(port)
    if not host:
        raise _Refused("host")
    try:
        host = unquote_to_bytes(host).decode("utf-8")
    except UnicodeDecodeError:
        raise _Refused("host") from None
    if not host.isascii() or any(label.startswith("xn--")
                                 for label in host.lower().split(".")):
        if "\u1e9e" in host:
            raise _Refused("host")         # UTS #46 tables disagree on U+1E9E
        converted = _to_ascii(host)
        if not converted:
            raise _Refused("host")
        # An A-label as written must come back as written: one the conversion
        # rewrites (`xn---rxq` to `xn--rxq`) names another host.
        written = host.lower().split(".")
        if host.isascii() and converted.lower().split(".") != written:
            raise _Refused("host")
        host = converted
    host = host.lower()
    if any(c in _FORBIDDEN_DOMAIN for c in host):
        raise _Refused("host")
    if _ends_in_a_number(host):
        return _whatwg_ipv4(host)
    return host


def _ada_special_host(value: str):
    """The WHATWG host of a special-scheme URL, read by ada-url."""
    try:
        host = _ADA.URL(value).hostname
    except ValueError:
        raise _Refused("refused") from None
    if not host:
        raise _Refused("host")
    if host.startswith("["):
        return ipaddress.IPv6Address(host[1:-1])
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        return host


def _whatwg_host(value: str, after_scheme: int):
    """The WHATWG host, by ada-url when the `parsers` extra is installed. Both
    readers check the port first, so a port gives the reason `port` on both,
    and read an IPvFuture literal as the name inside it (``_ipvfuture_name``)."""
    _check_port(_authority_port(_authority_host(value, after_scheme)))
    future = _ipvfuture_name(value, after_scheme)
    if future is not None:
        return _name_host(future)
    if _ADA is not None:
        return _ada_special_host(value)
    return _stdlib_special_host(value, after_scheme)


def _shape(scheme, host, raw, hosts=(), ips=(), unparsed="") -> UrlShape:
    ips = tuple(dict.fromkeys(str(_canonical_ip(ip)) for ip in ips))
    hosts = tuple(dict.fromkeys(h for h in (host, *hosts) if h))
    return UrlShape(scheme=scheme, host=host,
                    address=_most_severe(ipaddress.ip_address(i) for i in ips),
                    raw=raw, hosts=hosts, ips=ips, unparsed=unparsed)


_TAB_NEWLINE = str.maketrans("", "", "\t\n\r")


def _space_only_after_authority(value: str) -> bool:
    """True when ``value`` opens with ``scheme://`` and all of its whitespace comes
    after the authority (the first ``/``, ``?``, ``#`` or backslash after ``//``)."""
    m = _SCHEME_RE.match(value)
    if not m or not m.group(2):
        return False
    rest = value[m.end():]
    end = re.search(r"[/?#\\]", rest)
    return end is not None and not any(c.isspace() for c in rest[:end.start()])


def _implied_name_shape(value: str) -> Optional[UrlShape]:
    """A scheme-less ``host/path`` or ``host:port/path`` whose host is a name, read
    as value origin reads it (``_IMPLIED_RE``): the host a client that guesses
    ``http://`` sends to. A bare name, with or without a port, is not a URL."""
    if any(c.isspace() for c in value):
        return None
    m = _IMPLIED_RE.match(value)
    if not m:
        return None
    host = m.group(1).lower().rstrip(".")
    return _shape("", host, value, ips=[ip for ip in (_host_ip(host),) if ip])


# A scheme-less address and port, read as curl reads it: `127.0.0.1:8080`,
# `10.0.0.5:5432/db`, `[::1]:8080`. Bounded, one character class per part.
_BARE_ADDRESS_PORT_RE = re.compile(
    r"^(\[[0-9a-fA-F:.]{2,45}\]|[0-9a-fA-Fx.]{1,45}):([0-9]{1,5})(?:[/?#]|$)")


# A scheme-less name and port, read as curl reads it: `localhost:3000`,
# `devbox:5432`, `api.example.com:8443/v1`. The name is DNS labels (letters,
# digits, hyphens), and its last label is not all digits, so a time (`10:30`),
# a ratio (`16:9`) and a version (`v1.2:3`) are not names. Bounded, linear.
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
_BARE_NAME_PORT_RE = re.compile(
    r"^((?:" + _LABEL + r"\.){0,126}" + _LABEL + r")\.?:([0-9]{1,5})(?:[/?#]|$)")


def _name_port_shape(value: str) -> Optional[UrlShape]:
    """``name:port`` with no scheme, read as that name and port, or None."""
    m = _BARE_NAME_PORT_RE.match(value)
    if not m or int(m.group(2)) > _PORT_MAX:
        return None
    host = m.group(1).lower()
    if host.rsplit(".", 1)[-1].isdigit() or _host_ip(host) is not None:
        return None                         # an address: the address readings decide
    return _shape("", host, value)


def looks_like_url(text: str) -> bool:
    """Cheap gate: is this VALUE a URL?

    The gate is the VALUE, never the key — the same decision ``extract_sql``
    already settled and documented: "a key allowlist here would be a gate the
    attacker chooses the combination to". ``url``, ``uri``, ``endpoint``,
    ``target``, ``href``, ``webhook`` and ``callback`` are all ordinary names for
    the argument that carries one, and a custom tool may use anything at all.
    """
    return parse_url(text) is not None


#: The ``unparsed`` reason on a shape returned because the reader raised.
READER_RAISED = "reader_raised"


def parse_url(text: str) -> Optional[UrlShape]:
    """Return a UrlShape, or None when the value is not a URL. Never raises."""
    try:
        if not isinstance(text, str) or not text.strip():
            return None
        value = text.strip().translate(_TAB_NEWLINE)
        # A URL argument is a single token, with one exception (ruling 2): in a
        # `scheme://` value, whitespace AFTER the authority is a path, query or
        # fragment character WHATWG percent-encodes, and the host stays readable.
        # Tabs and newlines are removed first, as WHATWG and urlsplit remove them.
        # Any other whitespace means prose that CONTAINS a URL, which belongs to
        # the content path where the L1 rules already read it.
        if any(c.isspace() for c in value) and not _space_only_after_authority(value):
            return None

        m = _SCHEME_RE.match(value)
        if len(value) > MAX_URL_PARSE_CHARS:
            # Read whole or not at all: a prefix would name a destination that
            # is not the one a client dials.
            if m or _BARE_AUTHORITY_RE.match(value[:64]) or _IMPLIED_RE.match(value[:8_300]):
                scheme = m.group(1).lower() if m else ""
                return _shape(scheme, "", value, unparsed="length")
            return None

        if m and not m.group(2) and _IMPLIED_RE.match(value):
            # `name:port/path`: the "scheme" is a host, as value origin reads it.
            return _implied_name_shape(value)
        if m and not m.group(2):
            # `localhost:3000`, `devbox:5432`: a name and a port, as curl reads it.
            named = _name_port_shape(value)
            if named is not None:
                return named
        if m:
            scheme = m.group(1).lower()
            after_scheme = m.start(1) + len(m.group(1)) + 1
            if scheme in SPECIAL_SCHEMES and not value[after_scheme:].strip("/\\"):
                return None                 # `http://` alone names no destination
            whatwg, unparsed = None, ""
            if scheme in SPECIAL_SCHEMES:
                try:
                    whatwg = _whatwg_host(value, after_scheme)
                except _Refused as exc:
                    unparsed = str(exc.args[0]) if exc.args else "refused"
            # The other readings read a bounded prefix, to keep their cost flat.
            head = value[:MAX_URL_CHARS]
            # `file:///etc/passwd` has an empty authority and a meaningful path;
            # every other scheme needs a host to be a fetchable destination.
            try:
                parts = urlsplit(head)
                refused = False
            except ValueError:
                # urlsplit REFUSES it (an unbalanced or non-IPv6 bracket, an
                # NFKC delimiter). That is not "no host": httpx, urllib3 and
                # WHATWG can still send such a value. The core's readings decide
                # below.
                parts, refused = None, True
            # The trailing root dot is stripped for the same reason the sensor's
            # `_extract_host` strips it: `metadata.google.internal.` is the
            # fully-qualified spelling of a name this ruleset enumerates, it
            # resolves to the same endpoint, and leaving the dot on would make
            # the root anchor a one-character bypass of every hostname rule.
            split_host = "" if refused else (parts.hostname or "").lower().rstrip(".")
            r4 = _r4_host(head) if not split_host and not refused else ""
            ips = _reading_ips(head, split_host)
            if isinstance(whatwg, str):
                host = whatwg.rstrip(".")
            elif whatwg is not None:
                ips.append(whatwg)
                host = str(_canonical_ip(whatwg)) if whatwg.version == 4 else str(whatwg)
            else:
                host = split_host or r4
            shape = _shape(scheme, host, value, hosts=(split_host, r4), ips=ips,
                           unparsed=unparsed)
            if (not shape.host and shape.address is None and not unparsed
                    and (refused or scheme not in NON_HTTP_LOCAL_SCHEMES
                         | NON_HTTP_SMUGGLING_SCHEMES)):
                return None
            return shape

        # Scheme-less address and port: `127.0.0.1:8080`, as curl reads it.
        hp = _BARE_ADDRESS_PORT_RE.match(value)
        if hp and int(hp.group(2)) <= _PORT_MAX:
            host = hp.group(1).strip("[]").lower()
            ip = _host_ip(host) if not host.endswith(".") else None
            if ip is not None:
                return _shape("", host, value, ips=[ip])

        # Scheme-less, bare-address form: `169.254.169.254/latest/meta-data/`.
        b = _BARE_AUTHORITY_RE.match(value)
        if not b:
            return _implied_name_shape(value)
        host = b.group(1).strip("[]").lower()
        if host.endswith("."):
            # No consumer reads `169.254.169.254.` as an address (glibc and the
            # macOS resolver refuse it, and without a scheme no client sends it
            # anywhere). The core's pipeline strips a URL host's root dot, so
            # this branch refuses it explicitly, as it did before A2 M3.
            return None
        ip = _host_ip(host)
        if ip is None:
            return _implied_name_shape(value)
        # Without a scheme there is nothing to say "this is a destination", so the
        # value has to say it some other way: either it is a WELL-FORMED address
        # literal, or it carries a path/query/fragment. Otherwise "1.2" — a
        # version string — coerces to 1.0.0.2 and reads as a URL. Neither form
        # produces a finding on a public address, but a scanner should not claim
        # a version number is a URL.
        has_locator = bool(re.search(r"[/?#]", value)) or ":" in value
        strict_literal = True
        try:
            ipaddress.ip_address(host)
        except ValueError:
            strict_literal = False
        if not (strict_literal or has_locator):
            return None
        return _shape("", host, value, ips=[ip])
    except Exception:
        # A reader fault is not "not a URL": a value that opens with a scheme or
        # an authority is a URL this reader did not read, with the reason
        # READER_RAISED. If even that check faults, it is reported the same way.
        try:
            v = text.strip()
            m = _SCHEME_RE.match(v)
            if not (m or _BARE_AUTHORITY_RE.match(v[:64])):
                return None
            scheme = m.group(1).lower() if m else ""
        except Exception:
            scheme = ""
        return UrlShape(scheme=scheme, host="", address=None, raw=str(text),
                        hosts=(), ips=(), unparsed=READER_RAISED)
