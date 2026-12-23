"""The separator matcher answers by its first character, and gives the same separator
as trying every separator in turn, at every offset of a line and one past its end."""
import random

from xaidr.scanner.command_parse import _SEPARATORS, _match_separator


def _every_separator(text: str, i: int) -> str:
    for sep in _SEPARATORS:
        if text.startswith(sep, i):
            return sep
    if (text.startswith("&", i) and not text.startswith("&>", i)
            and not (i > 0 and text[i - 1] in "<>")):
        return "&"
    return ""


_PIECES = list("&|;\n\r<>#'\"\\$` a") + ["&&", "||", ";;", "|&", "&>", ">&", "<&", "\u2028", "\x00"]


def _lines():
    rng = random.Random(1221)
    yield ""
    for c in map(chr, range(0x80)):
        yield c
        yield "a" + c + c
    for _ in range(5_000):
        yield "".join(rng.choice(_PIECES) for _ in range(rng.randint(1, 24)))


def test_the_matcher_gives_the_separator_that_trying_each_gives():
    wrong = []
    for line in _lines():
        for i in range(len(line) + 1):
            got, want = _match_separator(line, i), _every_separator(line, i)
            if got != want:
                wrong.append((line, i, got, want))
    assert not wrong, (f"{len(wrong)} offsets split a line where the shell does not, or "
                       f"join two commands it runs apart, e.g. {wrong[:3]}")
