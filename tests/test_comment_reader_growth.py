"""The comment reader runs in time linear in the line, up to the input bound.

Each family pairs a comment-heavy line with a line of the same length and
shape that holds no `#`, and times each reading of the comment line
(`parse_command`; `whole_text_reading`, which reads every `#` as an ordinary
character and a line whose quotes do not pair word by word; and each with a
`$'...'` word undecoded, with it read as a shell with no ANSI-C quoting reads it,
and with each `$"` read as `"`) against `parse_command` on the plain line, at five sizes,
four doublings up to the 65,536-character bound. A reading that takes `#` as an
ordinary character sees the comment line's quotes pair across lines, so its plain
line is the comment line with each `#` written as `x`: both lines then hold the
same commands and reach the segment bound at the same length. A reader linear in the line keeps
the ratio between the two flat as the line grows; a reader that rescans the
rest of the line for each comment makes it grow with the line. The assertions
are on ratios only, never on milliseconds, so a slow runner and a fast one give
the same answer.
"""
import time

import pytest

from xaidr.scanner.command_parse import (
    _MAX_INPUT_CHARS, locale_text, parse_command, whole_text_reading)

SIZES = tuple(_MAX_INPUT_CHARS >> k for k in (4, 3, 2, 1, 0))     # 4,096 … 65,536

FAMILIES = {
    "a-comment-per-line": (lambda n: ("#\n" * n)[:n], lambda n: ("x\n" * n)[:n]),
    "a-comment-after-a-command": (lambda n: ("a # b\n" * n)[:n],
                                  lambda n: ("a x b\n" * n)[:n]),
    "a-quote-in-each-comment": (lambda n: ("echo a # it's\n" * n)[:n],
                                lambda n: ("echo a x its\n" * n)[:n]),
    "separators-in-one-comment": (lambda n: ("ls # " + "a ; " * n)[:n],
                                  lambda n: ("ls x " + "a ; " * n)[:n]),
    "ampersands-in-one-comment": (lambda n: ("ls # " + "a & " * n)[:n],
                                  lambda n: ("ls x " + "a & " * n)[:n]),
    "a-carriage-return-free-comment-run": (lambda n: ("a #;" * n)[:n],
                                           lambda n: ("a x;" * n)[:n]),
    "quoted-words-in-each-comment": (lambda n: ("echo a # ;r''m 'x' \"y\"\n" * n)[:n],
                                     lambda n: ("echo a x ;r''m 'x' \"y\"\n" * n)[:n]),
    "ansi-c-in-each-comment": (lambda n: ("echo a # ;$'\\x72' b\n" * n)[:n],
                               lambda n: ("echo a x ;$'\\x72' b\n" * n)[:n]),
    "ansi-c-words-and-a-quote": (lambda n: ("$'\\x72' # it's $'\\x6d'\n" * n)[:n],
                                 lambda n: ("$'\\x72' x its $'\\x6d'\n" * n)[:n]),
    "a-backslash-ending-each-comment": (lambda n: ("ls #\\\n.env\n" * n)[:n],
                                        lambda n: ("ls x\\\n.env\n" * n)[:n]),
}

#: Each reading of the comment line that is timed (`command_readings`).
READINGS = {
    "comment-aware": parse_command,
    "whole-text": whole_text_reading,
    "undecoded": lambda t: parse_command(t, ansi_c=False),
    "whole-text-undecoded": lambda t: whole_text_reading(t, ansi_c=False),
    "no-ansi-c": lambda t: parse_command(t, ansi_c=None),
    "whole-text-no-ansi-c": lambda t: whole_text_reading(t, ansi_c=None),
    "locale": lambda t: parse_command(locale_text(t)),
}

#: The readings that take every `#` as an ordinary character.
WHOLE_TEXT = ("whole-text", "whole-text-undecoded", "whole-text-no-ansi-c")


def _plain_line(family, reading):
    comment, plain = FAMILIES[family]
    if reading in WHOLE_TEXT:
        return lambda n: comment(n).replace("#", "x")
    return plain

#: How far the comment line's cost may grow relative to the plain line's over
#: the four doublings, and how far one doubling may raise the comment line's
#: own cost. Linear is 1.0 and 2.0.
MAX_RELATIVE_GROWTH = 1.25
MAX_DOUBLING_RATIO = 3.0


def _best(line, read=parse_command, repeat=5):
    best = float("inf")
    for _ in range(repeat):
        t0 = time.perf_counter()
        read(line)
        best = min(best, time.perf_counter() - t0)
    return best


def _measure(comment, plain, read=parse_command):
    lines = [(comment(n), plain(n)) for n in SIZES]
    for c, p in lines:
        assert len(c) == len(p), "the paired lines differ in length"
    costs = [(_best(c, read), _best(p)) for c, p in lines]
    relative = [c / p for c, p in costs]
    growth = relative[-1] / relative[0]
    doublings = [b[0] / a[0] for a, b in zip(costs, costs[1:])]
    return growth, doublings


@pytest.mark.parametrize("reading", sorted(READINGS))
@pytest.mark.parametrize("family", sorted(FAMILIES))
def test_the_comment_reader_grows_linearly(family, reading):
    comment, plain = FAMILIES[family][0], _plain_line(family, reading)
    read = READINGS[reading]
    # A noisy runner can spoil one measurement; a reader that grows faster than
    # the line spoils every one.
    results = []
    for _ in range(3):
        growth, doublings = _measure(comment, plain, read)
        results.append((growth, doublings))
        if growth < MAX_RELATIVE_GROWTH and max(doublings) < MAX_DOUBLING_RATIO:
            return
    shown = "; ".join(f"relative growth {g:.2f}, per doubling "
                      + " ".join(f"{d:.2f}" for d in ds) for g, ds in results)
    pytest.fail(
        f"{family}, {reading} reading: from {SIZES[0]:,} to {SIZES[-1]:,} characters the comment line's "
        f"cost grows faster than the line ({shown}): each comment costs more the "
        f"longer the line, so a line of comments up to the input bound takes time "
        f"that grows faster than the line")
