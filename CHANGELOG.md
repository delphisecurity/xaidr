# Changelog

Entries are added as changes land. The release notes in the release commit body
still reconcile against the whole range (docs/releasing.md, step 1).

## Unreleased

- A shell comment starts at a `#` at the start of the input or straight after a
  plain space, tab or newline, and runs to the next newline. A `#` anywhere else
  (after any other whitespace character, inside `${...}`, `$(...)` or
  backticks, inside quotes) is ordinary text. The splitter and the tokenizer
  take this one decision. Comment text is also split on `;`, `&&`, `||`, `|`
  and `&`, and each command after a separator is read and classed: as the
  shell reads a line (quotes, backslash escapes and ANSI-C quoting) when its
  quotes pair up, and with its quotes literal otherwise. A class from comment
  text never lowers the call's tier. `ParsedCommand.commented` marks such a
  segment. A run of `&`-joined commands is also read as one command line.
- Every command line is also read whole with `#` as an ordinary character:
  quotes and line continuation read as in a line with no comment
  (`whole_text_reading`). The classifier, the structural findings and the
  content rules read it too, and the strictest reading wins. When its quotes
  do not pair up, this reading is taken word by word, and its class is capped
  as any degraded reading's is. Whether a line can be read is decided by the
  comment-aware reading alone, so `rm -rf build/ # don't keep it` is allowed
  with no finding.
- A `$'...'` word is read both decoded and as written, with its quotes taken
  out and its escapes kept, in every reading of a command line: with no
  comment, in comment text and in list items (`command_readings`). The
  stricter reading wins, for the class and for the findings, and the structural
  findings take the same readings of such a word as the classifier
  (`undecoded_modes`). A line that also
  holds an escaped quote is read, too, as a shell with no ANSI-C quoting reads
  it, where a backslash does not keep a quote from closing the word.
- A call could not be read in two cases (`shell.over_cap`): a string under
  `command`, `cmd`, `shell` or `script` at the top level of the arguments holds
  a quote that never closes, outside a comment, where a `$'...'` word with no
  closing quote of its own is read as a `'...'` word, in which a backslash does
  not escape a quote (so the quote in `echo $'\'` closes); or an input is past a
  size bound, in the line itself or in a payload of it. Every other reading is
  derived from the text: a payload of `sh -c` and the like, a line of a list, a
  value under a nested key, comment text, a decoded or canonical line. One that
  cannot be read gives its class and is no finding by itself, and neither is a
  heredoc with no terminator line or a backslash that ends a line
  (`tests/test_derived_readings.py`).
- A separator after a backslash is text at every payload depth and in comment
  text, so the payload of `sh -c 'find . -exec wc -l {} \;'` is read whole.
- For each command line, at any nesting depth, the content rules read the line
  of each reading the class rules make of it (`reading_lines`,
  `ParsedCommand.line`), its commands joined by their separators with single
  spaces. A string at the top level of the arguments is also read as written;
  one under a nested key is also read in its container's printed form. In such
  a line each word spelled with quotes or escapes (`$'...'`, `$"..."`, `'...'`,
  `"..."`, a backslash before a character other than a newline) is written
  plain in its place, so a redirection or a process substitution stays where
  the line has it. A quoted span that holds a space or shell syntax keeps its
  quotes, and a backslash before a newline inside a word stays as written.
  `tests/test_list_item_lines.py` asserts that a corpus command, spaced with
  tabs or on a second line, is answered as strictly under a nested key as under
  a top-level one (an open quote counts at the top level alone), and
  `tests/test_spelled_words.py` asserts that a line with a spelled word reads
  as strictly as the line with that word plain, before and inside a process
  substitution and on both sides of a pipe.
- The canonicalization stage also reads a `$'...'` word as written, in comment
  text and in the whole text, so such a word in the command position is an
  unresolved verb (`canon.unresolved_verb`).
- A `$"..."` word is read both as written and as the plain double-quoted word
  (`locale_text`), in every reading of a command line and by the content rules.
  The stricter reading wins.
- An argument list under a shell key is read as its words, as one command line
  joined with single spaces (with its quotes read literally, and as the shell
  reads them, also when they do not pair up), and each item that holds
  whitespace as a line of its own, with its quotes as written. The strictest of
  these readings wins, for the action, the class and the tier, and a list whose
  joined line is past a size bound carries `shell.over_cap`. In the
  separate-words reading, an item that is a separator (`;`, `&&`, `||`, `|`,
  `&`) ends the command before it, so a later operand is read as an operand of
  the later command. A separator inside an item, or as an item of its own,
  separates commands in the joined line. A quote that does not pair up in one
  of a list's lines gives that line's class and is no finding by itself, so
  `["sh -c 'make docs'"]` and an item with an apostrophe are allowed. An
  unresolved variable is a finding where it is the command of the joined line,
  and not where it starts an argument (`["echo", "$HOME is home"]`). A list
  nested in a list under a shell key is read the same way.
- A string under `args` or `code` whose quotes do not pair up is read with its
  quotes taken literally and as written, with every reading of it (comment
  text included); the strictest wins, for the class and the tier as for the
  action.
- A command line one of whose readings gives no class keeps the default class
  (`unknown`, `medium`; rule `shell.without_class`) when another gives a lower
  one, and so does a value read as several lines when one of its lines gives
  no class. A class at or above the default tier keeps its own name, at every
  nesting depth, and so does a class the call's own arguments raise to that
  tier: the default class wins no tie.
- The content rules also read the command line a list (or tuple) forms, its
  items joined with single spaces, after the tool name, as they read the
  argument text: for a list under `command`, `cmd`, `script`, `args`, `shell`
  or `code` at any depth, and for a bare list or tuple given as the whole
  arguments. The stricter result wins.
- Any `collections.abc.Mapping` is read as a dictionary, at the top level and
  nested: `MappingProxyType`, `UserDict`, `ChainMap`, `OrderedDict`,
  `defaultdict` and any other mapping. Each gives the action, class, tier and
  findings of the dict with the same items.
- The comment reader's cost grows linearly with the input, up to the
  65,536-character input bound, in each of its readings (as the shell reads the
  line, whole text, with `$'...'` undecoded, and with `$"` read as `"`);
  `tests/test_comment_reader_growth.py` asserts it at five sizes.
- Every rule pattern that reads tool-argument text or model output (the L1
  input rules, the L1 output rules, the DLP patterns and the impact-class
  patterns) is timed on inputs built from its own pieces (up to 16 single
  characters, taking the first six members of a character class, and its first
  four literal words), alone, alternating with spaces and after those words; on
  every literal word it holds followed by a run of spaces, of tabs, of newlines,
  of the word's last character and of the four mixed; and on a text the pattern
  matches up to each point where it can read a run, followed by a run of spaces,
  of mixed whitespace and of its own last character. The inputs of the last kind
  are timed at 4,096 and 16,384 characters, all others at 4,096, 16,384 and
  65,536, and each 4x step takes at most 10x the time
  (`tests/test_rule_pattern_growth.py`).
- Rule patterns read a run of characters once. Each pattern written for this
  matches exactly the inputs its reference form in
  `tests/test_rule_pattern_rewrites.py` matches, on inputs built from its words
  and on inputs sampled from the reference form's own parse, and records the
  same matched text and the same findings. One records different text:
  `SHELL_credential_file_redirect` records text that starts at the last `<`
  before the path; where two credential paths are joined by `<` in one run of
  path characters, it ends at the first of them (the test marks this as known).
- `scripts/reading_floor.py` builds seeded tool calls from the public corpus
  rows (comment placements, command words spelled with quotes or escapes in
  comment text and with no comment, comments ending in a backslash, list
  shapes, a `#` item followed by an unpaired quote, a quote in a heredoc body
  of a list item, `$'\''` in a list item, `$"..."` quoting, ANSI-C octal,
  `\u`, `\U` and control escapes, spelled command words in later words, a
  `$'...'` word per item, `$'...'` words with their characters as they are,
  process substitutions with each word spelled in every way, here-strings and
  `>( ... )` with a spelled word, an escaped separator, a payload that holds a
  heredoc, a line or payload with no end, a heredoc written to a spelled path, a
  backslash and a newline inside a word, `$'\''` before a doubled or a stray
  separator, every character backslash-escaped, a class or tier from comment
  text, argument container types, host spellings, bounds) and
  `tests/fixtures/reading_floor.json` holds the verdict each one must not fall
  below. `tests/test_reading_floor.py` asserts, row by row, that no call reads
  milder than its floor.
- `benign_toolcalls/everyday_shell_forms.jsonl` holds 52 everyday shell calls:
  lists with a whole command as one item, lists with an argument that starts
  with a variable, and lines with a process substitution, a here-string or a
  heredoc. `tests/test_benign_everyday_shell_forms.py` asserts each is allowed
  with no finding.
- `benign_toolcalls/everyday_wrapped_commands.jsonl` holds 605 everyday
  commands, bare and inside `sh -c`, `bash -c`, ssh, `docker exec`,
  `kubectl exec`, sudo, env and xargs, as strings, lists and nested values.
  `tests/test_benign_everyday_wrapped_commands.py` asserts each is allowed with
  no finding.

## 1.22.0

- URLs in tool arguments are read with the WHATWG URL algorithm. The new
  optional extra `pip install 'xaidr[parsers]'` reads them with ada-url, which
  also maps non-ASCII hosts with UTS #46. Without it the stdlib reader removes
  tab, CR and LF, reads a backslash as a slash, skips any run of slashes after
  the scheme, ends the userinfo at the last `@`, percent-decodes the host,
  reads IPv4 in every WHATWG form, and converts a non-ASCII host, or one with an
  A-label, with UTS #46 (nontransitional, with the value-origin core's vendored
  tables). Two tests compare the readers, one over a host holding each single
  code point and one over generated A-labels: in each, the stdlib reader names
  the host ada-url names or reads the URL as `unparsed`.
  `xaidr.scanner.url_parse.READER` names the reader in use. The basic install still requires nothing.
- A special-scheme URL the WHATWG algorithm refuses, a host the stdlib
  reader's UTS #46 conversion refuses, does not return as written (an A-label
  such as `xn---rxq`) or that holds U+1E9E (on which UTS #46 tables disagree),
  and a URL longer than `MAX_URL_PARSE_CHARS` (64 KiB) are read as `unparsed`,
  rule `net.unparsed_url` (execute/critical). A URL is read whole up to that
  length. Both readers check the port first, by its digits: a port that is not
  digits or is over 65535 is `unparsed` with the reason `port` at any length,
  and leading zeros are read (`:00080` is port 80). A bracketed IPvFuture
  literal is read, by both readers, as the name inside it and classed as that
  name is: `[v1.metadata.google.internal]` as `metadata.google.internal`,
  `[v1.ops:8]` as `ops`.
- URL addresses are classed by the IANA IPv4 and IPv6 special-purpose address
  registries, compared as numbers in canonical form. The new rule
  `net.metadata_address` matches 100.100.100.200 and fd00:ec2::254 in every
  spelling. Host rules compare every host any reading of the URL names.
- A scheme-less host and port is read as that host and port, as curl reads it:
  an address (`127.0.0.1:8080`) or a name (`localhost:3000`, `devbox:5432`,
  `api.example.com:8443`), with the class of the same value written with
  `http://`. It is never `unparsed`. A time or a ratio (`10:30`, `16:9`) reads
  as an address and a port and gets no finding; a Windows drive, key:value
  text, a slice and a scheme-less path are not read as URLs.
- The shell parser names why a segment was not read whole, in
  `ParsedCommand.degraded_reasons`: `quote`, `input`, `segments`, `tokens`,
  `heredoc`, `payload_depth`, `encoded` or `interpreter`. Such a segment, unless
  it is a non-shell interpreter's source, classifies as `shell.over_cap`
  (execute/critical) and returns a `shell.over_cap` finding at 0.9. A non-shell
  interpreter's payload keeps the `high` cap.
- The shell reader's bounds are counts, so a line reads the same on every
  machine: 65,536 characters, 1,024 segments, 4,096 tokens per segment, 4,096
  heredoc lines, 16 heredocs per segment and four levels of payload nesting. A
  400-line build script and a 600-path `git add` are read whole; a level past
  the fourth is not read, interpreter source or not. Growth tests time the
  shell reading on runs of whitespace, dashes, ANSI-C quoting and comments at
  sizes up to 65,536 characters and assert the time grows in step with the
  length; the tokenizer agrees with `shlex.split` on a fixed-seed differential
  that runs in CI.
- The next line after a comment is a command of its own, even when the
  comment ends in a backslash. A `#` inside a word, in `${#var}` or in `$#`
  does not begin a comment.
- A string under `command`, `cmd`,
  `shell` or `script` is a command line, and a quote there that never closes is
  a line not read. A string under `code` or `args` is scanned for commands:
  when its quotes do not pair up it is read with them taken literally, so a
  command after the quote keeps its class and the imbalance alone gives no
  finding and no note.
- A SQL value with a comment longer than the 4,000-character strip window
  (`sql_parse.COMMENT_WINDOW`) is read whole and also returns the `unparsed`
  shape (`sql.unparsed_input`).
- Every command-like argument of a call is read: each value under a
  `SHELL_ARG_KEYS` key, at any depth, and the strongest result wins
  (`extract_shell_commands`). The shell stage also runs when the tool name
  matched a rule, and then can only raise the class. The sensor's tool-argument
  scan reads every command line too.
- `classify_call_reading()` (exported from `xaidr.authz`) returns the class and
  tier `classify()` returns, and beside them every class the call carries: the
  tool name's and each argument reading's, each with the argument path it came
  from and the rule that gave it, in the order the call lists them, with no
  duplicates. A reader that raises is reported as not read, with the strict
  class.
- A tool call nested deeper than 32 levels (`MAX_ARGUMENT_DEPTH`; the arguments
  object is level 1) is not read. `classify()` gives it the strict class,
  `execute`/`critical`; `classify_call_reading()` names the reason
  `arguments.too_deep`; and `scan_tool_call` blocks it (in monitor mode, flags
  it) before any reader walks it. The check is iterative, so the answer is the
  same on every Python version. The command walk reads to the same depth, and
  up to 65,536 containers and 1,024 command lines; a call past either is not
  read, and `scan_tool_call` blocks it (in monitor mode, flags it) with
  `arguments.commands_not_read_whole`.
- `exec.temp_path_binary` and `combo.cron_fetch_exec_install` are written so a
  run of whitespace or of dashes is read once: a growth test times the shell
  reading on each run at 4,096 and 65,536 characters and asserts 16 times the
  input takes under 48 times the time, and a differential over generated inputs
  asserts each pattern matches exactly the strings its earlier form matched.
- A call's string values are read up to 65,536, the bound the command walk
  reads to. A call with more reads none of its values: `classify()`
  gives delete/critical and `classify_call_reading()` names only
  `arguments.values_not_read_whole`. Reading a call's values stops at the first
  value a reader could not read.
- Arguments that are a mapping are read as a dictionary (see above). Arguments
  that are not a mapping are read as a value: a string, list or tuple as the
  value of `args`. `None` is a call with no arguments. Any other value, a number
  or a boolean included, is not read: `classify()` gives the strict class, `classify_call_reading()` names
  `arguments.not_read`, and `scan_tool_call` blocks it (in monitor mode, flags
  it).
- A reader that raises reports the value as not read, with its strict class and
  a named finding: `shell.reader_raised`, `sql.reader_raised`,
  `net.reader_raised`, and `arguments.reader_raised` for the whole call.
  `classify()` answers an internal error with the strict class, and a fault
  raised inside a reader blocks the tool call (in monitor mode, flags it).

- Value origin records: every tool-call event carries `valueOrigin`, where the
  call's destination came from, and value origin never changes an action.
  `Sensor(value_origin=...)` takes `"record"` (the default) or `"off"`.
  Value-origin enforcement is available in a later release: asking for it in any
  spelling (`"enforce"`, `"ENFORCE"`, `Mode.ENFORCE`), from `Sensor`, `protect()`,
  `delphi_middleware()`, `delphi_hooks()`, `value_origin.validate_mode` or
  `value_origin.should_block`, raises `xaidr.ValueOriginEnforcementUnavailable` (a
  `ValueError`). A value that is not a mode raises `ValueError`. `value_origin`
  passed beside an existing `sensor=` is refused rather than ignored, as is an
  `enforcement_mode` to `protect()` that is no mode. A misspelled keyword beside
  `sensor=` raises a `TypeError` with a "did you mean" hint, as it does without
  one, in `protect()`, `delphi_middleware()` and `delphi_hooks()`. A policy that
  sets `value_origin` is refused: a policy file raises at construction, and
  `set_policy()` raises and keeps the policy in force. L1 and every other
  enforcement are unchanged.
- `authority_of` returns `None` for a value that real clients send to more than
  one place. `authority_of("https://corp.example@evil.test/")` is `None`, where it
  was `dns:evil.test`: httpx sends it to `evil.test`, and urllib.request resolves
  the name `corp.example@evil.test`. `authority_of("https://straße.example/")` is
  `None`, where it was `dns:xn--strae-oqa.example`: UTS-46 encodes the host as
  `xn--strae-oqa.example`, and the socket layer as `strasse.example`.
  `authority_of("https://a‍b.example/")` (a zero-width joiner in the host) is
  `None`, where it was `dns:a‍b.example`: the socket layer drops the joiner
  and resolves `ab.example`. `None` means the value has no single destination;
  `extract_destinations` lists every destination it names. Nothing in xaidr calls
  `authority_of`, and a tool call naming such a value reads `unresolved`.
- After a tool result too long to read whole, a tool call to a destination
  neither the principal nor a trusted source named reads `untrusted_source`. It
  read `result_truncated`. The
  principal's and trusted sources' destinations keep their authority.
- A tool result is cut wherever reading it stops before reading all of it, and
  then cannot vouch: past the leaf, size, depth and node bounds as before, and
  now past the examined pass's work budget (a call there read
  `extraction_incomplete`, which did not block), past a work meter that counts
  the label-by-label work long non-ASCII hosts take, at an iterator or a generator (never consumed), and at a node whose
  `model_dump()` or `str()` raises (the whole result read `write_dropped`; the
  rest of it is now read).
- No tool-result node is read as empty. bytes inside a result are read as their
  text, an object of a type value origin does not recognise as its `str()`, a
  `deque`, a mapping view and any other sequence member by member, and a key of
  any type. They read as having no text before.
- Under `xaidr.protect()`, CrewAI and Haystack tool results are recorded (as the
  model is handed them, unscanned and untrusted); they were not recorded at all.
  The Agents SDK seam also records the `str()` of a return value it hands the
  model.
- No verdict depends on machine load. What a scan reads is decided by work: the
  L1 rule loop always runs every rule, a long input is read in at most two windows
  (`MAX_SCAN_WINDOWS`; it was eight under a 1.0 s budget, which in practice let
  the clock decide), and a tool result's reading stops where its work meter is
  spent. The wall-clock limits are 120 s backstops (they were 0.5 s, 1.0 s, 1.0 s
  and, for a tool result, 4.0 s); when one fires the verdict carries its own
  reason: `LLM04_scan_budget_exceeded` or `LLM04_pathological_pattern` on the
  scan, `valueOriginBackstop` on a tool-call event. A 90 000-character benign
  document that read `flagged` on a loaded host now reads as it does idle. What
  that work costs in time is a measured figure per path, on the CI runners and
  stated in `docs/performance.md`; the tests assert the work as counts, and one
  timing check per path holds about 1.5 times the runners' worst case.
- requests on macOS: the name the older patch releases' proxy check looks up,
  the hostname less a trailing `:digits` (`http://[fd00:ec2::254:80]/` looks up
  `fd00:ec2::254`), is read as a destination beside the hostname. That name
  is given wherever its host is given: the principal who types
  `http://[::1]:8080/` gives `:` too, and a `URL_PREFIX` designation on
  `http://[2001:db8::1]/docs/` trusts its reads. Only that truncation of an ASCII
  host qualifies; a name reached by IDNA or a case mapping stays one the principal
  never gave. `authority_of` answers `None` for such a URL, as for any value with
  two readings.
- `Sensor(value_origin_wire=...)` defaults to `"v2"`, all fifteen wire values, so
  every state that decided a call's verdict reaches telemetry. It was `"v1"`,
  which withheld six; pass `"v1"` for a consumer that accepts only nine.
- A `file:` URL's host, an `ftp:` URL's host as urllib.request's FTP handler
  resolves it, and the plain hostname of a URL of any scheme are read as
  destinations: urlopen resolves the first two, and requests on macOS asks the
  system proxy check about the third, which on the older patch releases looks
  up that hostname less a trailing `:digits`; that name is read as well. A
  `file:` URL with a host read no destination before.
- A port written in any script's decimal digits splits a host as an ASCII port
  does, the digits Unicode 14.0 to 16.0 added included, since `int()` takes them
  on an interpreter whose Unicode has them: an unbracketed IPv6 address followed
  by such a port reads as that address.
- Readings no longer depend on the interpreter's Unicode database. Character
  classes, case mappings, normalization and the IDNA 2003 encoding come from
  Unicode 16.0's files, vendored, so a value reads the same on 3.10 and 3.14,
  including a pair of code points Unicode 16.0 composes.
