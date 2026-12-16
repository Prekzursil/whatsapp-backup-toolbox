"""Keep the README front page right for the new name (WU-0.1b).

The repository is now Prekzursil/whatsapp-backup-toolbox, "WhatsApp Backup
Toolbox". These checks read README.md as UTF-8 and list folders on disk;
they use no network, no git and no subprocess.

The "first screen" is every line before the first line that starts with
``## ``. Checks 1 and 6-10 look only at what is left of it once HTML
comments (``<!-- -->``) and fenced code blocks have been cut out (check 10
also wants its lines unchanged in the uncut text), so that text inside a
comment, which GitHub does not show, and link syntax inside fenced code,
which GitHub shows as code rather than as a link, do not satisfy them. The
cut (``_visible_lines``) is a line rule, not a CommonMark parser: it follows
``>`` quotes and list items only as far as its docstrings say, and a
``<!--`` inside inline code starts a comment for it too. Other forms are not
detected, for example an unused ``[label]: url`` definition, which GitHub
does not show, or link syntax in inline code or in an indented code block,
which GitHub shows as code. So where checks 1, 6 and 7 want a link, they
want a target that ``_link_targets`` reads in what is left, whether or not
GitHub shows it as a link.

1. the first screen links the upstream repository and this repository and
   carries the non-affiliation sentence;
2. the title line is exactly ``# WhatsApp Backup Toolbox``;
3. in each reading of the whole README (see the end of this docstring),
   every relative target that ``_link_targets`` reads exists on disk in the
   repository folder, letter case included. It reads the target after each
   ``](`` (inline links and images), after each ``[label]:`` at the start of
   a line, of a ``>`` quote or of a list item (reference definitions, not
   ``[^1]:`` footnotes) and after each ``src=`` or ``href=``, every place on
   its own; a link in any other form is not checked. The files on disk are
   the reference, not git: a clean CI checkout holds only tracked files, but
   locally a git-ignored file would also pass. ``#anchor`` links, the
   ``#part`` of any link, and ``http(s)`` and ``mailto`` links are not
   checked;
4. in each reading, every ``![``, ``<img``, ``<picture`` and ``<source``
   starts an ``![alt](src)`` or ``<img src=...>`` whose source is
   ``assets/demo/demo_gif_2.gif``, and there is at least one;
5. in each reading, every "whatsapp", in any letter case, is written
   ``WhatsApp`` or ``whatsapp`` (so never ``Whatsapp``), and no line holds
   the old slug ``Prekzursil/whatsapp-msgstore-viewer``, in any letter case;
6. the first screen credits the upstream project: the words "Based on" and
   "(GPL-3.0)", links to the upstream repository and to its author, and
   those two links written with their names as the link text,
   ``[whatsapp-msgstore-viewer](...)`` and ``[absadiki](...)``;
7. it credits the public test data: the words "Public test data (being
   added to the tests)" and "Joshua Hickman", and links to his blog and to
   the Android 10, Android 13 and iOS 17 image pages;
8. it has exactly one bullet line starting with each of ``- **acquire**``,
   ``- **decrypt**``, ``- **merge**``, ``- **report gaps**``,
   ``- **check and repair**``, ``- **re-encrypt**`` and ``- **view**``;
9. the first screen keeps these limits, one rule each in ``_broken_rules``:
   the acquire bullet says "its tests so far use fakes and synthetic
   backups, not a real device" and names the iPhone (or iOS), each time in
   a clause that says "unencrypted"; the decrypt bullet names crypt12, each
   time in a clause that says "planned"; the merge bullet says "Android
   phones" and "zero-loss proof by message identity", names the iPhone (or
   iOS), each time in a clause that says "planned", names the "flat
   `messages` table", each time in a clause that says "planned", and says
   "such a store is not merged, yet the proof can still report PASS for
   it"; the re-encrypt bullet says "as crypt15" and "from Python for now;
   no command yet"; the view bullet does not say "everything", says its
   "chat list does not yet show chats that lack a valid last-message
   pointer" and writes the command line as ``python wv.py`` in backticks;
   the first screen has no bare ``wv`` command in backticks (``_BARE_WV``)
   and says that restoring onto a phone has never worked.
   ``_named_only_as`` says where a clause ends and which words name a
   device, a format or a table; a clause that says more besides the word,
   such as "encrypted and unencrypted iPhone", passes. The report gaps and
   check and repair bullets have no rule;
10. the demo GIF block (``<p align="center">``, its ``<img>`` line and
    ``</p>``) is on the first screen, unchanged and not cut out;
11. the cut itself: it removes comments and fenced code from sample lines
    as expected, and once the first screen (title aside) is hidden in a
    comment or a fenced block, none of checks 1 and 6-10 passes;
12. each rule of check 9, check 7's words "Public test data (being added
    to the tests)" and each of check 6's two named links is broken by its
    own edit of README.md (``RULE_EDITS``, made in memory) and is then the
    only one reported;
13. check 3's finder, ``_missing_targets``, finds the missing target in
    each sample of check 13: the forms listed in item 3, and three samples
    where earlier text runs into the link (an unclosed ``](<``, a ``](``
    whose target runs on into the next line, an unclosed ``href="``);
14. the second reading: ``_without_comments`` cuts the samples of check 14a
    as expected; and for checks 3, 4, 5a and 5b, a defect added at the end
    of README.md is reported in the first reading only, and the same defect
    with an HTML comment spliced into it in the second reading only (check
    14b, one sample for each check and a second for 5a, whose comment holds
    a line break).

Checks 3-5 read characters, not the page GitHub renders, and each of them
looks at up to two readings of the whole README (``_readings``). The first is
the README as it is, comments and fenced code included on purpose, so the
forms of items 3-5 count inside those too. The second, made only when it
differs from the first, is the README after ``_without_comments``, which
cuts out each match of ``_COMMENT`` (an HTML comment in the forms CommonMark
0.31.2 gives) and joins the text on both sides, so ``Whats<!-- -->app``
reads as ``Whatsapp`` there. Both readings are still characters: markup
other than a comment that ``_COMMENT`` cuts, for example ``Whats<b></b>app``
or ``Whats&#97;pp``, splits the text in each of them, and a comment that a
renderer reads differently from ``_COMMENT`` can too, for example
``Whats<!-- a ---> b -->app``, which markdown-it-py 4.0 reads as one
comment.
"""

import os
import posixpath
import re
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
README_PATH = REPO_ROOT / "README.md"

TITLE = "# WhatsApp Backup Toolbox"
UPSTREAM_URL = "https://github.com/absadiki/whatsapp-msgstore-viewer"
UPSTREAM_AUTHOR_URL = "https://github.com/absadiki"
THIS_REPO_URL = "https://github.com/Prekzursil/whatsapp-backup-toolbox"
NON_AFFILIATION = (
    "Not affiliated with, endorsed by or sponsored by WhatsApp LLC or "
    "Meta Platforms, Inc."
)
UPSTREAM_CREDIT_WORDS = ("Based on", "(GPL-3.0)")
# The two credit links, each with its name as the link text.
UPSTREAM_CREDIT_LINKS = (
    f"[whatsapp-msgstore-viewer]({UPSTREAM_URL})",
    f"[absadiki]({UPSTREAM_AUTHOR_URL})",
)
TEST_DATA_WORDS = ("Public test data (being added to the tests)", "Joshua Hickman")
# His blog, then the Android 10, Android 13 and iOS 17 image pages, exactly as
# README.md writes them.
TEST_DATA_URLS = (
    "https://thebinaryhick.blog",
    "https://digitalcorpora.org/corpora/cell-phones/android-10/",
    "https://digitalcorpora.org/corpora/cell-phones/android-13-image/",
    "https://corp.digitalcorpora.org/corpora/mobile/iOS17/",
)
CAPABILITIES = (
    "acquire",
    "decrypt",
    "merge",
    "report gaps",
    "check and repair",
    "re-encrypt",
    "view",
)
# Words that check 9 wants in the acquire, merge, re-encrypt and view bullets.
ACQUIRE_LIMIT = "its tests so far use fakes and synthetic backups, not a real device"
PROOF_BOUND = "zero-loss proof by message identity"
LEGACY_TABLE = "flat `messages` table"
LEGACY_GAP = "such a store is not merged, yet the proof can still report PASS for it"
NO_COMMAND = "from Python for now; no command yet"
CHAT_LIST_GAP = (
    "chat list does not yet show chats that lack a valid last-message pointer"
)
CLI = "`python wv.py`"
# Part of the labels of check 9's ``_named_only_as`` rules, as in "decrypt
# bullet names crypt12, each time in a clause that says planned".
EACH_TIME = "each time in a clause that says"
DEMO_GIF_BLOCK = (
    '<p align="center">',
    '  <img src="./assets/demo/demo_gif_2.gif" alt="Viewer demo">',
    "</p>",
)
DEMO_IMAGE = "assets/demo/demo_gif_2.gif"
OLD_SLUG = "Prekzursil/whatsapp-msgstore-viewer"

# Link targets, each read from the place where it starts: "](target)" of
# inline markdown links and images; "[label]: target" reference definitions
# (not "[^1]:" footnotes) at the start of a line, of a ">" quote or of a list
# item, with the target on that line or the next; and src=/href= attributes,
# quoted or bare. The patterns are lookaheads, so no match uses up text that
# another place needs. A "<...>" target holds no line break, "<" or ">" here
# (CommonMark allows the last two only escaped); without its closing ">" the
# target is read from the "<".
_INLINE_TARGET = re.compile(r"(?=\]\(\s*(?:<([^<>\n]*)>|([^)\s]*)))")
_REFERENCE_TARGET = re.compile(
    r"^(?=(?:[ \t]*>|[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t])*[ \t]*\[(?!\^)[^\]]+\]:"
    r"[ \t]*\n?(?:[ \t]*>)*[ \t]*(?:<([^<>\n]*)>|(\S+)))",
    re.MULTILINE,
)
_ATTRIBUTE_TARGET = re.compile(
    r"""(?=\b(?:src|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))""",
    re.IGNORECASE,
)
# The image forms this module knows: markdown images (inline or
# reference-style) and <img>, <picture>, <source>. Only "![alt](src)" and
# <img src=...> carry a source it reads, so any other of these forms makes
# check 4 fail instead of slipping through.
_IMAGE_ELEMENT = re.compile(r"!\[|<(?:img|picture|source)\b", re.IGNORECASE)
_MARKDOWN_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(?:<([^<>\n]*)>|([^)\s]*))")
_IMG_SRC = re.compile(
    r"""<img\b[^>]*?\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.IGNORECASE
)
# "Restoring ... phone ... never worked", all in one sentence.
_RESTORE_NEVER_WORKED = re.compile(
    r"\brestor\w*[^.]*?\bphone\b[^.]*?\bnever worked\b", re.IGNORECASE
)
# A bare ``wv`` command in backticks: a backtick, ``wv``, then either the
# closing backtick or whitespace and anything up to the next backtick.
_BARE_WV = re.compile(r"`wv(?:\s[^`]*)?`")
# A fence line, once its indent and any ">" quote or list markers are set
# aside: three or more backticks or tildes, then the rest of the line.
_CONTAINER_PREFIX = re.compile(r"(?:[ \t>]|[-*+][ \t]|\d{1,9}[.)][ \t])*")
_FENCE = re.compile(r"(`{3,}|~{3,})(.*)")
_QUOTE_MARKER = re.compile(r"[ \t]{0,3}>[ \t]?")
_LIST_MARKERS = re.compile(r"(?:[ \t]*(?:[-*+]|\d{1,9}[.)])[ \t]+)*")
# An HTML comment in the forms CommonMark 0.31.2 gives: "<!-->", "<!--->", or
# "<!--" up to the first "-->" after it, line breaks included. A match holds
# no blank line ("\n", then only spaces or tabs, then "\n"; README.md is read
# with "\n" line ends), since in a paragraph a comment ends before one.
_COMMENT = re.compile(r"<!--(?:-?>|(?:(?!\n[ \t]*\n).)*?-->)", re.DOTALL)


def _matched_group(match: re.Match) -> str:
    """The one alternative that matched; the others are None."""
    return next(group for group in match.groups() if group is not None)


def _link_targets(text: str) -> list[str]:
    """The target at every place that the three link patterns above find in
    ``text``, as written, pattern by pattern."""
    patterns = (_INLINE_TARGET, _REFERENCE_TARGET, _ATTRIBUTE_TARGET)
    return [
        _matched_group(match)
        for pattern in patterns
        for match in pattern.finditer(text)
    ]


def _is_relative(target: str) -> bool:
    """False for ``#anchors`` and ``http(s)``/``mailto`` links, which check 3
    leaves alone; True for every other target."""
    return not target.lower().startswith(("#", "http://", "https://", "mailto:"))


def _tree_path(target: str) -> str:
    """``target`` as a path from the repository root, where README.md sits:
    fragment and query dropped, %-escapes decoded, leading ``/`` dropped (so
    ``/docs`` reads as ``docs``) and the path normalised."""
    path = unquote(target.split("#", 1)[0].split("?", 1)[0])
    return posixpath.normpath(path.lstrip("/"))


def _missing_from_tree(target: str) -> bool:
    """True unless every part of the path is listed by its parent folder with
    the exact letter case. ``Path.exists`` ignores case on Windows and macOS,
    GitHub does not; a ``..`` that leaves the repository is never listed."""
    current = REPO_ROOT
    for part in PurePosixPath(_tree_path(target)).parts:
        if not current.is_dir() or part not in os.listdir(current):
            return True
        current = current / part
    return False


def _missing_targets(text: str) -> list[str]:
    """The relative targets that ``_link_targets`` reads in ``text`` and that
    are not on disk, sorted, each once."""
    relative = [target for target in _link_targets(text) if _is_relative(target)]
    return sorted({target for target in relative if _missing_from_tree(target)})


def _without_comments(text: str) -> str:
    """``text`` with each match of ``_COMMENT`` cut out and the text on both
    sides of it joined. It reads characters, not Markdown: it cuts inside code
    too, where a comment is shown as text, and it does not know where a
    paragraph or an HTML block ends, beyond the blank-line rule of
    ``_COMMENT``."""
    return _COMMENT.sub("", text)


def _readings(text: str) -> dict[str, str]:
    """The readings of ``text`` that checks 3-5 make: "as it is", and, when
    ``_without_comments`` changes it, "comments cut out"."""
    cut = _without_comments(text)
    return {"as it is": text} | ({"comments cut out": cut} if cut != text else {})


def _per_reading(finder, text: str) -> dict[str, list]:
    """``finder``'s findings in each reading of ``text`` that has any."""
    found = {name: finder(reading) for name, reading in _readings(text).items()}
    return {name: items for name, items in found.items() if items}


def _image_problems(text: str) -> list[str]:
    """What check 4 finds wrong in ``text``: each image source that is not the
    demo GIF, a count of image starts that differs from the count of sources
    read, and "no image" when no source is read."""
    starts = len(_IMAGE_ELEMENT.findall(text))
    sources = [
        _matched_group(match)
        for pattern in (_MARKDOWN_IMAGE, _IMG_SRC)
        for match in pattern.finditer(text)
    ]
    problems = [
        f"source {source}" for source in sources if _tree_path(source) != DEMO_IMAGE
    ]
    if len(sources) != starts:
        problems.append(f"{starts} image start(s), {len(sources)} source(s) read")
    if not sources:
        problems.append("no image")
    return problems


def _misspellings(text: str) -> list[tuple[int, str]]:
    """``(line, spelling)`` for each "whatsapp", in any letter case, in ``text``
    that is written neither ``WhatsApp`` nor ``whatsapp``."""
    return [
        (number, match.group(0))
        for number, line in enumerate(text.splitlines(), start=1)
        for match in re.finditer("whatsapp", line, re.IGNORECASE)
        if match.group(0) not in ("WhatsApp", "whatsapp")
    ]


def _old_slug_lines(text: str) -> list[int]:
    """The numbers of the lines of ``text`` that hold the old slug, in any
    letter case."""
    return [
        number
        for number, line in enumerate(text.splitlines(), start=1)
        if OLD_SLUG.lower() in line.lower()
    ]


def _first_screen(text: str) -> list[str]:
    """Every line before the first line that starts with ``## ``."""
    lines = text.splitlines()
    for number, line in enumerate(lines):
        if line.startswith("## "):
            return lines[:number]
    return lines


def _fence_opened_by(line: str) -> tuple[str, int, int] | None:
    """``(fence, quotes, indent)`` if ``line`` opens a fenced block, else None.

    ``fence`` is the run of three or more backticks or tildes that follows
    the line's indent and its ``>`` and list markers; backticks followed later
    on the line by another backtick are inline code, not a fence. ``quotes``
    counts the ``>`` markers. ``indent`` is the width of the list markers
    after the last ``>``, with the spaces around them, i.e. where the list
    item's text starts; it is 0 when there is no list marker."""
    prefix = _CONTAINER_PREFIX.match(line).group(0)
    match = _FENCE.fullmatch(line[len(prefix) :])
    if match is None or (match.group(1)[0] == "`" and "`" in match.group(2)):
        return None
    inner = prefix[prefix.rfind(">") + 1 :]
    if ">" in prefix and inner[:1] in (" ", "\t"):
        inner = inner[1:]
    return match.group(1), prefix.count(">"), _LIST_MARKERS.match(inner).end()


def _fence_line(line: str, fence: str, quotes: int, indent: int) -> str:
    """What ``line`` is to an open fenced block: "close" (its closing fence),
    "code", or "end" (the ``>`` quote or the list item around the block has
    ended, and the block with it). A closing fence has the block's ``>``
    markers, the list item's indent plus at most three spaces, then at least
    as many of the fence character and nothing but blanks."""
    rest = line
    for _ in range(quotes):
        marker = _QUOTE_MARKER.match(rest)
        if marker is None:
            return "end"
        rest = rest[marker.end() :]
    body = rest.lstrip(" \t")
    spaces = len(rest) - len(body)
    if indent and body and spaces < indent:
        return "end"
    run = len(body) - len(body.lstrip(fence[0]))
    if spaces <= indent + 3 and run >= len(fence) and not body[run:].strip():
        return "close"
    return "code"


def _visible_lines(lines: list[str]) -> list[str]:
    """``lines`` with HTML comments and fenced code blocks cut out.

    A comment runs from ``<!--`` to the next ``-->``, or to the last line if
    none follows; a ``<!--`` inside inline code counts too. A fenced block
    runs from a line that ``_fence_opened_by`` accepts to the next line that
    ``_fence_line`` calls "close" (both cut), or up to the line before one it
    calls "end", which is then read afresh, or to the last line. A fence line
    inside a comment opens nothing, nor does ``<!--`` inside a fenced block.
    A line left with nothing visible becomes ``""``, so the result has as
    many lines as ``lines``."""
    visible = []
    fence = None
    in_comment = False
    for line in lines:
        if fence is not None:
            role = _fence_line(line, *fence)
            if role != "end":
                if role == "close":
                    fence = None
                visible.append("")
                continue
            fence = None
        if not in_comment:
            fence = _fence_opened_by(line)
            if fence is not None:
                visible.append("")
                continue
        kept = []
        rest = line
        while True:
            if in_comment:
                end = rest.find("-->")
                if end < 0:
                    break
                rest = rest[end + 3 :]
                in_comment = False
            start = rest.find("<!--")
            if start < 0:
                kept.append(rest)
                break
            kept.append(rest[:start])
            rest = rest[start + 4 :]
            in_comment = True
        text = "".join(kept)
        visible.append(text if text.strip() else "")
    return visible


def _visible_screen(text: str) -> list[str]:
    """The first screen with HTML comments and fenced code cut out."""
    return _visible_lines(_first_screen(text))


def _prose(lines: list[str]) -> str:
    """The lines joined, blockquote markers dropped and whitespace collapsed,
    so a sentence still matches after its paragraph is re-wrapped."""
    return " ".join(" ".join(re.sub(r"^[\s>]*", "", line) for line in lines).split())


def _bullets(lines: list[str]) -> list[list[str]]:
    """Every bullet: a line that starts with ``- `` and the lines after it, up
    to the next line that starts with ``- `` or the first line after a blank
    line that is not indented by two spaces. Blank lines are left out."""
    bullets = []
    current = None
    after_blank = False
    for line in lines:
        if line.startswith("- "):
            current = [line]
            bullets.append(current)
        elif not line.strip():
            after_blank = True
            continue
        elif current is not None and (line.startswith("  ") or not after_blank):
            current.append(line)
        else:
            current = None
        after_blank = False
    return bullets


def _capability_bullets(lines: list[str]) -> dict[str, list[str]]:
    """For each capability, the text (whitespace collapsed) of every bullet
    whose first line starts with ``- **<capability>**``."""
    bullets = _bullets(lines)
    return {
        name: [
            " ".join(" ".join(bullet).split())
            for bullet in bullets
            if bullet[0].startswith(f"- **{name}**")
        ]
        for name in CAPABILITIES
    }


def _plain(text: str) -> str:
    """``text`` with every ``*`` and ``_`` removed (they mark bold and italics
    here; any other use goes too)."""
    return re.sub(r"[*_]", "", text)


def _says(text: str, words: str) -> bool:
    """True if ``text`` contains ``words`` as whole words, in any letter case
    (every ``words`` used here starts and ends with a letter or digit)."""
    return re.search(rf"\b{re.escape(words)}\b", text, re.IGNORECASE) is not None


def _named_only_as(text: str, names: tuple[str, ...], qualifier: str) -> bool:
    """True if ``text`` names one of ``names`` and every clause that does so
    also says ``qualifier`` (as ``_says`` reads it). ``text`` names a name
    wherever the name, in any letter case, starts a word, whatever follows
    it (so "iPhones" names "iPhone"; a name may hold spaces, as "flat
    `messages` table" does, and every name used here starts with a letter);
    clauses end at ``(``, ``)``, ``;`` and at a ``.`` followed by whitespace
    or by the end of ``text``."""
    pattern = re.compile(r"\b(?:" + "|".join(map(re.escape, names)) + ")", re.I)
    clauses = re.split(r"[();]|\.(?:\s|$)", text)
    naming = [clause for clause in clauses if pattern.search(clause)]
    return bool(naming) and all(_says(clause, qualifier) for clause in naming)


def _upstream_credit_gaps(text: str) -> list[str]:
    """What check 6 wants on the first screen and does not find there."""
    screen = _visible_screen(text)
    targets = {target.rstrip("/") for target in _link_targets("\n".join(screen))}
    prose = _prose(screen)
    missing = [url for url in (UPSTREAM_URL, UPSTREAM_AUTHOR_URL) if url not in targets]
    missing += [link for link in UPSTREAM_CREDIT_LINKS if link not in prose]
    return missing + [words for words in UPSTREAM_CREDIT_WORDS if words not in prose]


def _test_data_gaps(text: str) -> list[str]:
    """What check 7 wants on the first screen and does not find there."""
    screen = _visible_screen(text)
    targets = set(_link_targets("\n".join(screen)))
    prose = _prose(screen)
    missing = [url for url in TEST_DATA_URLS if url not in targets]
    return missing + [words for words in TEST_DATA_WORDS if words not in prose]


def _broken_rules(text: str) -> list[str]:
    """The rules of check 9 that ``text`` breaks, in the order written here.

    Each bullet (with the lines it wraps onto) and the first screen's prose
    are read after ``_plain``."""
    screen = _visible_screen(text)
    bullet = {
        name: _plain(" ".join(texts))
        for name, texts in _capability_bullets(screen).items()
    }
    prose = _plain(_prose(screen))
    acquire, merge, view = bullet["acquire"], bullet["merge"], bullet["view"]
    rules = {
        f"acquire bullet says {ACQUIRE_LIMIT}": _says(acquire, ACQUIRE_LIMIT),
        f"acquire bullet names the iPhone or iOS, {EACH_TIME} unencrypted": (
            _named_only_as(acquire, ("iPhone", "iOS"), "unencrypted")
        ),
        f"decrypt bullet names crypt12, {EACH_TIME} planned": _named_only_as(
            bullet["decrypt"], ("crypt12",), "planned"
        ),
        "merge bullet says Android phones": _says(merge, "Android phones"),
        f"merge bullet says {PROOF_BOUND}": _says(merge, PROOF_BOUND),
        f"merge bullet names the iPhone or iOS, {EACH_TIME} planned": (
            _named_only_as(merge, ("iPhone", "iOS"), "planned")
        ),
        f"merge bullet names the {LEGACY_TABLE}, {EACH_TIME} planned": (
            _named_only_as(merge, (LEGACY_TABLE,), "planned")
        ),
        f"merge bullet says {LEGACY_GAP}": _says(merge, LEGACY_GAP),
        "re-encrypt bullet says as crypt15": _says(bullet["re-encrypt"], "as crypt15"),
        f"re-encrypt bullet says {NO_COMMAND}": _says(bullet["re-encrypt"], NO_COMMAND),
        "view bullet does not say everything": not _says(view, "everything"),
        f"view bullet says its {CHAT_LIST_GAP}": _says(view, CHAT_LIST_GAP),
        f"view bullet writes the command line as {CLI}": CLI in view,
        "first screen names no bare `wv` command": not _BARE_WV.search(prose),
        "first screen says restoring onto a phone has never worked": bool(
            _RESTORE_NEVER_WORKED.search(prose)
        ),
    }
    return [rule for rule, holds in rules.items() if not holds]


def _edited(text: str, words: str, replacement: str) -> str:
    """``text`` with its one occurrence of ``words`` replaced, where each space
    in ``words`` stands for any run of whitespace, line breaks included;
    fails unless ``words`` occurs exactly once."""
    pattern = r"\s+".join(map(re.escape, words.split()))
    edited, count = re.subn(pattern, lambda _: replacement, text)
    assert count == 1, f"{words!r} occurs {count} times in README.md, not once"
    return edited


@pytest.fixture(scope="module")
def readme_text() -> str:
    """README.md decoded as UTF-8."""
    return README_PATH.read_text(encoding="utf-8")


def test_first_screen_credits_upstream_and_disclaims_affiliation(readme_text):
    """Check 1: the first screen, with comments and fenced code cut out, links
    the upstream repository and this repository (a trailing ``/`` aside;
    "link" as the module docstring says) and has the non-affiliation
    sentence."""
    screen = _visible_screen(readme_text)
    targets = {target.rstrip("/") for target in _link_targets("\n".join(screen))}
    missing = [url for url in (UPSTREAM_URL, THIS_REPO_URL) if url not in targets]
    if NON_AFFILIATION not in _prose(screen):
        missing.append(NON_AFFILIATION)
    assert not missing, f"first screen (lines 1-{len(screen)}) lacks: {missing}"


def test_title_line_is_the_new_name(readme_text):
    """Check 2: line 1 is exactly the new title."""
    title = (readme_text.splitlines() or [""])[0]
    assert title == TITLE, f"title line is {title!r}, expected {TITLE!r}"


def test_relative_link_targets_exist_in_the_repository(readme_text):
    """Check 3: in each reading of the README, every relative target that
    ``_link_targets`` reads is on disk in the repository folder, letter case
    included (module docstring, item 3)."""
    missing = _per_reading(_missing_targets, readme_text)
    assert not missing, f"relative link targets not on disk, per reading: {missing}"


def test_demo_gif_is_the_only_image(readme_text):
    """Check 4: in each reading of the README, every ``![``, ``<img``,
    ``<picture`` and ``<source`` starts an ``![alt](src)`` or
    ``<img src=...>`` whose source is the demo GIF, and there is at least
    one. So such an image whose source, as ``_tree_path`` reads it, is any
    other path fails, and so does any other of these forms; other
    attributes, such as ``srcset``, are not read. Check 10 is the one that
    wants the GIF shown."""
    problems = _per_reading(_image_problems, readme_text)
    assert not problems, f"images other than {DEMO_IMAGE}, per reading: {problems}"


def test_whatsapp_is_spelt_whatsapp(readme_text):
    """Check 5a: in each reading of the README, every "whatsapp", in any
    letter case, is written ``WhatsApp`` or ``whatsapp``. All-lowercase
    ``whatsapp`` is allowed because URLs, repository slugs and folder names
    use it; this test cannot tell those from prose."""
    wrong = _per_reading(_misspellings, readme_text)
    assert not wrong, f"WhatsApp misspelt, per reading (line, spelling): {wrong}"


def test_old_repository_slug_is_gone(readme_text):
    """Check 5b: in each reading of the README, no line holds the pre-rename
    slug, in any letter case (GitHub slugs are case-insensitive)."""
    lines = _per_reading(_old_slug_lines, readme_text)
    assert not lines, f"old slug {OLD_SLUG} still there, per reading (lines): {lines}"


def test_first_screen_credits_upstream_author_and_licence(readme_text):
    """Check 6: the first screen, with comments and fenced code cut out, says
    "Based on" and "(GPL-3.0)", links the upstream repository and its
    author, and has those two links written exactly as
    ``UPSTREAM_CREDIT_LINKS`` gives them, each with its name as the link
    text."""
    missing = _upstream_credit_gaps(readme_text)
    lines = len(_first_screen(readme_text))
    assert not missing, f"first screen (lines 1-{lines}) lacks: {missing}"


def test_first_screen_credits_the_public_test_data(readme_text):
    """Check 7: the first screen, with comments and fenced code cut out, says
    "Public test data (being added to the tests)" and "Joshua Hickman" and
    links his blog and the Android 10, Android 13 and iOS 17 image pages,
    exactly as written."""
    missing = _test_data_gaps(readme_text)
    lines = len(_first_screen(readme_text))
    assert not missing, f"first screen (lines 1-{lines}) lacks: {missing}"


def test_first_screen_lists_each_capability_once(readme_text):
    """Check 8: exactly one bullet line starts with each ``- **<capability>**``."""
    found = _capability_bullets(_visible_screen(readme_text))
    wrong = {name: len(texts) for name, texts in found.items() if len(texts) != 1}
    assert not wrong, f"capability bullets not there exactly once (count): {wrong}"


def test_first_screen_keeps_the_check_9_limits(readme_text):
    """Check 9: the first screen breaks none of the rules in ``_broken_rules``
    (module docstring, item 9; "each time in a clause that says" as
    ``_named_only_as`` reads it)."""
    broken = _broken_rules(readme_text)
    assert not broken, f"first screen breaks check 9's rules: {broken}"


def test_demo_gif_block_is_on_the_first_screen_unchanged(readme_text):
    """Check 10: the three lines of the demo GIF block appear consecutively,
    exactly as written, before the first "## " line, and none is cut out."""
    raw = _first_screen(readme_text)
    shown = _visible_lines(raw)
    size = len(DEMO_GIF_BLOCK)
    starts = [
        number + 1
        for number in range(len(raw) - size + 1)
        if tuple(raw[number : number + size]) == DEMO_GIF_BLOCK
        and tuple(shown[number : number + size]) == DEMO_GIF_BLOCK
    ]
    assert starts, f"first screen (lines 1-{len(raw)}) lacks {DEMO_GIF_BLOCK}"


@pytest.mark.parametrize(
    ("lines", "shown"),
    [
        (["a <!-- hidden --> b"], ["a  b"]),
        (["x <!--", "hidden", "--> y"], ["x ", "", " y"]),
        (["<!--", "never closed"], ["", ""]),
        (["```md", "[a](https://example.org)", "```", "after"], ["", "", "", "after"]),
        (["> ~~~~", "> ~~~", "> hidden", "> ~~~~", "after"], ["", "", "", "", "after"]),
        (["- ```", "  hidden", "  ```", "- after"], ["", "", "", "- after"]),
        (["```", "never closed"], ["", ""]),
        (["```", "<!--", "```", "after"], ["", "", "", "after"]),
        (["<!--", "```", "-->", "after"], ["", "", "", "after"]),
        (["```code``` is inline code"], ["```code``` is inline code"]),
        (["```", "    ```", "[a](x)", "```", "after"], ["", "", "", "", "after"]),
        (["```", "- ```", "[a](x)", "```", "after"], ["", "", "", "", "after"]),
        (["> ```", "> code", "after"], ["", "", "after"]),
        (["- ```", "  code", "after"], ["", "", "after"]),
        (["> ```", "```", "[a](x)", "> ```", "after"], ["", "", "", "", ""]),
    ],
    ids=[
        "inline-comment",
        "multi-line-comment",
        "unclosed-comment",
        "backtick-fence",
        "tilde-fence-in-quote",
        "fence-in-list-item",
        "unclosed-fence",
        "comment-mark-inside-fence",
        "fence-mark-inside-comment",
        "inline-code-is-no-fence",
        "four-space-line-does-not-close",
        "list-line-does-not-close",
        "end-of-quote-ends-fence",
        "end-of-list-item-ends-fence",
        "new-fence-after-quote-ends",
    ],
)
def test_comments_and_fenced_code_are_cut_out(lines, shown):
    """Check 11a: the cut that checks 1 and 6-10 read through."""
    assert _visible_lines(lines) == shown


def _first_screen_hidden(text: str, opener: str, closer: str) -> str:
    """``text`` with every first-screen line after the title moved between an
    ``opener`` line and a ``closer`` line."""
    lines = text.splitlines()
    screen = _first_screen(text)
    return "\n".join([lines[0], opener, *screen[1:], closer, *lines[len(screen) :]])


@pytest.mark.parametrize(
    "check",
    [
        test_first_screen_credits_upstream_and_disclaims_affiliation,
        test_first_screen_credits_upstream_author_and_licence,
        test_first_screen_credits_the_public_test_data,
        test_first_screen_lists_each_capability_once,
        test_first_screen_keeps_the_check_9_limits,
        test_demo_gif_block_is_on_the_first_screen_unchanged,
    ],
    ids=["check-1", "check-6", "check-7", "check-8", "check-9", "check-10"],
)
@pytest.mark.parametrize(
    ("opener", "closer"),
    [("<!--", "-->"), ("````", "````")],
    ids=["in-comment", "in-fence"],
)
def test_hidden_first_screen_passes_no_check(readme_text, check, opener, closer):
    """Check 11b: with the first screen (title aside) hidden in an HTML comment
    or in a fenced block, each of checks 1 and 6-10 fails."""
    with pytest.raises(AssertionError):
        check(_first_screen_hidden(readme_text, opener, closer))


# One edit of README.md per rule of check 9, for the "being added" words of
# check 7 and for each named link of check 6: (finder, words to replace,
# replacement, the one complaint expected).
RULE_EDITS = [
    pytest.param(
        _broken_rules,
        "(its tests so far use fakes and synthetic backups, not a real device)",
        "(tested on real devices, not only fakes)",
        "acquire bullet says its tests so far use fakes and synthetic backups, "
        "not a real device",
        id="acquire-tests-use-fakes",
    ),
    pytest.param(
        _broken_rules,
        "from unencrypted iPhone",
        "from iPhone",
        "acquire bullet names the iPhone or iOS, each time in a clause that says "
        "unencrypted",
        id="acquire-unencrypted-iphone",
    ),
    pytest.param(
        _broken_rules,
        "crypt14 and crypt15 backups (crypt12 is planned)",
        "crypt12, crypt14 and crypt15 backups",
        "decrypt bullet names crypt12, each time in a clause that says planned",
        id="decrypt-crypt12-planned",
    ),
    pytest.param(
        _broken_rules,
        "several Android phones",
        "several phones",
        "merge bullet says Android phones",
        id="merge-android-phones",
    ),
    pytest.param(
        _broken_rules,
        "zero-loss proof by message identity",
        "zero-loss proof",
        "merge bullet says zero-loss proof by message identity",
        id="merge-by-message-identity",
    ),
    pytest.param(
        _broken_rules,
        "merging an iPhone history directly is planned;",
        "iPhone histories too;",
        "merge bullet names the iPhone or iOS, each time in a clause that says "
        "planned",
        id="merge-iphone-planned",
    ),
    pytest.param(
        _broken_rules,
        "`messages` table is planned too",
        "`messages` table too",
        "merge bullet names the flat `messages` table, each time in a clause that "
        "says planned",
        id="merge-legacy-table-planned",
    ),
    pytest.param(
        _broken_rules,
        "such a store is not merged, yet the proof can still report PASS for it",
        "such a store is not merged",
        "merge bullet says such a store is not merged, yet the proof can still "
        "report PASS for it",
        id="merge-legacy-proof-can-pass",
    ),
    pytest.param(
        _broken_rules,
        "a payload as crypt15 with",
        "a payload with",
        "re-encrypt bullet says as crypt15",
        id="re-encrypt-as-crypt15",
    ),
    pytest.param(
        _broken_rules,
        "(from Python for now; no command yet)",
        "",
        "re-encrypt bullet says from Python for now; no command yet",
        id="re-encrypt-no-command",
    ),
    pytest.param(
        _broken_rules,
        "**view** a store",
        "**view** everything",
        "view bullet does not say everything",
        id="view-not-everything",
    ),
    pytest.param(
        _broken_rules,
        "(Windows; its chat list does not yet show chats that lack a valid "
        "last-message pointer, which includes every chat a merge creates)",
        "(Windows)",
        "view bullet says its chat list does not yet show chats that lack a "
        "valid last-message pointer",
        id="view-chat-list-gap",
    ),
    pytest.param(
        _broken_rules,
        "(`python wv.py`)",
        "(`python -m wv`)",
        "view bullet writes the command line as `python wv.py`",
        id="view-python-wv-py",
    ),
    pytest.param(
        _broken_rules,
        "(`python wv.py`)",
        "(`python wv.py`, or `wv` once installed)",
        "first screen names no bare `wv` command",
        id="no-bare-wv",
    ),
    pytest.param(
        _broken_rules,
        "has **never worked yet**",
        "has **worked**",
        "first screen says restoring onto a phone has never worked",
        id="restore-never-worked",
    ),
    pytest.param(
        _test_data_gaps,
        "Public test data (being added to the tests)",
        "Public test data",
        "Public test data (being added to the tests)",
        id="test-data-being-added",
    ),
    pytest.param(
        _upstream_credit_gaps,
        f"[whatsapp-msgstore-viewer]({UPSTREAM_URL})",
        f"[the original project]({UPSTREAM_URL})",
        f"[whatsapp-msgstore-viewer]({UPSTREAM_URL})",
        id="credit-names-the-project",
    ),
    pytest.param(
        _upstream_credit_gaps,
        f"[absadiki]({UPSTREAM_AUTHOR_URL})",
        f"[the original author]({UPSTREAM_AUTHOR_URL})",
        f"[absadiki]({UPSTREAM_AUTHOR_URL})",
        id="credit-names-the-author",
    ),
]


@pytest.mark.parametrize(("finder", "words", "replacement", "complaint"), RULE_EDITS)
def test_each_rule_fails_alone_on_its_edit(
    readme_text, finder, words, replacement, complaint
):
    """Check 12: README.md as it is gives ``finder`` nothing to report; with
    ``words`` replaced, ``finder`` reports ``complaint`` and nothing else."""
    assert finder(readme_text) == []
    assert finder(_edited(readme_text, words, replacement)) == [complaint]


MISSING_TARGET = "docs/no-such-guide.md"


@pytest.mark.parametrize(
    "tail",
    [
        f"[guide]({MISSING_TARGET})",
        f"[guide](<{MISSING_TARGET}>)",
        f"![guide]({MISSING_TARGET})",
        f"See the [guide][g].\n\n[g]: {MISSING_TARGET}",
        f"See the [guide][g].\n\n> [g]: {MISSING_TARGET}",
        f"See the [guide][g].\n\n- [g]: {MISSING_TARGET}",
        f"See the [guide][g].\n\n- item\n\n  > [g]: {MISSING_TARGET}",
        f"See the [guide][g].\n\n> [g]:\n> <{MISSING_TARGET}>",
        f'<a href="{MISSING_TARGET}">guide</a>',
        f"<img src='{MISSING_TARGET}'>",
        f"```\n[x](<#\n```\n\n[guide]({MISSING_TARGET})\n\n<p>end</p>",
        f"see ](\n#x[guide]({MISSING_TARGET})",
        f'<a href="#top\nx <a href="{MISSING_TARGET}">guide</a>',
    ],
    ids=[
        "inline-link",
        "angle-target",
        "image",
        "definition",
        "definition-in-quote",
        "definition-in-list-item",
        "definition-in-quote-in-list-item",
        "definition-target-on-next-line",
        "href",
        "src",
        "after-unclosed-angle-target",
        "after-target-that-runs-on",
        "after-unclosed-href",
    ],
)
def test_missing_target_is_found_in_each_sample(readme_text, tail):
    """Check 13: README.md as it is has no missing target; with ``tail``
    added at its end, check 3's finder, ``_missing_targets``, finds the
    missing target in it."""
    assert _missing_targets(readme_text) == []
    assert MISSING_TARGET in _missing_targets(f"{readme_text}\n{tail}\n")


@pytest.mark.parametrize(
    ("text", "cut"),
    [
        ("a<!-- x -->b", "ab"),
        ("a<!--\nx\n-->b", "ab"),
        ("a<!-->b", "ab"),
        ("a<!--->b", "ab"),
        ("a<!---->b", "ab"),
        ("a<!-- x --!> y -->b", "ab"),
        ("a<!-- x <!-- y -->b", "ab"),
        ("<!-- a -->b<!-- c -->", "b"),
        ("`a<!-- x -->b`", "`ab`"),
        ("a <!-- x", "a <!-- x"),
        ("a <!-- x\n\ny --> b", "a <!-- x\n\ny --> b"),
        ("a <!-- x\n \t\ny --> b", "a <!-- x\n \t\ny --> b"),
        ("a <!-- x\n\ny <!-- z --> b", "a <!-- x\n\ny  b"),
    ],
    ids=[
        "inline-comment",
        "across-line-breaks",
        "empty-comment",
        "empty-comment-with-dash",
        "comment-of-two-dashes",
        "bang-does-not-end-it",
        "inner-start-starts-nothing",
        "several-comments",
        "cut-inside-code-too",
        "unclosed-is-kept",
        "blank-line-stops-it",
        "blank-line-of-spaces-and-tabs",
        "next-start-after-a-blank-line",
    ],
)
def test_comments_are_cut_for_the_second_reading(text, cut):
    """Check 14a: the cut that gives checks 3-5 their second reading."""
    assert _without_comments(text) == cut


# Rows for checks 3, 4, 5a (twice) and 5b: the check, a defect written
# plainly, the same defect with an HTML comment spliced into it, and the
# finding (a regular expression) that the check reports for either.
SPLICES = [
    pytest.param(
        test_relative_link_targets_exist_in_the_repository,
        f"See the [guide][g].\n\n[g]: {MISSING_TARGET}",
        f"See the [guide][g].\n\n<!-- x -->[g]: {MISSING_TARGET}",
        re.escape(repr([MISSING_TARGET])),
        id="check-3",
    ),
    pytest.param(
        test_demo_gif_is_the_only_image,
        "![logo](assets/images/logo.png)",
        "!<!-- -->[logo](assets/images/logo.png)",
        re.escape(repr(["source assets/images/logo.png"])),
        id="check-4",
    ),
    pytest.param(
        test_whatsapp_is_spelt_whatsapp,
        "Your own Whatsapp backups.",
        "Your own Whats<!-- -->app backups.",
        r"\[\(\d+, 'Whatsapp'\)\]",
        id="check-5a",
    ),
    pytest.param(
        test_whatsapp_is_spelt_whatsapp,
        "Your own Whatsapp backups.",
        "Your own Whats<!--\n-->app backups.",
        r"\[\(\d+, 'Whatsapp'\)\]",
        id="check-5a-across-lines",
    ),
    pytest.param(
        test_old_repository_slug_is_gone,
        f"Formerly {OLD_SLUG}.",
        f"Formerly {OLD_SLUG.replace('-viewer', '<!-- -->-viewer')}.",
        r"\[\d+\]",
        id="check-5b",
    ),
]


@pytest.mark.parametrize(("check", "plain", "spliced", "finding"), SPLICES)
def test_spliced_comment_does_not_hide_the_defect(
    readme_text, check, plain, spliced, finding
):
    """Check 14b: README.md as it is passes ``check``. With ``plain`` added at
    its end, ``check`` fails and reports ``finding`` for the first reading
    only; with ``spliced`` added instead, for the second reading only."""
    check(readme_text)
    first = r"\{'as it is': " + finding + r"\}"
    with pytest.raises(AssertionError, match=first):
        check(f"{readme_text}\n{plain}\n")
    second = r"\{'comments cut out': " + finding + r"\}"
    with pytest.raises(AssertionError, match=second):
        check(f"{readme_text}\n{spliced}\n")
