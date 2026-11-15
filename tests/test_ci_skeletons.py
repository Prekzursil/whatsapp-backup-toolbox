"""Text-level checks of the CI skeletons from WU-0.3c part 1 (plan v13, O-13).

Files checked: .github/workflows/scheduled.yml, .github/workflows/release.yml
and .github/dependabot.yml. PyYAML is not in requirements-dev.txt, so the files
are read as text by the small parser below. It understands the block style the
files are written in: 2-space indents, one key per line, comments after " #".
Every helper also runs on synthetic text in both states (a good input passes, a
defective one is caught), so a parser that silently matches nothing cannot make
the file checks pass.

The guard on every skeleton job is `if: false && <condition>`: `&&` stops at
the literal `false`, so the job is always skipped, as with a bare `if: false`.
The bare form is not used because actionlint (1.7.11) reports a constant
condition (`if: false`, `if: ${{ false }}`, ...) as an `if-cond` error.
"""

import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHEDULED = ROOT / ".github" / "workflows" / "scheduled.yml"
RELEASE = ROOT / ".github" / "workflows" / "release.yml"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"

# O-13: the scheduled lanes, one job each.
LANES = ("nightly", "daily", "weekly")
KEY = re.compile(r"([A-Za-z_][\w-]*):(?: +(.*))?")
# Always false: `false`, or `false && rest` with no `||` in the rest (because
# `false && a || b` reads as `(false && a) || b`, which can be true).
GUARD = re.compile(r"false(?: && (?!.*\|\|).+)?")
CRON_ITEM = re.compile(r' *- cron: "([^"]+)" +# (\w+) lane\b.*')
# A `uses:` pinned to a full commit, with the version in a trailing comment.
SHA_PIN = re.compile(r"uses: +[\w.-]+/[\w./-]+@[0-9a-f]{40} +# +v\d\S*")
# File names that Dependabot's pip ecosystem reads.
MANIFEST = re.compile(
    r"requirements[\w.-]*\.(txt|in)|pyproject\.toml|setup\.(py|cfg)|Pipfile"
)
# Directories outside the source tree: hidden ones, environments, build output.
NOT_SOURCE = re.compile(
    r"\..*|__pycache__|build|dist|node_modules|.*venv.*|site-packages"
)


# --------------------------------------------------------------------- parser
def read(path):
    """The text of a checked file; a missing file fails with its name."""
    assert path.is_file(), "missing: " + path.relative_to(ROOT).as_posix()
    return path.read_text(encoding="utf-8")


def uncomment(line):
    """`line` without its comment and trailing blanks; a '#' in quotes stays."""
    quote = None
    for i, char in enumerate(line):
        if quote:
            quote = None if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def unquote(value):
    """A YAML scalar without its surrounding quotes."""
    if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1]
    return value


def mapping(lines, indent):
    """{key: (inline value as written, body lines)} for keys at `indent` spaces.

    A key's body is every raw line below it, comments included, up to the next
    key at this indent. Any other line at this indent or shallower is an error.
    """
    found, body = {}, None
    for raw in lines:
        line = uncomment(raw)
        width = len(line) - len(line.lstrip(" "))
        if body is not None and (not line or width > indent):
            body.append(raw)
            continue
        if not line:
            continue
        match = KEY.fullmatch(line[indent:]) if width == indent else None
        assert match, "unexpected line at indent %d: %r" % (indent, line.strip())
        assert match.group(1) not in found, "duplicate key " + match.group(1)
        body = []
        found[match.group(1)] = ((match.group(2) or "").strip(), body)
    return found


def values(lines, indent):
    """{key: inline value without quotes} for the keys at `indent` spaces."""
    return {key: unquote(raw) for key, (raw, _) in mapping(lines, indent).items()}


def items(lines):
    """The values of a block list, one "- value" line each."""
    found = []
    for raw in lines:
        line = uncomment(raw).strip()
        if line:
            assert line.startswith("- "), "not a list item: %r" % line
            found.append(unquote(line[2:].strip()))
    return found


def comments(lines):
    """The comment text of `lines`, joined into one string."""
    return " ".join(
        raw.strip()[1:].strip() for raw in lines if raw.strip().startswith("#")
    )


def top(text):
    """The top-level keys of a YAML file."""
    return mapping(text.splitlines(), 0)


def job_blocks(text):
    """{job id: body lines} of a workflow's `jobs:` block, in file order."""
    keys = top(text)
    assert "jobs" in keys, "no jobs block"
    return {name: body for name, (_, body) in mapping(keys["jobs"][1], 2).items()}


def unguarded(text):
    """The jobs whose job-level condition is not an always-false GUARD."""
    return [
        name
        for name, body in job_blocks(text).items()
        if not GUARD.fullmatch(mapping(body, 4).get("if", ("",))[0])
    ]


def floor_problems(text):
    """How a workflow falls short of the floor WU-0.3a sets (empty: none)."""
    keys = top(text)
    problems = []
    permissions = keys.get("permissions")
    if permissions is None:
        problems.append("no top-level permissions")
    elif permissions[0] != "{}" and values(permissions[1], 2) != {"contents": "read"}:
        problems.append("top-level permissions are neither {} nor contents: read")
    if not values(keys.get("concurrency", ("", []))[1], 2).get("group"):
        problems.append("no concurrency group")
    for name, body in job_blocks(text).items():
        minutes = values(body, 4).get("timeout-minutes", "")
        if not (minutes.isdigit() and int(minutes) > 0):
            problems.append("job %s has no timeout-minutes" % name)
    for raw in text.splitlines():
        if re.match(r" *(- +)?uses:", raw) and not SHA_PIN.search(raw):
            problems.append("not pinned to a commit: " + raw.strip())
    code = "\n".join(uncomment(raw) for raw in text.splitlines())
    if "continue-on-error" in code or "|| true" in code:
        problems.append("an escape hatch: continue-on-error or || true")
    return problems


def lane_crons(text):
    """{lane: cron} of the `schedule:` list; each item's comment names a lane."""
    lanes = {}
    for raw in mapping(top(text)["on"][1], 2)["schedule"][1]:
        if uncomment(raw).strip():
            match = CRON_ITEM.fullmatch(raw.rstrip())
            assert match, "a cron without a lane comment: " + raw.strip()
            assert match.group(2) not in lanes, "two crons for " + match.group(2)
            lanes[match.group(2)] = match.group(1)
    return lanes


def cron_problems(cron, weekly):
    """How a lane's cron falls short: five fields, one fixed minute off the
    hour, one fixed hour, every day (one weekday for the weekly lane)."""
    fields = cron.split()
    if len(fields) != 5:
        return ["not five fields"]
    minute, hour, day, month, weekday = fields
    problems = []
    if not (minute.isdigit() and 1 <= int(minute) <= 59):
        problems.append("not one fixed minute off the hour")
    if not (hour.isdigit() and int(hour) <= 23):
        problems.append("not one fixed hour")
    if (day, month) != ("*", "*"):
        problems.append("limited to some days or months")
    if weekly and not (weekday.isdigit() and int(weekday) <= 6):
        problems.append("the weekly lane does not run on one weekday")
    if not weekly and weekday != "*":
        problems.append("does not run every day")
    return problems


def updates(text):
    """The entries of dependabot.yml's `updates:` list, each as mapping()."""
    entries = []
    for raw in top(text)["updates"][1]:
        if raw.startswith("  - "):
            entries.append(["    " + raw[4:]])
        elif entries:
            entries[-1].append(raw)
    return [mapping(lines, 4) for lines in entries]


def directories(entry):
    """The directories of one update entry (`directory` or `directories`)."""
    if "directories" in entry:
        return items(entry["directories"][1])
    return [unquote(entry["directory"][0])]


def manifest_dirs(root):
    """The directories, written "/" or "/sub", that hold a pip manifest."""
    found = set()
    for here, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if not NOT_SOURCE.fullmatch(name)]
        if any(MANIFEST.fullmatch(name) for name in files):
            rel = Path(here).relative_to(root).as_posix()
            found.add("/" if rel == "." else "/" + rel)
    return found


# ------------------------------------------------- the parser in both states
SAMPLE = """\
# a header comment
name: sample
on:
  workflow_dispatch:
permissions: {}
concurrency:
  group: sample-${{ github.ref }}
  cancel-in-progress: false
jobs:
  guarded:
    # filled later
    if: false
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "a # in quotes" && exit 1  # no continue-on-error here
  open:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - if: false
        run: exit 1
"""
SAMPLE_STEP = '      - run: echo "a # in quotes" && exit 1  # no continue-on-error here'

CRONS = """\
on:
  schedule:
    - cron: "17 1 * * *"  # nightly lane
    # a comment line between items
    - cron: "29 3 * * 1"  # weekly lane (Mondays)
"""

DEPENDABOT_SAMPLE = """\
version: 2
updates:
  # a comment before the first entry
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
  - package-ecosystem: "pip"
    directories:
      - "/"
      - "/sub"
    schedule:
      interval: "daily"
"""


def test_uncomment_keeps_quoted_hashes_and_drops_comments():
    assert uncomment(SAMPLE_STEP) == '      - run: echo "a # in quotes" && exit 1'
    assert uncomment("    # only a comment") == ""
    assert uncomment("url: https://example.invalid/#x") == (
        "url: https://example.invalid/#x"
    )


def test_mapping_rejects_what_it_cannot_read():
    with pytest.raises(AssertionError, match="duplicate key a"):
        mapping(["a: 1", "a: 2"], 0)
    with pytest.raises(AssertionError, match="unexpected line at indent 0"):
        mapping(["  a: 1"], 0)


def test_unguarded_both_states():
    # The step-level `if: false` of "open" does not guard the job itself.
    assert unguarded(SAMPLE) == ["open"]
    assert unguarded(SAMPLE.replace("  open:\n", "  open:\n    if: false\n")) == []
    guarded = "    if: false && github.event.schedule == '17 1 * * *'\n"
    assert unguarded(SAMPLE.replace("  open:\n", "  open:\n" + guarded)) == []
    for condition in (
        '"false"',  # a quoted string, not the literal
        "false && github.event_name == 'schedule' || true",  # `||` reopens it
        "github.event_name == 'schedule' && false",  # the guard must lead
        "falsey",
    ):
        changed = SAMPLE.replace("    if: false\n", "    if: %s\n" % condition)
        assert unguarded(changed) == ["guarded", "open"], condition


def test_floor_problems_both_states():
    assert floor_problems(SAMPLE) == []
    read_only = SAMPLE.replace("permissions: {}", "permissions:\n  contents: read")
    assert floor_problems(read_only) == []
    assert floor_problems(SAMPLE.replace("permissions: {}\n", "")) == [
        "no top-level permissions"
    ]
    write_all = SAMPLE.replace("permissions: {}", "permissions: write-all")
    assert floor_problems(write_all) == [
        "top-level permissions are neither {} nor contents: read"
    ]
    no_group = SAMPLE.replace("  group: sample-${{ github.ref }}\n", "")
    assert floor_problems(no_group) == ["no concurrency group"]
    assert floor_problems(SAMPLE.replace("    timeout-minutes: 5\n", "")) == [
        "job guarded has no timeout-minutes"
    ]
    tag = SAMPLE.replace(SAMPLE_STEP, "      - uses: actions/checkout@v4")
    assert floor_problems(tag) == [
        "not pinned to a commit: - uses: actions/checkout@v4"
    ]
    pinned = "      - uses: actions/checkout@%s # v4.2.2" % ("ab" * 20)
    assert floor_problems(SAMPLE.replace(SAMPLE_STEP, pinned)) == []
    hatch = SAMPLE.replace(
        "    timeout-minutes: 10\n",
        "    timeout-minutes: 10\n    continue-on-error: true\n",
    )
    assert floor_problems(hatch) == ["an escape hatch: continue-on-error or || true"]


def test_lane_crons_both_states():
    assert lane_crons(CRONS) == {"nightly": "17 1 * * *", "weekly": "29 3 * * 1"}
    with pytest.raises(AssertionError, match="without a lane comment"):
        lane_crons(CRONS.replace("  # weekly lane", ""))
    with pytest.raises(AssertionError, match="two crons for nightly"):
        lane_crons(CRONS.replace("weekly lane", "nightly lane"))


@pytest.mark.parametrize(
    ("cron", "weekly", "expected"),
    [
        ("17 1 * * *", False, []),
        ("29 3 * * 1", True, []),
        ("0 1 * * *", False, ["not one fixed minute off the hour"]),
        ("17 */2 * * *", False, ["not one fixed hour"]),
        ("17 1 1 * *", False, ["limited to some days or months"]),
        ("17 1 * * 1", False, ["does not run every day"]),
        ("29 3 * * *", True, ["the weekly lane does not run on one weekday"]),
        ("29 3 * *", True, ["not five fields"]),
    ],
)
def test_cron_problems_both_states(cron, weekly, expected):
    assert cron_problems(cron, weekly) == expected


def test_updates_and_directories_read_both_forms():
    entries = updates(DEPENDABOT_SAMPLE)
    assert [unquote(e["package-ecosystem"][0]) for e in entries] == [
        "github-actions",
        "pip",
    ]
    assert [directories(e) for e in entries] == [["/"], ["/", "/sub"]]
    assert [values(e["schedule"][1], 6)["interval"] for e in entries] == [
        "weekly",
        "daily",
    ]


def test_manifest_dirs_finds_manifests_and_skips_environments(tmp_path):
    for rel in (
        "requirements.txt",
        "pkg/pyproject.toml",
        "tools/requirements-dev.in",
        ".venv/requirements.txt",
        "wmv-venv/Lib/site-packages/x/requirements.txt",
        "build/requirements.txt",
        "docs/notes.txt",
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n", encoding="utf-8")
    assert manifest_dirs(tmp_path) == {"/", "/pkg", "/tools"}


# ------------------------------------------------------------ the real files
@pytest.fixture
def scheduled_text():
    return read(SCHEDULED)


@pytest.fixture
def release_text():
    return read(RELEASE)


@pytest.fixture
def dependabot_text():
    return read(DEPENDABOT)


def test_the_three_files_exist():
    missing = [
        path.relative_to(ROOT).as_posix()
        for path in (SCHEDULED, RELEASE, DEPENDABOT)
        if not path.is_file()
    ]
    assert missing == []


def test_scheduled_has_one_guarded_job_per_lane(scheduled_text):
    assert tuple(job_blocks(scheduled_text)) == LANES
    assert unguarded(scheduled_text) == []


def test_scheduled_runs_each_lane_on_its_own_cron_and_on_dispatch(scheduled_text):
    assert sorted(mapping(top(scheduled_text)["on"][1], 2)) == [
        "schedule",
        "workflow_dispatch",
    ]
    lanes = lane_crons(scheduled_text)
    assert sorted(lanes) == sorted(LANES)
    # Distinct crons, so a filled lane can tell its runs apart by
    # github.event.schedule.
    assert len(set(lanes.values())) == len(LANES)
    for lane, cron in lanes.items():
        assert cron_problems(cron, weekly=lane == "weekly") == [], lane


def test_scheduled_guards_name_each_lanes_own_cron(scheduled_text):
    lanes = lane_crons(scheduled_text)
    for lane, body in job_blocks(scheduled_text).items():
        assert lane in lanes, lane
        condition = mapping(body, 4).get("if", ("",))[0]
        assert condition == "false && github.event.schedule == '%s'" % lanes[lane]


def test_scheduled_comments_state_the_rules_and_name_wu_3_9(scheduled_text):
    text = comments(scheduled_text.splitlines())
    assert "never counted as green" in text
    assert "never in `ci-ok`" in text
    for lane, body in job_blocks(scheduled_text).items():
        assert "WU-3.9" in comments(body), lane


def test_scheduled_meets_the_floor_and_never_cancels_a_run(scheduled_text):
    assert floor_problems(scheduled_text) == []
    concurrency = values(top(scheduled_text)["concurrency"][1], 2)
    assert concurrency["cancel-in-progress"] == "false"


def test_release_runs_on_v_tags_and_on_dispatch_only(release_text):
    on = mapping(top(release_text)["on"][1], 2)
    assert sorted(on) == ["push", "workflow_dispatch"]
    push = mapping(on["push"][1], 4)
    assert sorted(push) == ["tags"]
    assert items(push["tags"][1]) == ["v*"]


def test_release_jobs_are_all_guarded(release_text):
    assert job_blocks(release_text) != {}
    assert unguarded(release_text) == []


def test_release_comments_state_the_rules_and_name_the_filling_units(release_text):
    text = comments(release_text.splitlines())
    assert "never counted as green" in text
    assert "never in `ci-ok`" in text
    for unit in ("WU-3.6", "WU-3.7a", "WU-3.8", "WU-3.9"):
        assert unit in text, unit
    for job, body in job_blocks(release_text).items():
        assert "Phase 8a" in comments(body), job


def test_release_meets_the_floor_and_never_cancels_a_run(release_text):
    assert floor_problems(release_text) == []
    concurrency = values(top(release_text)["concurrency"][1], 2)
    assert concurrency["cancel-in-progress"] == "false"


def test_dependabot_covers_actions_and_every_pip_manifest(dependabot_text):
    assert top(dependabot_text)["version"][0] == "2"
    entries = {}
    for entry in updates(dependabot_text):
        ecosystem = unquote(entry["package-ecosystem"][0])
        assert ecosystem not in entries, "two entries for " + ecosystem
        entries[ecosystem] = directories(entry)
    assert sorted(entries) == ["github-actions", "pip"]
    assert entries["github-actions"] == ["/"]
    assert sorted(entries["pip"]) == sorted(manifest_dirs(ROOT))


def test_dependabot_is_weekly_with_a_small_limit_and_a_cooldown(dependabot_text):
    entries = updates(dependabot_text)
    assert entries != []
    for entry in entries:
        for key in ("schedule", "open-pull-requests-limit", "cooldown"):
            assert key in entry, key
        assert values(entry["schedule"][1], 6)["interval"] == "weekly"
        # Small: below Dependabot's default of 5 open pull requests.
        assert 1 <= int(entry["open-pull-requests-limit"][0]) <= 3
        # 7 days is the least that zizmor's dependabot-cooldown audit accepts.
        assert int(values(entry["cooldown"][1], 6)["default-days"]) >= 7
        assert "insecure-external-code-execution" not in entry
