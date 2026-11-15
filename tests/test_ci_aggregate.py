"""Checks of the `ci-ok` aggregate and of build-exe as a shadow gate on pull
requests, in .github/workflows/ci.yml (WU-0.3c part 2; plan v13 section 2,
decision-log rows T1-3 and O-13).

PyYAML is not in requirements-dev.txt, so ci.yml is read as text by the small
parser below. It understands the block style the file is written in: 2-space
indents, one key per line, comments after " #", `run: |` block scalars. Every
helper also runs on synthetic text in both states (a good input passes, a
defective one is caught), so a parser that silently matches nothing cannot make
the file checks pass.

The result check that `ci-ok` runs is Python, started by its step as
`python3 -I - <<'PY'`. The tests take that Python out of ci.yml as text and run
it with this interpreter on synthetic `needs` results, so the code these tests
prove in both states is the code CI runs.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
CI = WORKFLOWS / "ci.yml"
SCHEDULED = WORKFLOWS / "scheduled.yml"
RELEASE = WORKFLOWS / "release.yml"

AGGREGATE = "ci-ok"
CHECK_STEP = "Check the result of every needed job"
# The check step's run block is exactly these two lines around the Python.
OPENER = "python3 -I - <<'PY'"
CLOSER = "PY"
# ci-ok's needs: the pull-request-time jobs that existed before WU-0.3c, which
# are in ci-ok from day one (plan v13 section 2). A new gate joins this list
# only after its shadow period (T1-3), by a deliberate edit here.
IN_CI_OK = (
    "lint",
    "security",
    "no-coverage-escape-hatches",
    "coverage-gate",
    "secret-scan",
)
# New gates in shadow: they run and report outside ci-ok's needs until each is
# seen red once and then reports on 3 consecutive pull requests (T1-3).
SHADOW = ("build-exe",)
BUILD_EXE_NEEDS = ["lint", "security", "no-coverage-escape-hatches", "coverage-gate"]
TAGS = "startsWith(github.ref, 'refs/tags/v')"
PULL_REQUESTS = "github.event_name == 'pull_request'"
SPEC_STEP = "Assert the PyInstaller spec is committed"

KEY = re.compile(r"([A-Za-z_][\w-]*):(?: +(.*))?")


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


def triggers(text):
    """The event names under a workflow's `on:`."""
    return list(mapping(top(text)["on"][1], 2))


def inline_list(value):
    """The items of a one-line flow list such as `[a, b]`."""
    assert value.startswith("[") and value.endswith("]"), (
        "not a one-line list: %r" % value
    )
    return [unquote(item.strip()) for item in value[1:-1].split(",") if item.strip()]


def job(text, name):
    """The body lines of one job; a missing job fails with its name."""
    jobs = job_blocks(text)
    assert name in jobs, "no %s job" % name
    return jobs[name]


def needs_of(text, name=AGGREGATE):
    """The jobs that job `name` needs, from its one-line `needs:` list."""
    keys = mapping(job(text, name), 4)
    assert "needs" in keys, "%s has no needs" % name
    return inline_list(keys["needs"][0])


def steps(body):
    """The steps of a job body, each as mapping(lines, 8)."""
    keys = mapping(body, 4)
    assert "steps" in keys, "a job without steps"
    found = []
    for raw in keys["steps"][1]:
        if raw.startswith("      - "):
            found.append(["        " + raw[8:]])
        elif found:
            found[-1].append(raw)
    return [mapping(lines, 8) for lines in found]


def step_named(body, name):
    """The one step of a job body whose `name:` is `name`."""
    found = [
        step for step in steps(body) if unquote(step.get("name", ("",))[0]) == name
    ]
    assert len(found) == 1, "%d steps named %r" % (len(found), name)
    return found[0]


def block(entry):
    """The lines of a `key: |` block scalar, from mapping()'s (value, body).

    The block ends where YAML ends it: at the first non-blank line indented
    less than its first line. Trailing blank lines are dropped.
    """
    value, body = entry
    assert value == "|", "not a literal block scalar: %r" % value
    lines, indent = [], None
    for raw in body:
        if not raw.strip():
            lines.append("")
            continue
        width = len(raw) - len(raw.lstrip(" "))
        if indent is None:
            indent = width
        elif width < indent:
            break
        lines.append(raw[indent:].rstrip())
    while lines and not lines[-1]:
        lines.pop()
    return lines


def check_step(text):
    """(ci-ok's result-check step as mapping(), the Python its run block hands
    to `python3 -I -`). The run block must be exactly OPENER, the Python and
    CLOSER, so the tests run everything the step runs."""
    step = step_named(job(text, AGGREGATE), CHECK_STEP)
    assert "run" in step, "the check step has no run block"
    lines = block(step["run"])
    assert lines[:1] == [OPENER], "the run block does not start with %r" % OPENER
    assert lines[-1:] == [CLOSER] and lines[1:].count(CLOSER) == 1, (
        "the run block does not end with its one %r line" % CLOSER
    )
    return step, "\n".join(lines[1:-1]) + "\n"


# --------------------------------------------------- running the check script
def run_check(script, needs_json, event="pull_request", skip_allowed=""):
    """Run the step's Python as the step does (an isolated interpreter reading
    the script from stdin) with its three inputs; None leaves an input unset.
    Returns (exit code, everything it printed)."""
    env = dict(os.environ)
    for name, value in (
        ("NEEDS_JSON", needs_json),
        ("EVENT_NAME", event),
        ("SKIP_ALLOWED", skip_allowed),
    ):
        env.pop(name, None)
        if value is not None:
            env[name] = value
    done = subprocess.run(
        [sys.executable, "-I", "-"],
        input=script,
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
        check=False,
    )
    return done.returncode, done.stdout + done.stderr


def ended(result):
    """One job's entry in `toJSON(needs)`, with this result."""
    return {"result": result, "outputs": {}}


def results(jobs, changed=None):
    """A `toJSON(needs)` text: every job ended "success" unless `changed` gives
    it another entry."""
    entries = {name: ended("success") for name in jobs}
    entries.update(changed or {})
    return json.dumps(entries)


def errors(out):
    """The `::error::` lines the check printed."""
    return [line for line in out.splitlines() if line.startswith("::error::")]


def failed(name, result):
    """The error line the check prints for a job that did not succeed."""
    return "::error::ci-ok: %s did not succeed (result: %s)" % (name, result)


# ------------------------------------------------- the parser in both states
SAMPLE = """\
on:
  pull_request:
jobs:
  first:
    runs-on: ubuntu-latest
    steps:
      - run: exit 0
  ci-ok:
    # the aggregate
    if: always()
    needs: [first, "second"]
    steps:
      - name: Check the result of every needed job
        env:
          NEEDS_JSON: ${{ toJSON(needs) }}
        shell: bash
        run: |
          python3 -I - <<'PY'
          import sys

          print("ran: a # b", sys.argv[0])  # a comment
          PY
      # a comment between steps ends the block above
      - name: after
        run: exit 1
"""
SAMPLE_SCRIPT = 'import sys\n\nprint("ran: a # b", sys.argv[0])  # a comment\n'


def test_mapping_rejects_what_it_cannot_read():
    with pytest.raises(AssertionError, match="duplicate key a"):
        mapping(["a: 1", "a: 2"], 0)
    with pytest.raises(AssertionError, match="unexpected line at indent 0"):
        mapping(["  a: 1"], 0)


def test_inline_list_reads_one_line_lists_only():
    assert inline_list("[a, 'b', \"c-d\"]") == ["a", "b", "c-d"]
    assert inline_list("[]") == []
    with pytest.raises(AssertionError, match="not a one-line list"):
        inline_list("a")


def test_check_step_takes_exactly_the_python_between_the_wrapper_lines():
    step, script = check_step(SAMPLE)
    assert script == SAMPLE_SCRIPT
    assert values(step["env"][1], 10) == {"NEEDS_JSON": "${{ toJSON(needs) }}"}
    assert needs_of(SAMPLE) == ["first", "second"]
    assert triggers(SAMPLE) == ["pull_request"]
    # Every comment line of the job, the one between its steps included.
    assert comments(job(SAMPLE, AGGREGATE)) == (
        "the aggregate a comment between steps ends the block above"
    )


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("python3 -I - <<'PY'", "python3 - <<'PY'", "does not start with"),
        ("          PY\n", "          PY\n          echo after\n", "does not end"),
        ("          PY\n", "", "does not end"),
        ("name: after", "name: Check the result of every needed job", "2 steps"),
        ("name: Check the result of every needed job", "name: other", "0 steps"),
        ("run: |\n          python3", "run: >\n          python3", "not a literal"),
        ("  ci-ok:\n", "  aggregate:\n", "no ci-ok job"),
        ('    needs: [first, "second"]\n', "", "ci-ok has no needs"),
    ],
)
def test_check_step_rejects_a_changed_shape(old, new, message):
    assert old in SAMPLE
    changed = SAMPLE.replace(old, new)
    with pytest.raises(AssertionError, match=message):
        check_step(changed)
        needs_of(changed)


def test_run_check_runs_the_python_it_is_given_in_both_states():
    _, script = check_step(SAMPLE)
    code, out = run_check(script, None)
    assert (code, out) == (0, "ran: a # b -\n")
    code, out = run_check(script.replace("print(", "sys.exit(3) or print("), None)
    assert (code, out) == (3, "")


def test_run_check_sets_and_unsets_the_three_inputs():
    show = "import os\nprint(sorted(k for k in os.environ if k in %r))\n" % (
        ["EVENT_NAME", "NEEDS_JSON", "SKIP_ALLOWED"],
    )
    assert run_check(show, "{}")[1] == "['EVENT_NAME', 'NEEDS_JSON', 'SKIP_ALLOWED']\n"
    assert run_check(show, None, None, None)[1] == "[]\n"


# ------------------------------------------------------------ the real file
@pytest.fixture
def ci_text():
    return read(CI)


@pytest.fixture
def needed(ci_text):
    return needs_of(ci_text)


@pytest.fixture
def script(ci_text):
    return check_step(ci_text)[1]


def test_ci_ok_runs_always_and_needs_exactly_the_day_one_gates(ci_text):
    keys = values(job(ci_text, AGGREGATE), 4)
    assert keys.get("name") == AGGREGATE
    assert keys.get("if") == "always()"
    needs = needs_of(ci_text)
    assert len(set(needs)) == len(needs), "a job is needed twice"
    assert sorted(needs) == sorted(IN_CI_OK)


def test_every_other_job_is_needed_by_ci_ok_or_is_a_shadow_gate(ci_text):
    others = [name for name in job_blocks(ci_text) if name != AGGREGATE]
    assert sorted(needs_of(ci_text) + list(SHADOW)) == sorted(others)


def test_no_scheduled_or_release_job_feeds_ci_ok(ci_text):
    # O-13: ci.yml has no schedule, and no job id of the scheduled or release
    # workflows appears among ci-ok's needs.
    assert "pull_request" in triggers(ci_text)
    assert "schedule" not in triggers(ci_text)
    needs = set(needs_of(ci_text))
    for path in (SCHEDULED, RELEASE):
        others = job_blocks(read(path))
        assert others, path.name
        assert needs.isdisjoint(others), path.name


def test_skip_allowed_is_empty_because_no_needed_job_has_a_condition(ci_text):
    step, _ = check_step(ci_text)
    entries = values(step["env"][1], 10)["SKIP_ALLOWED"].split()
    jobs = job_blocks(ci_text)
    for entry in entries:
        name, _, event = entry.partition(":")
        assert name in needs_of(ci_text), entry
        assert "if" in mapping(jobs[name], 4), entry
        assert event in triggers(ci_text), entry
    # Today every needed job runs on every event of ci.yml, so none of them
    # may be skipped; a needed job that gains an `if:` must be listed here.
    conditional = [name for name in needs_of(ci_text) if "if" in mapping(jobs[name], 4)]
    assert conditional == []
    assert entries == []


def test_ci_ok_comment_says_why_and_when_shadow_gates_join(ci_text):
    text = comments(job(ci_text, AGGREGATE))
    for phrase in (
        "T1-3",
        "shadow",
        "seen red once",
        "3 consecutive",
        "build-exe",
        "WU-0.3d",
        "O-13",
    ):
        assert phrase in text, phrase


def test_ci_ok_meets_the_floor_and_reads_nothing(ci_text):
    body = job(ci_text, AGGREGATE)
    keys = values(body, 4)
    assert keys.get("runs-on") == "ubuntu-latest"
    assert keys.get("permissions") == "{}"
    minutes = keys.get("timeout-minutes", "")
    assert minutes.isdigit() and 1 <= int(minutes) <= 10, minutes
    code = [uncomment(raw) for raw in body]
    assert [line for line in code if "uses:" in line] == []
    assert [line for line in code if "continue-on-error" in line] == []
    assert [line for line in code if "|| true" in line] == []


def test_check_step_reads_its_inputs_from_env_and_always_runs(ci_text):
    step, _ = check_step(ci_text)
    env = values(step["env"][1], 10)
    assert sorted(env) == ["EVENT_NAME", "NEEDS_JSON", "SKIP_ALLOWED"]
    assert env["NEEDS_JSON"] == "${{ toJSON(needs) }}"
    assert env["EVENT_NAME"] == "${{ github.event_name }}"
    assert unquote(step["shell"][0]) == "bash"
    # No expression inside the script (zizmor's template-injection rule), and
    # no step condition or escape hatch that could make the check not run.
    assert "${{" not in "\n".join(block(step["run"]))
    assert "if" not in step
    assert "continue-on-error" not in step


def test_result_check_passes_when_every_needed_job_succeeded(script, needed):
    code, out = run_check(script, results(needed))
    assert code == 0, out
    for name in needed:
        assert re.search(r"^%s +success +ok$" % re.escape(name), out, re.M), name
    assert "ci-ok: all %d needed jobs passed" % len(needed) in out
    assert errors(out) == []


BAD = [
    ("failure", ended("failure"), "failure"),
    ("cancelled", ended("cancelled"), "cancelled"),
    ("skipped-not-listed", ended("skipped"), "skipped"),
    ("unknown-result", ended("neutral"), "neutral"),
    ("null-result", ended(None), "None"),
    ("no-result", {"outputs": {}}, "None"),
    ("not-an-object", "success", "None"),
]


@pytest.mark.parametrize(
    ("position", "entry", "shown"),
    [(i, entry, shown) for i, (_, entry, shown) in enumerate(BAD)],
    ids=[case for case, _, _ in BAD],
)
def test_result_check_fails_when_a_needed_job_did_not_succeed(
    script, needed, position, entry, shown
):
    # Each case lands on another needed job, so no position goes unchecked.
    name = needed[position % len(needed)]
    code, out = run_check(script, results(needed, {name: entry}))
    assert code == 1, out
    assert errors(out) == [failed(name, shown)]
    assert len(re.findall(r" ok$", out, re.M)) == len(needed) - 1


def test_result_check_reports_every_job_that_failed(script, needed):
    every = results(needed, {name: ended("failure") for name in needed})
    code, out = run_check(script, every)
    assert code == 1, out
    assert errors(out) == [failed(name, "failure") for name in sorted(needed)]


def test_result_check_accepts_skipped_for_a_job_listed_for_this_event(script, needed):
    name = needed[-1]
    skipped = results(needed, {name: ended("skipped")})
    code, out = run_check(script, skipped, "pull_request", name + ":pull_request")
    assert code == 0, out
    assert re.search(r"^%s +skipped +ok \(" % re.escape(name), out, re.M), out
    assert errors(out) == []


def test_result_check_rejects_skipped_for_a_job_listed_for_another_event(
    script, needed
):
    name = needed[-1]
    skipped = results(needed, {name: ended("skipped")})
    code, out = run_check(script, skipped, "push", name + ":pull_request")
    assert code == 1, out
    assert errors(out) == [failed(name, "skipped")]


@pytest.mark.parametrize("result", ["failure", "cancelled"])
def test_a_listed_job_that_ran_must_still_succeed(script, needed, result):
    name = needed[0]
    listed = name + ":pull_request"
    assert run_check(script, results(needed), "pull_request", listed)[0] == 0
    code, out = run_check(
        script, results(needed, {name: ended(result)}), "pull_request", listed
    )
    assert code == 1, out
    assert errors(out) == [failed(name, result)]


@pytest.mark.parametrize(
    "entry",
    ["lint", ":push", "lint:", "lint:push:extra", "lint:Push", "no-such-job:push"],
)
def test_result_check_rejects_a_bad_skip_allowed_entry(script, needed, entry):
    code, out = run_check(script, results(needed), "push", entry)
    assert code == 1, out
    assert len(errors(out)) == 1, out
    assert errors(out)[0].startswith("::error::ci-ok: SKIP_ALLOWED "), out


@pytest.mark.parametrize(
    "needs_json", [None, "", "{}", "[]", "null", "not json", '"success"', "[{}]"]
)
def test_result_check_fails_when_it_received_no_results(script, needs_json):
    code, out = run_check(script, needs_json)
    assert code == 1, out
    assert errors(out) == [
        "::error::ci-ok: no needed-job results arrived (NEEDS_JSON is unset,"
        " empty or not a JSON object), and a check that checked nothing is"
        " never green"
    ]


# --------------------------------------------------------------- build-exe
def test_build_exe_runs_on_v_tags_and_on_pull_requests(ci_text):
    keys = values(job(ci_text, "build-exe"), 4)
    assert keys.get("if") == "%s || %s" % (TAGS, PULL_REQUESTS)
    assert inline_list(keys.get("needs", "")) == BUILD_EXE_NEEDS
    assert "tags only" not in keys.get("name", "")


def test_build_exe_is_a_shadow_gate_outside_ci_ok(ci_text):
    assert "build-exe" not in needs_of(ci_text)
    text = comments(job(ci_text, "build-exe"))
    for phrase in (
        "shadow",
        "T1-3",
        "ci-ok",
        "seen red once",
        "3 consecutive",
        "WU-0.3d",
        "WU-3.6",
    ):
        assert phrase in text, phrase


def test_build_exe_has_no_escape_hatch(ci_text):
    code = "\n".join(uncomment(raw) for raw in job(ci_text, "build-exe"))
    assert "continue-on-error" not in code
    assert "|| true" not in code


def test_build_exe_asks_git_that_the_spec_is_committed_before_building(ci_text):
    body = job(ci_text, "build-exe")
    names = [unquote(step.get("name", ("",))[0]) for step in steps(body)]
    assert names.index(SPEC_STEP) < names.index("PyInstaller build")
    run = "\n".join(block(step_named(body, SPEC_STEP)["run"]))
    assert "git ls-files -- '*.spec'" in run
    assert "grep -qxF 'WhatsAppArchiveViewer.spec'" in run
    assert "[ ! -f WhatsAppArchiveViewer.spec ]" in run


def test_build_exe_uploads_the_exe_on_v_tags_only(ci_text):
    uploads = [
        step
        for step in steps(job(ci_text, "build-exe"))
        if step.get("uses", ("",))[0].startswith("actions/upload-artifact@")
    ]
    assert len(uploads) == 1
    assert uploads[0].get("if", ("",))[0] == TAGS
