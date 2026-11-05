#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""Tests for the two legacy Kivy-era helper modules in ``Utility``.

Scope
-----
``Utility/Utils.py``    -- ``fix_emojis`` / ``strip_quotes`` / ``check_path``
``Utility/observer.py`` -- the ``Observer`` abstract superclass

Neither module is dead code: ``Utils`` is imported by
``Controller/login_screen.py`` and by the ``View/{ChatScreen,LoginScreen,
MainScreen}`` modules, and ``observer.Observer`` is the second base class of
``View/base_screen.BaseScreenView``.  Both were simply never exercised by a
test, so the behaviour pinned below is the behaviour the Kivy GUI already
depends on.

Why an ``emoji`` stand-in may be installed
------------------------------------------
``Utility/Utils.py`` imports ``emoji`` at *module* scope even though only
``fix_emojis`` needs it, so the whole module -- including the two path
helpers that have nothing to do with emoji -- is unimportable wherever the
GUI's ``emoji`` dependency is absent.  The coverage-gated test environment is
such a place.

``_install_emoji_if_missing`` therefore registers a minimal ``emoji`` module
*only when the real one cannot be imported*.  ``_stub_replace_emoji``
reimplements the ``emoji.replace_emoji`` contract exactly as observed from the
real library (emoji 2.16.0): a ``replace`` callable is invoked once per emoji
character as ``replace(chars, data_dict)`` and its return value is substituted
in place, non-emoji characters pass through untouched, and plain-text
shortcodes such as ``:smile:`` are *not* touched.  Every expected string in
this file was first verified against the real library, so the assertions hold
identically whether the real package or the stand-in is in play.

The code under test is ``Utils.fix_emojis`` itself -- the stand-in replaces a
third-party collaborator, never the function being asserted on.
"""

import runpy
import sys
import types
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Built from code points rather than literal glyphs so the expectations cannot
# be perturbed by source-encoding surprises on Windows.
GRINNING = chr(0x1F600)  # U+1F600 GRINNING FACE
PARTY = chr(0x1F389)  # U+1F389 PARTY POPPER

# Only the two code points this file uses; a stand-in needs no more.
_STUB_EMOJI_DATA = {
    GRINNING: {"en": ":grinning_face:", "E": 1.0},
    PARTY: {"en": ":party_popper:", "E": 0.6},
}


def _stub_replace_emoji(string, replace="", version=-1):
    """Minimal stand-in for ``emoji.replace_emoji``.

    Mirrors the real signature and the real callback protocol: ``replace`` may
    be a callable taking ``(chars, data_dict)`` and returning the replacement
    text, or a plain string used for every match.
    """
    pieces = []
    for char in string:
        data = _STUB_EMOJI_DATA.get(char)
        if data is None:
            pieces.append(char)
        elif callable(replace):
            pieces.append(replace(char, dict(data)))
        else:
            pieces.append(replace)
    return "".join(pieces)


def _install_emoji_if_missing():
    """Register the stand-in ``emoji`` module iff the real one is unavailable.

    Returns ``True`` when the stand-in was installed, ``False`` when the real
    library is in use.
    """
    try:
        import emoji  # noqa: F401
    except ImportError:
        stub = types.ModuleType("emoji")
        stub.__version__ = "0.0.0+test-stand-in"
        stub.replace_emoji = _stub_replace_emoji
        sys.modules["emoji"] = stub
        return True
    return False


EMOJI_IS_STUBBED = _install_emoji_if_missing()

from Utility import Utils  # noqa: E402  (must follow the emoji shim)
from Utility.observer import Observer  # noqa: E402


# --------------------------------------------------------------------------
# sanity: the stand-in, when used, really does honour the callback protocol
# --------------------------------------------------------------------------


def test_emoji_dependency_is_resolvable_and_exposes_the_callback_protocol():
    """Whichever ``emoji`` is in play must support a ``(chars, data_dict)``
    callback -- that protocol is what ``fix_emojis`` is built on."""
    import emoji

    seen = []

    def record(chars, data_dict):
        seen.append((chars, isinstance(data_dict, dict)))
        return "<%s>" % chars

    assert emoji.replace_emoji("a" + GRINNING + "b", replace=record) == (
        "a<" + GRINNING + ">b"
    )
    assert seen == [(GRINNING, True)]


# --------------------------------------------------------------------------
# Utils.fix_emojis
# --------------------------------------------------------------------------


def test_fix_emojis_wraps_every_emoji_in_kivy_font_markup():
    text = "hi " + GRINNING + " there " + PARTY + "!"
    assert Utils.fix_emojis(text, "Symbola") == (
        "hi [font=Symbola]"
        + GRINNING
        + "[/font] there [font=Symbola]"
        + PARTY
        + "[/font]!"
    )


def test_fix_emojis_wraps_adjacent_emoji_separately():
    assert Utils.fix_emojis(GRINNING + PARTY, "Symbola") == (
        "[font=Symbola]" + GRINNING + "[/font][font=Symbola]" + PARTY + "[/font]"
    )


def test_fix_emojis_uses_the_font_passed_on_each_call():
    """The inner ``add_font`` closes over ``font``; a hardcoded or stale font
    would show up here."""
    assert Utils.fix_emojis(GRINNING, "NotoEmoji") == (
        "[font=NotoEmoji]" + GRINNING + "[/font]"
    )
    assert Utils.fix_emojis(GRINNING, "Symbola") == (
        "[font=Symbola]" + GRINNING + "[/font]"
    )


def test_fix_emojis_accepts_a_font_path_with_separators_verbatim():
    font = "assets/fonts/Symbola.ttf"
    assert Utils.fix_emojis(PARTY, font) == "[font=" + font + "]" + PARTY + "[/font]"


@pytest.mark.parametrize(
    "text",
    [
        "plain ascii, no pictographs",
        "",
        "a : b :smile: c",  # a colon shortcode is text, not an emoji
        "[font=Already]markup[/font]",
    ],
)
def test_fix_emojis_leaves_emoji_free_text_untouched(text):
    assert Utils.fix_emojis(text, "Symbola") == text


def test_fix_emojis_returns_a_new_string_and_does_not_mutate_its_input():
    text = "x " + GRINNING
    result = Utils.fix_emojis(text, "Symbola")
    assert text == "x " + GRINNING
    assert result != text


# --------------------------------------------------------------------------
# Utils.strip_quotes
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        # both ends quoted -> the pair is removed
        ('"C:/Users/example/msgstore.db"', "C:/Users/example/msgstore.db"),
        ('"spaced path/db file.db"', "spaced path/db file.db"),
        ('""', ""),
        # a lone double quote satisfies startswith AND endswith, so the
        # documented slice ``path[1:-1]`` collapses it to the empty string
        ('"', ""),
        ('"a"b"', 'a"b'),
    ],
)
def test_strip_quotes_removes_a_surrounding_pair(given, expected):
    assert Utils.strip_quotes(given) == expected


@pytest.mark.parametrize(
    "given",
    [
        "C:/Users/example/msgstore.db",  # neither end quoted
        '"C:/Users/example/msgstore.db',  # leading quote only
        'C:/Users/example/msgstore.db"',  # trailing quote only
        "",  # nothing to strip
        "'single quoted'",  # only double quotes are stripped
        'say "hi" now',  # quotes in the middle are preserved
    ],
)
def test_strip_quotes_returns_unquoted_input_unchanged(given):
    assert Utils.strip_quotes(given) is given


def test_strip_quotes_strips_only_one_pair_per_call():
    assert Utils.strip_quotes('""nested""') == '"nested"'
    assert Utils.strip_quotes(Utils.strip_quotes('""nested""')) == "nested"


# --------------------------------------------------------------------------
# Utils.check_path
# --------------------------------------------------------------------------


def test_check_path_treats_a_missing_argument_as_ok():
    """``None`` means "no path was supplied", which the GUI treats as valid
    (nothing to validate) rather than as a broken path."""
    assert Utils.check_path() is True


def test_check_path_treats_an_explicit_none_as_ok():
    assert Utils.check_path(None) is True


def test_check_path_accepts_an_existing_file(tmp_path):
    target = tmp_path / "msgstore.db"
    target.write_bytes(b"SQLite format 3\x00")
    assert Utils.check_path(str(target)) is True


def test_check_path_accepts_an_existing_directory(tmp_path):
    assert Utils.check_path(str(tmp_path)) is True


def test_check_path_rejects_a_path_that_does_not_exist(tmp_path):
    assert Utils.check_path(str(tmp_path / "absent.db")) is False


def test_check_path_rejects_the_empty_string_rather_than_treating_it_as_none():
    assert Utils.check_path("") is False


def test_check_path_accepts_a_pathlib_path(tmp_path):
    """``os.path.exists`` is os.PathLike-aware, so callers are not forced to
    stringify first."""
    target = tmp_path / "key"
    target.write_bytes(b"\x00" * 158)
    assert Utils.check_path(target) is True
    assert Utils.check_path(tmp_path / "absent") is False


# --------------------------------------------------------------------------
# Utils as a script: the ``__main__`` guard
# --------------------------------------------------------------------------


def test_running_utils_as_a_script_is_a_side_effect_free_no_op():
    """``Utils.py`` ends in an ``if __name__ == '__main__': pass`` guard.
    Executing the file as a script must therefore define exactly the same
    helpers, behaving identically, and do nothing else."""
    namespace = runpy.run_path(Utils.__file__, run_name="__main__")

    assert namespace["__name__"] == "__main__"
    assert namespace["strip_quotes"]('"q"') == "q"
    assert namespace["strip_quotes"]("q") == "q"
    assert namespace["check_path"](None) is True
    assert namespace["check_path"]("") is False
    assert namespace["fix_emojis"](GRINNING, "Symbola") == (
        "[font=Symbola]" + GRINNING + "[/font]"
    )
    # the guard body is a bare ``pass``: no extra public names appear
    assert {
        name for name in namespace if not name.startswith("_")
    } == {"os", "emoji", "fix_emojis", "strip_quotes", "check_path"}


# --------------------------------------------------------------------------
# observer.Observer
# --------------------------------------------------------------------------


def test_observer_is_instantiable_and_its_hook_is_a_no_op():
    assert Observer().model_is_changed() is None


def test_observer_hook_takes_no_arguments_beyond_self():
    observer = Observer()
    with pytest.raises(TypeError):
        observer.model_is_changed("unexpected")


def test_observer_subclass_overrides_the_no_op_hook():
    class Recorder(Observer):
        def __init__(self):
            self.calls = 0

        def model_is_changed(self):
            self.calls += 1
            return "repainted"

    recorder = Recorder()
    assert isinstance(recorder, Observer)
    assert recorder.model_is_changed() == "repainted"
    assert recorder.model_is_changed() == "repainted"
    assert recorder.calls == 2


def test_observer_subclass_may_inherit_the_no_op_hook():
    class Passive(Observer):
        pass

    assert Passive().model_is_changed() is None


def test_observer_works_as_a_second_base_class():
    """``View/base_screen.BaseScreenView`` is declared as
    ``class BaseScreenView(MDScreen, Observer)``.  ``Observer`` must therefore
    mix in after another base without disturbing that base's ``__init__`` or
    the MRO -- asserted here against a stand-in widget so the test needs no
    Kivy."""

    class Widget:
        def __init__(self, label):
            self.label = label

    class ScreenView(Widget, Observer):
        pass

    view = ScreenView("chat")
    assert view.label == "chat"
    assert view.model_is_changed() is None
    assert ScreenView.__mro__ == (ScreenView, Widget, Observer, object)


def test_observer_notification_round_trip_matches_the_base_model_contract():
    """``Model/base_model.BaseScreenModel`` keeps a list of observers, matches
    on ``observer.name`` and calls ``model_is_changed()``.  Replaying that loop
    proves ``Observer`` subclasses are drop-in for it."""

    class ScreenView(Observer):
        def __init__(self, name):
            self.name = name
            self.repaints = 0

        def model_is_changed(self):
            self.repaints += 1

    chat, login = ScreenView("chat screen"), ScreenView("login screen")
    observers = [chat, login]

    for observer in observers:
        if observer.name == "chat screen":
            observer.model_is_changed()

    assert (chat.repaints, login.repaints) == (1, 0)
