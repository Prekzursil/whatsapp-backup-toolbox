"""The test suite is a regular package on purpose.

As a bare directory it is a namespace package, and Python prefers any regular
package named ``tests`` found anywhere on ``sys.path`` over it, whatever the
order. One stray ``tests`` package in site-packages, or one editable install
that puts another project's root on the path, is then enough to make
``python -I -X utf8 -m pytest tests/`` fail to collect with
``No module named 'tests.fixtures'`` (both happened on one machine). With this
file, the repository's own package wins by position on the path.
"""
