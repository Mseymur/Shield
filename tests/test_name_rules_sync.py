"""The browser checks chat names with frontend/src/e2ee/confusables.js; it must stay the same table as confusables.py.
Needs no database: run alone with `pytest --noconftest tests/test_name_rules_sync.py`."""
import importlib.util
import os
import re
import unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
JS_TABLE = os.path.join(ROOT, 'frontend', 'src', 'e2ee', 'confusables.js')
JS_ENTRY = re.compile(r"\[0x([0-9a-f]+), '([a-z0-9])'\]")


def python_table():
    spec = importlib.util.spec_from_file_location('confusables', os.path.join(ROOT, 'confusables.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {k: chr(v) for k, v in module.FOLD_TO_ASCII.items()}


def test_browser_fold_table_matches_the_server_one():
    text = open(JS_TABLE, encoding='utf-8').read()
    assert text.isascii()  # no hidden characters
    js = {int(code, 16): letter for code, letter in JS_ENTRY.findall(text)}
    assert len(js) == text.count('[0x')  # every entry parsed, none listed twice
    assert js == python_table()


def test_marks_in_the_table_are_stripped_the_same_way_in_both():
    # Python drops combining characters (canonical class > 0) before folding; JS has no such property and drops
    # \p{Mn} instead. That is the same for every mark the table folds: Mn ones combine, Mc ones don't.
    for code in python_table():
        category = unicodedata.category(chr(code))
        if category.startswith('M'):
            assert (category == 'Mn') == (unicodedata.combining(chr(code)) > 0), hex(code)
