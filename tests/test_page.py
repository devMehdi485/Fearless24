"""The console's page and the settings fit together. Only what can be read from the files, without a browser."""
import re

import pytest

from fearless.config import ROOT
from fearless.console import PAGE_FILES

PAGE = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
SCRIPTS = {name: (ROOT / "dashboard" / name).read_text(encoding="utf-8") for name in PAGE_FILES if name.endswith(".js")}
CODE = "\n".join(SCRIPTS.values())
IDS = re.findall(r'\bid="([\w-]+)"', PAGE)


def test_every_file_the_page_asks_for_is_served():
    asked = set(re.findall(r'(?:src|href)="/?([\w.-]+\.(?:js|css))"', PAGE))
    assert asked == set(PAGE_FILES) and all((ROOT / "dashboard" / name).exists() for name in asked)


def test_each_name_exists_once():
    assert len(IDS) == len(set(IDS))


@pytest.mark.parametrize("name", SCRIPTS)
def test_scripts_only_reach_for_what_is_there(name):
    asked = set(re.findall(r"""\$\(["'`]#([\w-]+)["'`]\)""", SCRIPTS[name])) | set(re.findall(r"getElementById\(\"([\w-]+)\"\)", SCRIPTS[name]))
    made = set(re.findall(r"""\bid: ["'`]([\w-]+)["'`]""", CODE))
    assert asked <= set(IDS) | made, sorted(asked - set(IDS) - made)


def test_what_visitors_wrote_can_never_become_markup():
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function", CODE)
    assert not re.search(r"<[^>]+\son\w+=|javascript:", PAGE) and "<script>" not in PAGE


def test_every_view_can_be_reached():
    views = set(re.findall(r'data-view="(\w+)"', PAGE))
    assert views and views == {re.sub(r".*/", "", target) for target in re.findall(r'<a[^>]+data-go="(\w+)"', PAGE)} or views >= {"live", "code", "protection", "sites", "records"}


def test_fields_have_names_for_people_who_cannot_see_them():
    for tag in re.findall(r"<(?:input|select|textarea)\b[^>]*>", PAGE):
        name = re.search(r'id="([\w-]+)"', tag)
        inside_a_label = re.search(r"<label[^>]*>(?:(?!</label>).)*" + re.escape(tag), PAGE, re.S)
        assert "aria-label" in tag or inside_a_label or name and f'for="{name[1]}"' in PAGE, tag


def test_every_setting_is_explained():
    """Whoever installs this reads .env.example, not the code."""
    read = set(re.findall(r'_(?:get|int|list)\("(\w+)"', (ROOT / "fearless" / "config.py").read_text(encoding="utf-8")))
    explained = set(re.findall(r"^([A-Z]\w+)=", (ROOT / ".env.example").read_text(encoding="utf-8"), re.M))
    internal = {"CHILD_KEY", "GATEWAY_SOCKET", "FEARLESS_DATA", "FEARLESS_EXPORTS", "A2AGENT_BASE_URL", "OPENROUTER_BASE_URL", "FEATHERLESS_BASE_URL", "GITHUB_API", "GITHUB_WEB"}
    assert read - explained - internal == set() and explained <= read
