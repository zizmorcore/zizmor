#!/usr/bin/env -S uv run --script --locked
# /// script
# requires-python = ">=3.13"
# ///

# render-sponsors: take sponsors.toml and generate the README and
# website tables and CLI acknowledgments for each of our wonderful
# sponsors

import json
import re
import tomllib
from itertools import batched
from pathlib import Path
from typing import NotRequired, TypedDict

_SPONSORS_HTML = """
<!-- @@begin-sponsors@@ -->
<table width="100%">
<caption>Logo-level sponsors</caption>
<tbody>
{logo_sponsors}
</tbody>
</table>
<hr align="center">
<table width="100%">
<caption>Name-level sponsors</caption>
<tbody>
<tr>
{name_sponsors}
</tr>
</tbody>
</table>
<!-- @@end-sponsors@@ -->
"""

_SPONSOR_NAME_HTML = """
<td align="center" valign="top">
<a href="{url}">
{name}
</a>
</td>
"""

_SPONSOR_LOGO_HTML = """
<td align="center" valign="top" width="25%" colspan="2">
<a href="{url}">
<img src="{img}" width="100px">
<br>
{name}
</a>
</td>
"""

_HERE = Path(__file__).parent
_PROJECT_ROOT = _HERE.parent

_SPONSORS_TOML_FILE = _HERE / "sponsors.toml"
_SPONSORS_HTML_FILE = _PROJECT_ROOT / "docs/snippets/sponsors.html"
_SPONSORS_JSON_FILE = _PROJECT_ROOT / "crates/zizmor/data/sponsors.json"
_README_FILE = _PROJECT_ROOT / "README.md"


class Sponsor(TypedDict):
    name: str
    url: str
    img: NotRequired[str]
    former: NotRequired[bool]
    thanks: NotRequired[bool]


def partition_sponsors(sponsors: list[Sponsor]) -> tuple[list[Sponsor], list[Sponsor]]:
    logo_sponsors = []
    name_sponsors = []

    for sponsor in sponsors:
        if "img" in sponsor:
            logo_sponsors.append(sponsor)
        else:
            name_sponsors.append(sponsor)

    return logo_sponsors, name_sponsors


def render_sponsors_html(
    logo_sponsors: list[Sponsor], name_sponsors: list[Sponsor]
) -> str:
    logo_cells = [
        _SPONSOR_LOGO_HTML.format(**sponsor).strip() for sponsor in logo_sponsors
    ]
    name_cells = [
        _SPONSOR_NAME_HTML.format(**sponsor).strip() for sponsor in name_sponsors
    ]

    # Each logo spans two of eight columns, allowing half-cell padding on either side.
    logo_rows = []
    for row in batched(logo_cells, 4):
        cells = "\n".join(row)
        padding = 4 - len(row)
        if padding:
            spacer = f'<td colspan="{padding}" width="{padding * 12.5:g}%"></td>'
            cells = f"{spacer}\n{cells}\n{spacer}"
        logo_rows.append(f"<tr>\n{cells}\n</tr>")

    return _SPONSORS_HTML.format(
        logo_sponsors="\n".join(logo_rows), name_sponsors="\n".join(name_cells)
    ).strip()


def render_sponsors_json(sponsors: list[Sponsor]) -> str:
    return json.dumps(
        [{"name": sponsor["name"], "url": sponsor["url"]} for sponsor in sponsors],
        indent=2,
    )


def replace_sponsors_section(readme: str, sponsors_html: str) -> str:
    return re.sub(
        r"<!-- @@begin-sponsors@@ -->.+<!-- @@end-sponsors@@ -->",
        sponsors_html,
        readme,
        count=1,
        flags=re.DOTALL,
    )


def main() -> None:
    sponsors: list[Sponsor] = tomllib.loads(_SPONSORS_TOML_FILE.read_text())["sponsors"]
    active_sponsors = [sponsor for sponsor in sponsors if not sponsor.get("former")]

    logo_sponsors, name_sponsors = partition_sponsors(active_sponsors)
    cli_sponsors = [sponsor for sponsor in active_sponsors if sponsor.get("thanks")]

    sponsors_html = render_sponsors_html(logo_sponsors, name_sponsors)
    sponsors_json = render_sponsors_json(cli_sponsors)
    readme = replace_sponsors_section(_README_FILE.read_text(), sponsors_html)

    _SPONSORS_HTML_FILE.write_text(sponsors_html + "\n")
    _SPONSORS_JSON_FILE.write_text(sponsors_json + "\n")
    _README_FILE.write_text(readme)


if __name__ == "__main__":
    main()
