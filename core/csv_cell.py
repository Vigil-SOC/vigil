"""One CSV cell, written so a spreadsheet reads it as text (#7121)."""

import re

# Whitespace may come first: some tools trim it before reading a formula.
_FORMULA = re.compile(r"[\s\ufeff]*[=+\-@]")
_QUOTED = re.compile(r'[",\r\n]')


def csv_cell(value: object, quote_all: bool = False) -> str:
    """CSV escaping does not stop formula execution. Finding fields and IOC values
    can come from attacker-controlled telemetry, so a text that starts like a
    formula (``= + - @``) gets a ``'`` prefix. A cell holding ``"``, ``,`` or a line
    break is quoted, with ``"`` doubled. ``quote_all`` quotes every cell: a hidden
    export's pseudonyms hold commas, and the reply edge writes them in after the
    cells are cut."""
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, float) and value.is_integer():
        text = str(int(value))  # 1.0 reads as 1, as the console wrote it
    else:
        text = str(value)
    if isinstance(value, str) and _FORMULA.match(value):
        text = f"'{text}"
    quote = quote_all or _QUOTED.search(text)
    return f'"{text.replace(chr(34), chr(34) * 2)}"' if quote else text


def csv_line(row: list, quote_all: bool = False) -> str:
    return ",".join(csv_cell(cell, quote_all) for cell in row)


def csv_text(rows: list[list], quote_all: bool = False) -> str:
    """The rows as one CSV text, a newline ending each."""
    return "".join(csv_line(row, quote_all) + "\n" for row in rows)
