"""Le JavaScript de l'interface, dans l'ordre où index.html le charge."""
import re
from pathlib import Path

import chocoscan

STATIC = Path(chocoscan.__file__).with_name("static")
SCRIPTS = re.findall(r'<script src="/static/(js/[\w-]+\.js)"></script>', (STATIC / "index.html").read_text(encoding="utf-8"))
JS = "\n".join((STATIC / s).read_text(encoding="utf-8") for s in SCRIPTS)
