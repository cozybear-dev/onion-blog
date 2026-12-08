#!/usr/bin/env python3
"""Apply targeted Tor 0.4.9 HSSR_JOINED 1-cell workaround to vanguards bandguards.py (N11).

Keeps bandguards fully enabled (dropped-cell circuit closes on all other purposes/states,
dropped_cells > 1 on HSSR_JOINED, 24h max circuit age, 30 KB hsdesc cap, connectivity warnings)
while logging instead of closing a single dropped cell across the Tor 0.4.9
HSSR_CONNECTING -> HSSR_JOINED transition.
"""

from __future__ import annotations

import sys
from pathlib import Path

MARKER = "Tor 0.4.9 HSSR_JOINED race"
TARGET = (
    '      elif not circ.built:\n'
    '       plog("INFO", "Tor bug #29927: Got a dropped cell on circ %s "\\\n'
    '                       +"(in state %s %s; old state %s %s).", circ.circ_id,\n'
    '                       str(circ.purpose), str(circ.hs_state),\n'
    '                       str(circ.old_purpose), str(circ.old_hs_state))\n'
    '      else:\n'
)
REPLACEMENT = (
    '      elif not circ.built:\n'
    '       plog("INFO", "Tor bug #29927: Got a dropped cell on circ %s "\\\n'
    '                       +"(in state %s %s; old state %s %s).", circ.circ_id,\n'
    '                       str(circ.purpose), str(circ.hs_state),\n'
    '                       str(circ.old_purpose), str(circ.old_hs_state))\n'
    '      elif circ.purpose == "HS_SERVICE_REND" and \\\n'
    '           circ.hs_state == "HSSR_JOINED" and \\\n'
    '           circ.old_hs_state == "HSSR_CONNECTING" and \\\n'
    '           dropped_cells <= 1 and \\\n'
    '           circ.total_bytes() <= 4096 and \\\n'
    '           not getattr(circ, "_hssr_joined_exempted", False):\n'
    '        circ._hssr_joined_exempted = True\n'
    '        circ.dropped_cells_allowed = max(circ.dropped_cells_allowed, 1)\n'
    '        plog("NOTICE", "Tor 0.4.9 HSSR_JOINED race: Got %d initial dropped cell on circ %s "\\\n'
    '                       +"(in state %s %s; old state %s %s); one-time exemption.",\n'
    '                       dropped_cells, circ.circ_id,\n'
    '                       str(circ.purpose), str(circ.hs_state),\n'
    '                       str(circ.old_purpose), str(circ.old_hs_state))\n'
    '      else:\n'
)


def patch_bandguards_text(text: str) -> str:
    if MARKER in text:
        return text
    if TARGET not in text:
        raise ValueError("expected bandguards.py dropped-cell branch not found; refusing unpatched install")
    return text.replace(TARGET, REPLACEMENT, 1)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <path/to/bandguards.py>", file=sys.stderr)
        return 2
    path = Path(argv[1])
    patched = patch_bandguards_text(path.read_text(encoding="utf-8"))
    path.write_text(patched, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
