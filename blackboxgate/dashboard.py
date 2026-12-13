"""Self-contained HTML incident dashboard rendered from a flight-recorder log.

No external assets, no JavaScript: counts, per-rule bars and a fully escaped
event timeline. All entry fields are HTML-escaped before insertion.
"""
from __future__ import annotations

import html
from collections import Counter
from pathlib import Path

from .recorder import FlightRecorder

_STYLE = """
:root{color-scheme:dark}
body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0e1117;color:#e6edf3;margin:24px}
h1{font-size:20px} h2{font-size:15px;margin-top:28px}
.stats{display:flex;gap:12px;flex-wrap:wrap}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px 18px;min-width:140px}
.num{font-size:26px;font-weight:700}.lab{color:#8b949e;font-size:12px}
.bar-row{display:flex;align-items:center;gap:10px;margin:6px 0;font-size:13px}
.bar-row .name{width:340px;font-family:monospace}
.track{flex:1;height:12px;background:#21262d;border-radius:99px;overflow:hidden}
.fill{height:100%;background:#f85149}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #21262d;padding:6px 8px;text-align:left;vertical-align:top}
th{color:#8b949e}.blocked{color:#f85149;font-weight:600}.allowed{color:#3fb950}
code{font-family:monospace;color:#8b949e}
""".strip()


def render_dashboard(entries: list[dict]) -> str:
    blocked = [e for e in entries if e.get("event") == "BLOCKED"]
    allowed = [e for e in entries if e.get("event") == "allowed"]
    by_rule = Counter(str(e.get("rule", "?")) for e in blocked)
    max_count = max(by_rule.values(), default=1)

    bars = "".join(
        f'<div class="bar-row"><span class="name">{html.escape(rule)}</span>'
        f'<div class="track"><div class="fill" style="width:{count * 100 // max_count}%">'
        f"</div></div><span>{count}</span></div>"
        for rule, count in sorted(by_rule.items())
    ) or '<p class="lab">No blocked calls recorded.</p>'

    rows = []
    for i, e in enumerate(entries):
        event = html.escape(str(e.get("event", "?")))
        cls = "blocked" if event == "BLOCKED" else "allowed" if event == "allowed" else ""
        rows.append(
            f'<tr><td>{i}</td><td class="{cls}">{event}</td>'
            f"<td>{html.escape(str(e.get('tool', '')))}</td>"
            f"<td>{html.escape(str(e.get('rule', '')))}</td>"
            f"<td>{html.escape(str(e.get('reason', '')))}</td>"
            f"<td><code>{html.escape(str(e.get('hash', '?')))}</code></td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>BlackBoxGate incident dashboard</title><style>{_STYLE}</style></head>
<body>
<h1>BlackBoxGate — flight recorder dashboard</h1>
<div class="stats">
<div class="card"><div class="num">{len(entries)}</div><div class="lab">events</div></div>
<div class="card"><div class="num">{len(allowed)}</div><div class="lab">allowed calls</div></div>
<div class="card"><div class="num">{len(blocked)}</div><div class="lab">blocked calls</div></div>
<div class="card"><div class="num">{len(by_rule)}</div><div class="lab">rules fired</div></div>
</div>
<h2>Blocks by rule</h2>
{bars}
<h2>Timeline</h2>
<table><tr><th>#</th><th>Event</th><th>Tool</th><th>Rule</th><th>Reason</th><th>Hash</th></tr>
{''.join(rows)}
</table>
</body></html>
"""


def dashboard_from_log(path: str | Path, secret: str | None = None) -> str:
    recorder = FlightRecorder.load_and_verify(path, secret=secret)
    return render_dashboard(recorder.entries)
