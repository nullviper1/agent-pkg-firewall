"""Export aggregate and decision evidence without source text or credentials."""

import html
import json
from typing import Any


def render(title: str, rows: list[tuple[str, str]]) -> str:
    table = "".join(
        f"<tr><th scope='row'>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in rows
    )
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>
body{{background:#101010;color:#f6f6f6;font:1rem/1.5 system-ui;max-width:54rem;margin:7vh auto;padding:0 5vw}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:1.1rem .6rem;border-bottom:1px solid #515151;overflow-wrap:anywhere}}
td{{font:1rem/1.6 monospace}}h1{{font-size:clamp(1.8rem,5vw,3rem);line-height:1.06}}
</style><main><h1>{html.escape(title)}</h1><table>{table}</table></main></html>"""


def sarif(name: str, decisions: list[dict[str, Any]], rules: dict[str, str]) -> dict[str, Any]:
    catalog = [{"id": key, "shortDescription": {"text": label}} for key, label in rules.items()]
    results = []
    for number, event in enumerate(decisions, 1):
        for code in event["rules"]:
            results.append(
                {
                    "ruleId": code,
                    "level": "warning",
                    "message": {"text": f"Decision {number}. {rules[code]}"},
                    "properties": {
                        "decision": event["decision"],
                        "risk": event["risk"],
                        "reference": event.get("reference", ""),
                    },
                }
            )
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": name, "rules": catalog}}, "results": results}],
    }


def dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


RULES = {
    "R1": "Identity, authority or receipt mismatch",
    "R2": "Lock, artifact or source mismatch",
    "R3": "Provenance, age, ownership or lifecycle concern",
    "R4": "Withdrawal, report, expiry or replay",
    "R5": "Missing or incomplete evidence",
}


def findings(decisions: list[dict[str, Any]]) -> dict[str, Any]:
    return sarif("Agent Package Firewall", decisions, RULES)
