"""Simple AST indicators. Matches are leads for review, not proof of malware."""
import ast

RULE_WEIGHTS = {
    "environment_access": 0.3,
    "network_communication": 0.3,
    "dynamic_execution": 0.2,
    "process_spawning": 0.1,
    "obfuscation_indicator": 0.1,
}

NETWORK_MODULES = {"requests", "urllib", "urllib.request", "socket", "http", "http.client"}
PROCESS_MODULES = {"subprocess", "os"}
DYNAMIC_CALLS = {"exec", "eval", "compile"}


def inspect_function(source: str) -> dict:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {"indicators": [], "severity": 0.0, "parse_error": True}

    indicators = set()
    has_base64 = False
    has_dynamic = False

    for node in ast.walk(tree):
        # os.environ and os.getenv(...)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr == "environ":
                indicators.add("environment_access")
            if isinstance(node.value, ast.Name) and node.value.id == "base64" and node.attr in {"b64decode", "decodebytes"}:
                has_base64 = True

        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in DYNAMIC_CALLS:
                indicators.add("dynamic_execution")
                has_dynamic = True
            if isinstance(func, ast.Attribute):
                if isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr == "getenv":
                    indicators.add("environment_access")
                if isinstance(func.value, ast.Name) and func.value.id in {"requests", "urllib", "socket", "http"}:
                    indicators.add("network_communication")
                if isinstance(func.value, ast.Name) and func.value.id == "subprocess":
                    indicators.add("process_spawning")
                if isinstance(func.value, ast.Name) and func.value.id == "os" and func.attr == "system":
                    indicators.add("process_spawning")
            if isinstance(func, ast.Name) and func.id in {"urlopen"}:
                indicators.add("network_communication")

    if has_base64 and has_dynamic:
        indicators.add("obfuscation_indicator")

    ordered = sorted(indicators)
    severity = min(1.0, sum(RULE_WEIGHTS[x] for x in ordered))
    return {"indicators": ordered, "severity": round(severity, 3), "parse_error": False}


def inspect_changed_functions(diff: dict) -> list:
    findings = []
    for category in ("added", "modified"):
        for item in diff.get(category, []):
            result = inspect_function(item["source"])
            if result["indicators"]:
                findings.append({
                    "name": item["name"],
                    "change_type": category,
                    **result,
                })
    return findings
