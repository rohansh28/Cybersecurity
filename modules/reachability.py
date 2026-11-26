"""Conservative, lightweight reachability approximation for Python source."""
import ast
from pathlib import Path
from collections import defaultdict, deque


def _module_name(path: Path, root: Path) -> str:
    rel = path.relative_to(root).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _scan_tree(source_root: str):
    root = Path(source_root)
    functions = {}
    calls = defaultdict(set)
    imports = defaultdict(set)
    for path in root.rglob("*.py"):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        module = _module_name(path, root)

        class Scanner(ast.NodeVisitor):
            def __init__(self):
                self.current = f"{module}:<module>"

            def visit_FunctionDef(self, node):
                previous = self.current
                self.current = f"{module}:{node.name}"
                functions[self.current] = node.name
                self.generic_visit(node)
                self.current = previous

            visit_AsyncFunctionDef = visit_FunctionDef

            def visit_Call(self, node):
                if isinstance(node.func, ast.Name):
                    calls[self.current].add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    calls[self.current].add(node.func.attr)
                self.generic_visit(node)

            def visit_Import(self, node):
                for alias in node.names:
                    imports[self.current].add(alias.name)

            def visit_ImportFrom(self, node):
                if node.module:
                    imports[self.current].add(node.module)

        Scanner().visit(tree)
    return functions, calls, imports


def estimate_reachability(app_dir: str, package_dir: str, target_function_names: list) -> dict:
    """
    Estimate whether changed functions can be reached from app module-level code.
    Name-based matching is intentionally approximate; unresolved cases are marked uncertain.
    """
    app_functions, app_calls, app_imports = _scan_tree(app_dir)
    pkg_functions, pkg_calls, pkg_imports = _scan_tree(package_dir)

    all_functions = {**app_functions, **pkg_functions}
    all_calls = defaultdict(set)
    for source, names in {**app_calls, **pkg_calls}.items():
        all_calls[source].update(names)

    # Treat module-level code in app files as entry points.
    starts = [f for f in list(app_calls) if f.endswith(":<module>")]
    visited = set(starts)
    queue = deque(starts)
    reachable_names = set()

    # Resolve a call by matching a function's simple name. This may over/under-approximate.
    name_to_nodes = defaultdict(list)
    for node, simple_name in all_functions.items():
        name_to_nodes[simple_name].append(node)

    while queue:
        current = queue.popleft()
        for called_name in all_calls.get(current, set()):
            reachable_names.add(called_name)
            for candidate in name_to_nodes.get(called_name, []):
                if candidate not in visited:
                    visited.add(candidate)
                    queue.append(candidate)

    results = {}
    for target in target_function_names:
        simple = target.split(".")[-1]
        results[target] = "reachable" if simple in reachable_names else "not_identified_as_reachable"
    return {
        "results": results,
        "reachable_count": sum(v == "reachable" for v in results.values()),
        "total_count": len(results),
        "ratio": (sum(v == "reachable" for v in results.values()) / len(results)) if results else 0.0,
        "note": "Name-based static approximation only. 'Not identified as reachable' does not prove runtime unreachability.",
    }
