"""AST-based comparison of Python functions across two package versions."""
import ast
from pathlib import Path
from typing import Dict, List, Set


def _function_map(source_root: str) -> Dict[str, str]:
    """Return qualified function name -> source segment for Python files."""
    result = {}
    root = Path(source_root)
    for path in root.rglob("*.py"):
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source)
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue

        rel = path.relative_to(root).with_suffix("")
        module = ".".join(rel.parts)
        if module.endswith(".__init__"):
            module = module[:-9]

        class Visitor(ast.NodeVisitor):
            def __init__(self):
                self.scope = []

            def visit_ClassDef(self, node):
                self.scope.append(node.name)
                self.generic_visit(node)
                self.scope.pop()

            def visit_FunctionDef(self, node):
                name = ".".join([module] + self.scope + [node.name])
                result[name] = ast.get_source_segment(source, node) or node.name
                # Include nested functions with their lexical parent.
                self.scope.append(node.name)
                for child in node.body:
                    self.visit(child)
                self.scope.pop()

            visit_AsyncFunctionDef = visit_FunctionDef

        Visitor().visit(tree)
    return result


def compare_versions(old_dir: str, new_dir: str) -> dict:
    """Classify functions as added, modified, removed, or unchanged."""
    old, new = _function_map(old_dir), _function_map(new_dir)
    old_names, new_names = set(old), set(new)
    added = sorted(new_names - old_names)
    removed = sorted(old_names - new_names)
    common = old_names & new_names
    modified = sorted(name for name in common if old[name] != new[name])
    unchanged = sorted(name for name in common if old[name] == new[name])
    return {
        "added": [{"name": n, "source": new[n]} for n in added],
        "modified": [{"name": n, "source": new[n]} for n in modified],
        "removed": removed,
        "unchanged": unchanged,
    }
