"""Small helper for representing direct/transitive dependency relationships."""
import networkx as nx


def build_dependency_graph(dependencies: dict) -> nx.DiGraph:
    """
    Build a directed graph from {package: [dependencies]}.
    Edges point from a package to the packages it depends on.
    """
    graph = nx.DiGraph()
    for package, children in dependencies.items():
        graph.add_node(package)
        for child in children:
            graph.add_edge(package, child)
    return graph


def exposure_paths(graph: nx.DiGraph, target: str) -> list:
    """Return known root-to-target paths for nodes that have no incoming edge."""
    paths = []
    roots = [n for n in graph.nodes if graph.in_degree(n) == 0]
    for root in roots:
        if root == target:
            paths.append([root])
        elif nx.has_path(graph, root, target):
            paths.append(nx.shortest_path(graph, root, target))
    return paths
