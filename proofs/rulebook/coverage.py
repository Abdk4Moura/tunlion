"""Transition coverage of the rule graph: which (state-key, action) edges and
which device histories a consumer has run. Reported as "N of M"."""
from __future__ import annotations

from . import model as m


class Coverage:
    def __init__(self, labels):
        self.labels = list(labels)
        _, self.all_edges = m.enumerate_graph(len(labels))
        self.edges = set()
        self.histories = {l: [m.FRESH] for l in labels}

    def record(self, before: m.State, name: str, after: m.State):
        self.edges.add((m.state_key(before), name))
        for l in self.labels:
            h = after.d(l).hist
            if self.histories[l][-1] != h:
                self.histories[l].append(h)

    def report(self) -> dict:
        got = self.edges & self.all_edges
        paths = sorted({">".join(h) for h in self.histories.values()})
        return {"covered": len(got), "total": len(self.all_edges), "edges": sorted([[str(k), n] for k, n in got]),
                "histories": paths}

    def uncovered(self):
        return sorted(self.all_edges - self.edges, key=str)
