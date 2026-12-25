"""Graph indicators for Variant C (label-free; same weighted-average rule as metadata).

* no_dependents_in_snapshot   - no other project in the snapshot requires it (snapshot-limited, D-010).
* depends_on_similar_reference - latest release directly requires the reference it resembles
                                 (wrapper pattern used to keep functionality while impersonating).
* few_direct_dependencies     - <= 1 direct (non-optional) requirement; UNKNOWN if dependency metadata absent.
* missing_metadata_reachable  - >= 50% of reachable projects lack metadata in the snapshot; UNKNOWN if none reachable.
"""

from __future__ import annotations

FORMULA = "graph_score = sum(w_i * x_i) / sum(w_i) over indicators with known value (x_i in {0,1})"


def graph_indicators(features: dict, reference: str | None) -> dict[str, bool | None]:
    if not features.get("in_graph") or features.get("latest_release") is None:
        return {"no_dependents_in_snapshot": None, "depends_on_similar_reference": None,
                "few_direct_dependencies": None, "missing_metadata_reachable": None}
    deps_known = features.get("latest_deps_metadata_status") == "present"
    frac = features.get("missing_metadata_reachable_fraction")
    return {
        "no_dependents_in_snapshot": features["dependents_in_snapshot"] == 0,
        "depends_on_similar_reference": (reference in features["required_references"]) if deps_known else None,
        "few_direct_dependencies": (features["direct_dependencies"] <= 1) if deps_known else None,
        "missing_metadata_reachable": None if frac is None else frac >= 0.5,
    }

