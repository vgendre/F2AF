"""Experimental CASE/UCO-inspired JSON-LD export for evaluation results.

The exporter uses CASE/UCO context URIs and project-defined properties.
Interoperability, schema conformance and investigation-lifecycle compliance
have not been validated. The legacy phase-map identifier is retained for API
compatibility; its labels are project annotations, not a standards mapping.
Image hashes and evaluation records do not replace acquisition or custody logs.
"""

import datetime
import json
import uuid
from pathlib import Path

from .. import __version__
from ..evaluation.metrics import TechniqueResult

# CASE/UCO context URIs
CASE_CONTEXT = {
    "@vocab": "https://ontology.caseontology.org/case/investigation/",
    "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
    "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
    "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
    "xsd": "http://www.w3.org/2001/XMLSchema#",
    "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
}

# Project phase annotations; legacy identifier retained, conformance unvalidated.
ISO27043_PHASE_MAP = {
    "NAT": "Examination",
    "SIT": "Examination",
    "Checkpoint": "Examination",
    "Orphan": "Collection",
    "NodePage": "Collection",
    "Segment": "Identification",
}


def _make_id(prefix: str = "f2af") -> str:
    return f"urn:{prefix}:{uuid.uuid4()}"


def result_to_case_node(result: TechniqueResult) -> dict:
    """
    Convert a single TechniqueResult to a CASE InvestigativeAction node.

    Returns
    -------
    dict
        A JSON-LD node representing the anti-forensic technique evaluation.
    """
    phase = ISO27043_PHASE_MAP.get(result.region, "Examination")

    def boolstr(v: object) -> str:
        """Serialise bool/SKIP to CASE-compatible string literal."""
        if v is True:
            return "true"
        if v is False:
            return "false"
        return "unknown"

    return {
        "@id": _make_id("technique"),
        "@type": "InvestigativeAction",
        "rdfs:label": result.technique_name,
        "uco-core:name": result.technique_name,
        "uco-observable:targetRegion": result.region,
        "iso27043:lifecyclePhase": phase,
        "f2af:capacityBytes": {
            "@type": "xsd:integer",
            "@value": str(result.capacity_bytes),
        },
        "f2af:survivesFsck": boolstr(result.survives_fsck),
        "f2af:survivesMount": boolstr(result.survives_mount),
        "f2af:survivesGC": boolstr(result.survives_gc),
        "f2af:detectedByTSK": boolstr(result.detected_by_tsk),
        "f2af:detectedByAutopsy": boolstr(result.detected_by_autopsy),
        "f2af:evaluationNotes": result.notes,
        "f2af:elapsedSeconds": {
            "@type": "xsd:decimal",
            "@value": f"{result.elapsed_s:.3f}",
        },
    }


def export_case_bundle(
    results: list[TechniqueResult],
    image_sha256: str,
    image_path: str,
    output_path: Path,
    tool_version: str = __version__,
) -> dict:
    """
    Export a full CASE JSON-LD bundle for all technique evaluation results.

    Parameters
    ----------
    results : list[TechniqueResult]
        Evaluation results from f2af.evaluation.metrics.run_full_evaluation()
    image_sha256 : str
        SHA-256 digest of the evaluated image; not a custody/compliance assertion.
    image_path : str
        Path or identifier of the evaluated image.
    output_path : Path
        Where to write the JSON-LD file.
    tool_version : str
        Version string of f2af for the uco-tool:Tool node.
    """
    bundle_id = _make_id("bundle")
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z")

    # UCO Tool node for f2af itself
    tool_node = {
        "@id": _make_id("tool"),
        "@type": "uco-tool:Tool",
        "uco-core:name": "f2af",
        "uco-tool:toolType": "Anti-Forensic and Forensic Examination Framework",
        "uco-tool:version": tool_version,
        "rdfs:comment": (
            "Flash Filesystem Anti-Forensic and Forensic Examination Framework. "
            "Research tool for studying F2FS data hiding, forensic examination, and detection. "
            "For use exclusively on controlled lab images."
        ),
    }

    # UCO Observable (the evaluated disk image)
    image_node = {
        "@id": _make_id("image"),
        "@type": "uco-observable:File",
        "uco-observable:fileName": image_path,
        "uco-observable:hash": {
            "@type": "uco-observable:Hash",
            "uco-observable:hashMethod": "SHA2-256",
            "uco-observable:hashValue": image_sha256,
        },
    }

    # InvestigativeAction nodes for each technique
    technique_nodes = [result_to_case_node(r) for r in results]

    # Top-level Investigation node
    investigation_node = {
        "@id": _make_id("investigation"),
        "@type": "Investigation",
        "rdfs:label": "f2af F2FS Anti-Forensic Technique Evaluation",
        "uco-core:startTime": {"@type": "xsd:dateTime", "@value": timestamp},
        "investigativeAction": [n["@id"] for n in technique_nodes],
        "uco-core:object": [tool_node["@id"], image_node["@id"]],
    }

    bundle = {
        "@context": CASE_CONTEXT,
        "@id": bundle_id,
        "@type": "Bundle",
        "uco-core:object": [
            investigation_node,
            tool_node,
            image_node,
        ]
        + technique_nodes,
    }

    with open(output_path, "w") as fh:
        json.dump(bundle, fh, indent=2)

    return bundle
