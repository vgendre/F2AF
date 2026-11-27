"""
tests/test_case_export.py
==========================
Unit tests for f2af.case_export.ontology.

Validates that the CASE/UCO JSON-LD export:
- Produces a valid JSON-LD bundle structure
- Contains the correct number of UCO nodes
- Maps F2FS regions to ISO/IEC 27043 lifecycle phases correctly
- Serialises TechniqueResult fields faithfully
- Writes a valid file to disk
"""

import json

import pytest

from f2af.case_export.ontology import (
    export_case_bundle,
    result_to_case_node,
)
from f2af.evaluation.metrics import TechniqueResult


def _make_result(
    name="NAT Manipulation",
    region="NAT",
    capacity=4096,
    fsck=True,
    mount=True,
    gc=True,
    tsk=False,
    autopsy=False,
) -> TechniqueResult:
    return TechniqueResult(
        technique_name=name,
        region=region,
        capacity_bytes=capacity,
        survives_fsck=fsck,
        survives_mount=mount,
        survives_gc=gc,
        detected_by_tsk=tsk,
        detected_by_autopsy=autopsy,
        notes="test",
        elapsed_s=0.1,
    )


class TestResultToCaseNode:
    def test_node_has_required_fields(self):
        r = _make_result()
        node = result_to_case_node(r)
        assert "@id" in node
        assert "@type" in node
        assert "uco-core:name" in node
        assert "f2af:capacityBytes" in node
        assert "f2af:survivesFsck" in node
        assert "f2af:detectedByTSK" in node

    def test_node_type_is_investigative_action(self):
        node = result_to_case_node(_make_result())
        assert node["@type"] == "InvestigativeAction"

    def test_capacity_serialised_as_xsd_integer(self):
        node = result_to_case_node(_make_result(capacity=8192))
        cap = node["f2af:capacityBytes"]
        assert cap["@type"] == "xsd:integer"
        assert cap["@value"] == "8192"

    def test_bool_true_serialised_as_string_true(self):
        node = result_to_case_node(_make_result(fsck=True))
        assert node["f2af:survivesFsck"] == "true"

    def test_bool_false_serialised_as_string_false(self):
        node = result_to_case_node(_make_result(tsk=False))
        assert node["f2af:detectedByTSK"] == "false"

    def test_skip_serialised_as_unknown(self):
        r = _make_result(fsck="SKIP")
        node = result_to_case_node(r)
        assert node["f2af:survivesFsck"] == "unknown"

    @pytest.mark.parametrize(
        "region,expected_phase",
        [
            ("NAT", "Examination"),
            ("SIT", "Examination"),
            ("Checkpoint", "Examination"),
            ("Orphan", "Collection"),
            ("NodePage", "Collection"),
            ("Segment", "Identification"),
        ],
    )
    def test_iso27043_lifecycle_phase_mapping(self, region, expected_phase):
        node = result_to_case_node(_make_result(region=region))
        assert node["iso27043:lifecyclePhase"] == expected_phase


class TestExportCaseBundle:
    def test_bundle_written_to_disk(self, tmp_path):
        results = [_make_result("NAT Manipulation", "NAT")]
        out = tmp_path / "test.jsonld"
        export_case_bundle(results, "abc123", "test.img", out)
        assert out.exists()
        assert out.stat().st_size > 100

    def test_bundle_is_valid_json(self, tmp_path):
        results = [_make_result()]
        out = tmp_path / "test.jsonld"
        export_case_bundle(results, "deadbeef", "test.img", out)
        bundle = json.loads(out.read_text())
        assert "@context" in bundle
        assert "@id" in bundle
        assert "@type" in bundle

    def test_bundle_type_is_bundle(self, tmp_path):
        out = tmp_path / "b.jsonld"
        export_case_bundle([_make_result()], "sha256abc", "img.img", out)
        b = json.loads(out.read_text())
        assert b["@type"] == "Bundle"

    def test_bundle_contains_all_technique_nodes(self, tmp_path):
        results = [
            _make_result("NAT Manipulation", "NAT"),
            _make_result("Checkpoint Abuse", "Checkpoint"),
            _make_result("SIT Slack", "SIT"),
            _make_result("Orphan Inode Misuse", "Orphan"),
            _make_result("Node Page Slack", "NodePage"),
            _make_result("Segment Hiding", "Segment"),
        ]
        out = tmp_path / "all.jsonld"
        export_case_bundle(results, "sha256xyz", "ref.img", out)
        b = json.loads(out.read_text())
        objs = b["uco-core:object"]
        # investigation + tool + image + 6 techniques = 9 nodes
        assert len(objs) == 9

    def test_image_sha256_in_bundle(self, tmp_path):
        sha = "cafebabe" * 8
        out = tmp_path / "sha.jsonld"
        export_case_bundle([_make_result()], sha, "disk.img", out)
        raw = out.read_text()
        assert sha in raw

    def test_tool_version_in_bundle(self, tmp_path):
        out = tmp_path / "ver.jsonld"
        export_case_bundle([_make_result()], "abc", "img", out, tool_version="2.0.0")
        raw = out.read_text()
        assert "2.0.0" in raw

    def test_default_tool_version_matches_package_version(self, tmp_path):
        from f2af import __version__

        out = tmp_path / "default_ver.jsonld"
        bundle = export_case_bundle([_make_result()], "abc", "img", out)
        tool_nodes = [obj for obj in bundle["uco-core:object"] if obj.get("@type") == "uco-tool:Tool"]
        assert tool_nodes and tool_nodes[0]["uco-tool:version"] == __version__
