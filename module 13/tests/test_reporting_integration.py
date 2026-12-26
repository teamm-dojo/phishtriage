"""End-to-end integration tests for Module 13 analyst dashboard workflow."""

from __future__ import annotations

from pathlib import Path

from app import create_app


def _client(tmp_path: Path):
    app = create_app(
        {
            "TESTING": True,
            "PHISHTRIAGE_DB_PATH": str(tmp_path / "reporting_integration.db"),
        }
    )
    return app.test_client()


def test_sample_ingest_workflow_status_notes_and_report_reflection(tmp_path: Path):
    client = _client(tmp_path)

    # 1. Ingest a synthetic phishing sample via dashboard Samples tab API
    ing = client.post(
        "/api/samples/phish-spf-dkim-dmarc-fail/ingest",
        json={"save_as_case": True, "actor": "dashboard-analyst"},
    )
    assert ing.status_code in (200, 201)
    case_id = ing.json["items"][0]["case_id"]
    assert isinstance(case_id, int) and case_id > 0

    # 2. Update workflow status & add analyst note
    st = client.patch(
        f"/api/cases/{case_id}/status",
        json={"status": "ESCALATED", "actor": "tier2-lead"},
    )
    assert st.status_code == 200
    assert st.json["status"] == "ESCALATED"

    note = client.post(
        f"/api/cases/{case_id}/notes",
        json={
            "author": "tier2-lead",
            "note": "Blocked payload drop site https://cdn-phish.example/drop.exe at proxy.",
        },
    )
    assert note.status_code == 201

    # 3. Verify Overview reflects escalated status and scored/tiered counts
    overview = client.get("/api/dashboard/overview")
    assert overview.status_code == 200
    assert overview.json["by_status"]["ESCALATED"] == 1
    assert overview.json["total_cases"] == 1

    # 4. Verify unified 10-domain report reflects workflow updates & defangs note URL
    rep = client.get(f"/api/cases/{case_id}/report")
    assert rep.status_code == 200
    wf = rep.json["domains"]["workflow"]
    assert wf["case_status"] == "ESCALATED"
    assert wf["notes_count"] == 1
    assert "hxxps://cdn-phish[.]example/drop.exe" in wf["notes"][0]["note"]
    assert "https://" not in rep.get_data(as_text=True)

    actions = [evt["action"] for evt in wf["activity"]]
    assert "STATUS_CHANGED" in actions
    assert "NOTE_ADDED" in actions
