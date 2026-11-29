"""Phase 9: collectors, integration status/tests, extra notification channels, AI cost guard."""
import json
from datetime import datetime, timedelta
from pathlib import Path

import httpx

from app import collectors, intel, notify
from app import triage as triage_mod
from app.config import settings
from app.models import CollectorState, utcnow
from test_pipeline import _alert, client  # noqa: F401  (shared fixture)
from test_workflow import _analyst

WAZUH = json.loads((Path(collectors.__file__).parent / "samples" / "wazuh.json").read_text())


def _mock(monkeypatch, handler, module=collectors):
    monkeypatch.setattr(module, "make_client", lambda *a, **k: httpx.AsyncClient(transport=httpx.MockTransport(handler)))


def _ms(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("+0000", "+00:00")).timestamp() * 1000


async def _incidents(client):
    return (await client.get("/api/v1/incidents")).json()


async def _collector(client, name):
    return next(c for c in (await client.get("/api/v1/integrations")).json()["collectors"] if c["name"] == name)


# ---------------- idempotent ingestion ----------------
async def test_external_id_is_idempotent(client):
    payload = _alert("Beacon", user="idem", external_id="evt-1")
    first = (await client.post("/api/v1/alerts/ingest", json=payload)).json()
    second = (await client.post("/api/v1/alerts/ingest", json=payload)).json()
    assert first["duplicates"] == 0 and second["duplicates"] == 1 and second["alerts"] == []  # skipped, not folded
    inc = (await _incidents(client))[0]
    assert inc["alert_count"] == 1
    assert (await client.get(f"/api/v1/incidents/{inc['id']}")).json()["alerts"][0]["dup_count"] == 1


# ---------------- Elasticsearch / Wazuh indexer ----------------
async def test_elastic_collector_ingests_once_and_advances_cursor(client, monkeypatch):
    hits = [{"_id": f"es-{i}", "_source": a, "sort": [_ms(a["timestamp"])]} for i, a in enumerate(WAZUH)]
    seen = []

    def handler(request):
        seen.append((str(request.url), request.headers, json.loads(request.content)))
        return httpx.Response(200, json={"hits": {"hits": hits}})

    _mock(monkeypatch, handler)
    for k, v in dict(elastic_url="https://es.test:9200/", elastic_api_key="k3y", elastic_query="rule.level:>=3").items():
        monkeypatch.setattr(settings, k, v)
    first = await collectors.run_collector("elastic")
    assert first["error"] is None and first["new"] == 7
    url, headers, body = seen[0]
    assert url == "https://es.test:9200/wazuh-alerts-*/_search" and headers["authorization"] == "ApiKey k3y"
    assert body["query"]["bool"]["filter"][1]["query_string"]["query"] == "rule.level:>=3"
    second = await collectors.run_collector("elastic")  # the source returns the same events again
    assert second["new"] == 0 and second["duplicates"] == 7
    assert seen[1][2]["query"]["bool"]["filter"][0]["range"]["@timestamp"]["gte"].startswith("2026-11-24T09:48:20")  # cursor advanced
    assert len(await _incidents(client)) == 2  # web-01 chain + db-01 session
    st = await _collector(client, "elastic")
    assert st["configured"] and st["alerts_ingested"] == 7 and st["runs"] == 2 and st["last_error"] is None


async def test_collector_failure_is_recorded_and_backs_off(client, monkeypatch):
    _mock(monkeypatch, lambda r: httpx.Response(401))
    monkeypatch.setattr(settings, "elastic_url", "https://es.test:9200")
    out = await collectors.run_collector("elastic")
    assert "401" in out["error"] and out["new"] == 0
    st = await _collector(client, "elastic")
    assert st["failures"] == 1 and "401" in st["last_error"]
    state = CollectorState(name="x", failures=1, last_run_at=utcnow())
    assert not collectors.due(state, 30, utcnow() + timedelta(seconds=59)) and collectors.due(state, 30, utcnow() + timedelta(seconds=61))
    assert collectors.due(None, 30)


# ---------------- generic REST ----------------
async def test_http_collector_maps_ids_headers_and_cursor(client, monkeypatch):
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"data": {"items": [
            {"uid": "a1", "title": "Odd login", "severity": "high", "user": "u1"},
            {"title": "No id here", "severity": "low", "host": "h1"},
            {"uid": "bad", "severity": "nope"},
        ]}})

    _mock(monkeypatch, handler)
    for k, v in dict(http_collector_url="https://api.example/alerts", http_collector_headers='{"Authorization": "Bearer tok"}',
                     http_collector_records_path="data.items", http_collector_id_field="uid", http_collector_since_param="since").items():
        monkeypatch.setattr(settings, k, v)
    first = await collectors.run_collector("http")
    assert (first["new"], first["invalid"], first["error"]) == (2, 1, None)
    assert seen[0].headers["authorization"] == "Bearer tok" and "since" not in seen[0].url.params
    second = await collectors.run_collector("http")
    assert second["new"] == 0 and second["duplicates"] == 2  # even the record without an id is idempotent (content hash)
    assert "since" in seen[1].url.params
    monkeypatch.setattr(settings, "http_collector_records_path", "nope")
    bad = await collectors.run_collector("http")
    assert "did not resolve" in bad["error"]


# ---------------- AWS CloudTrail ----------------
async def test_cloudtrail_collector_skips_reads_and_pages(client, monkeypatch):
    def ev(i, name, **kw):
        rec = {"eventID": f"ct-{i}", "eventName": name, "eventTime": f"2026-11-24T08:1{i}:00Z", "sourceIPAddress": "203.0.113.77",
               "userIdentity": {"userName": "dev.ops"}, "awsRegion": "us-east-1", **kw}
        return {"CloudTrailEvent": json.dumps(rec)}

    class FakeTrail:
        calls: list = []

        def lookup_events(self, **kw):
            FakeTrail.calls.append(kw)
            if "NextToken" not in kw:
                return {"Events": [ev(1, "StopLogging"), ev(2, "DescribeInstances")], "NextToken": "page2"}
            return {"Events": [ev(3, "ConsoleLogin", responseElements={"ConsoleLogin": "Failure"}), ev(4, "ListBuckets"), ev(5, "CreateAccessKey")]}

    monkeypatch.setattr(collectors, "_boto_client", lambda: FakeTrail())
    monkeypatch.setattr(settings, "aws_cloudtrail_enabled", True)
    first = await collectors.run_collector("aws_cloudtrail")
    assert first["error"] is None and first["new"] == 3 and len(FakeTrail.calls) == 2  # reads skipped, both pages read
    incs = await _incidents(client)
    assert len(incs) == 1 and incs[0]["alert_count"] == 3 and incs[0]["entity_value"] == "203.0.113.77"  # one correlated account-takeover incident
    again = await collectors.run_collector("aws_cloudtrail")
    assert again["new"] == 0 and "StartTime" in FakeTrail.calls[-1]


async def test_run_due_respects_intervals_and_configuration(client, monkeypatch):
    _mock(monkeypatch, lambda r: httpx.Response(200, json=[]))
    assert await collectors.run_due() == []  # nothing configured
    monkeypatch.setattr(settings, "http_collector_url", "https://api.example/alerts")
    assert await collectors.run_due() == ["http"]
    assert await collectors.run_due() == []  # not due yet


# ---------------- integrations API ----------------
async def test_integrations_status_and_admin_gates(client, monkeypatch):
    monkeypatch.setattr(settings, "llm_provider", "openai")  # requested but no key
    data = (await client.get("/api/v1/integrations")).json()
    assert data["ai"]["live"] is False and data["ai"]["key_missing"] is True and data["ai"]["limit_per_hour"] == settings.llm_max_calls_per_hour
    assert {c["name"] for c in data["collectors"]} == {"elastic", "http", "aws_cloudtrail"}
    assert {s["source"] for s in data["threat_intel"]} >= {"virustotal", "otx"} and data["notifications"]["channels"]["telegram"] is False
    monkeypatch.setattr(settings, "virustotal_api_key", "s3cr3t-vt")
    monkeypatch.setattr(settings, "elastic_api_key", "s3cr3t-es")
    monkeypatch.setattr(settings, "telegram_bot_token", "s3cr3t-tg")
    leaked = json.dumps((await client.get("/api/v1/integrations")).json())
    assert not any(x in leaked for x in ("s3cr3t-vt", "s3cr3t-es", "s3cr3t-tg"))  # only booleans, never the keys
    assert next(s for s in (await client.get("/api/v1/integrations")).json()["threat_intel"] if s["source"] == "virustotal")["configured"] is True
    test = (await client.post("/api/v1/integrations/ai/test")).json()
    assert test["ok"] is False and "OPENAI_API_KEY" in test["message"]
    assert (await client.post("/api/v1/integrations/collectors/nope/run")).status_code == 404
    assert (await client.post("/api/v1/integrations/collectors/elastic/run")).status_code == 400
    assert (await client.post("/api/v1/integrations/intel/nope/test")).status_code == 404
    async with _analyst() as analyst:
        assert (await analyst.get("/api/v1/integrations")).status_code == 200
        for path in ("/ai/test", "/intel/virustotal/test", "/collectors/http/run"):
            assert (await analyst.post(f"/api/v1/integrations{path}")).status_code == 403


async def test_ai_connection_test_reports_success_and_failure(client, monkeypatch):
    monkeypatch.setattr(type(settings), "llm_mode", property(lambda self: "openai"))
    good = json.dumps({"risk_score": 10, "risk_tier": "low", "triage_verdict": "false_positive", "executive_summary": "ok",
                       "evidence_highlights": ["x"], "recommended_next_steps": ["y"]})

    async def fine(system, prompt):
        return good

    monkeypatch.setattr(triage_mod, "_call_llm", fine)
    ok = (await client.post("/api/v1/integrations/ai/test")).json()
    assert ok["ok"] is True and ok["provider"] == "openai" and "risk 10" in ok["message"]

    async def rejected(system, prompt):
        raise httpx.HTTPStatusError("x", request=httpx.Request("POST", "https://api.openai.com/v1"), response=httpx.Response(401))

    monkeypatch.setattr(triage_mod, "_call_llm", rejected)
    bad = (await client.post("/api/v1/integrations/ai/test")).json()
    assert bad["ok"] is False and "401" in bad["message"] and "rejected" in bad["message"]


async def test_threat_intel_provider_test(client, monkeypatch):
    stats = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 70}}}}
    status = {"code": 200}
    _mock(monkeypatch, lambda r: httpx.Response(status["code"], json=stats), module=intel)
    assert "URLHAUS_API_KEY" in (await client.post("/api/v1/integrations/intel/urlhaus/test")).json()["message"]
    monkeypatch.setattr(settings, "virustotal_api_key", "k")
    ok = (await client.post("/api/v1/integrations/intel/virustotal/test")).json()
    assert ok["ok"] is True and ok["verdict"] == "clean"
    status["code"] = 403
    bad = (await client.post("/api/v1/integrations/intel/virustotal/test")).json()
    assert bad["ok"] is False and "403" in bad["message"]


# ---------------- Telegram and Discord ----------------
async def test_telegram_and_discord_notifications(client, monkeypatch):
    posts, code = [], {"telegram": 200}

    def handler(request):
        posts.append((str(request.url), json.loads(request.content)))
        return httpx.Response(code["telegram"] if "telegram" in str(request.url) else 200)

    _mock(monkeypatch, handler, module=notify)
    for k, v in dict(telegram_bot_token="123:SECRET", telegram_chat_id="42", discord_webhook_url="https://discord.test/api/webhooks/1/x").items():
        monkeypatch.setattr(settings, k, v)
    crit = dict(title="Malware @everyone <b>loader</b>", severity="critical", host="WKSTN-77",
                file_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    await client.post("/api/v1/alerts/ingest", json=_alert(**crit))
    by_host = {("telegram" if "telegram" in u else "discord"): p for u, p in posts}
    assert posts[0][0].startswith("https://api.telegram.org/bot123:SECRET/sendMessage") or posts[1][0].startswith("https://api.telegram.org/bot123:SECRET")
    assert by_host["telegram"]["chat_id"] == "42" and "parse_mode" not in by_host["telegram"] and len(by_host["telegram"]["text"]) <= 4000
    assert by_host["discord"]["allowed_mentions"] == {"parse": []} and len(by_host["discord"]["content"]) <= 1900
    code["telegram"] = 500  # failure detail must never leak the bot token
    await client.post("/api/v1/alerts/ingest", json=_alert(title="Beacon", severity="critical", host="WKSTN-78", dst_ip="185.220.101.42"))
    entry = next(a for a in (await client.get("/api/v1/audit")).json() if a["action"] == "notify.incident")
    assert entry["detail"]["telegram"] == "failed: HTTPStatusError" and "SECRET" not in json.dumps(entry)


# ---------------- AI cost guard ----------------
async def test_llm_call_budget_falls_back_to_rules(client, monkeypatch):
    triage_mod._calls.clear()
    monkeypatch.setattr(type(settings), "llm_mode", property(lambda self: "openai"))
    monkeypatch.setattr(settings, "llm_max_calls_per_hour", 1)
    good = json.dumps({"risk_score": 40, "risk_tier": "medium", "triage_verdict": "needs_investigation", "executive_summary": "ok",
                       "evidence_highlights": ["x"], "recommended_next_steps": ["y"]})

    async def fine(system, prompt):
        return good

    monkeypatch.setattr(triage_mod, "_call_llm", fine)
    providers = []
    for host in ("h-a", "h-b"):
        iid = (await client.post("/api/v1/alerts/ingest", json=_alert(title=f"Probe {host}", host=host))).json()["alerts"][0]["incident_id"]
        providers.append((await client.get(f"/api/v1/incidents/{iid}")).json()["triage"]["provider"])
    assert providers == ["openai", "fallback"]
    assert (await client.get("/api/v1/integrations")).json()["ai"]["calls_last_hour"] == 1
    triage_mod._calls.clear()
