"use client";
import { useCallback, useEffect, useState } from "react";
import { api, getSession, type Integrations, type TestResult } from "../api";
import { Badge, Err, Loading, ago } from "../ui";

export default function IntegrationsPage() {
  const [d, setD] = useState<Integrations | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [results, setResults] = useState<Record<string, TestResult>>({});
  const admin = getSession()?.role === "admin";

  const load = useCallback(() => {
    api<Integrations>("/api/v1/integrations").then((x) => { setD(x); setError(""); }).catch((e) => setError(String(e.message)));
  }, []);
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t); }, [load]);

  async function run(key: string, path: string) {
    setBusy(key);
    try { setResults((r) => ({ ...r, [key]: undefined as unknown as TestResult })); const res = await api<TestResult>(path, { method: "POST" }); setResults((r) => ({ ...r, [key]: res })); load(); }
    catch (e) { setResults((r) => ({ ...r, [key]: { ok: false, message: String((e as Error).message) } })); }
    finally { setBusy(""); }
  }
  const Result = ({ k }: { k: string }) => {
    const r = results[k];
    if (!r) return null;
    const text = r.message ?? (r.error ? `Failed: ${r.error}` : r.results ? JSON.stringify(r.results) : `Fetched ${r.fetched}, new ${r.new}, duplicates ${r.duplicates}${r.invalid ? `, invalid ${r.invalid}` : ""}`);
    const bad = r.ok === false || !!r.error;
    return <p role="status" className={`mt-2 text-sm ${bad ? "text-critical" : "text-accent"}`}>{text}</p>;
  };

  if (error && !d) return <Err msg={error} retry={load} />;
  if (!d) return <Loading rows={5} />;
  const ai = d.ai;
  const providers = d.threat_intel.filter((s) => s.source !== "local-feed");
  const cooling = (c: string | null) => !!c && new Date(c) > new Date();
  const ENV: Record<string, string> = { abuseipdb: "ABUSEIPDB_API_KEY", virustotal: "VIRUSTOTAL_API_KEY", otx: "OTX_API_KEY", urlhaus: "URLHAUS_API_KEY" };

  return (
    <div className="space-y-6">
      <div>
        <h1>Integrations</h1>
        <p className="mt-1 text-sm text-muted">Keys live in <code className="font-mono">backend/.env</code> and are never shown here. Add a key, restart the API, then use the Test buttons (admin).</p>
      </div>

      <section aria-labelledby="ai" className="card">
        <div className="flex flex-wrap items-center gap-3">
          <h2 id="ai">AI triage</h2>
          <Badge tone={ai.live ? "live" : ai.key_missing ? "high" : "mock"}>{ai.live ? `live · ${ai.provider}${ai.model ? ` · ${ai.model}` : ""}` : ai.key_missing ? `key missing for ${ai.requested}` : "rule-based (no AI key)"}</Badge>
          <span className="font-mono text-xs text-muted">{ai.calls_last_hour} / {ai.limit_per_hour} calls this hour</span>
          {admin && <button className="btn ml-auto" disabled={busy === "ai"} onClick={() => run("ai", "/api/v1/integrations/ai/test")}>{busy === "ai" ? "Testing…" : "Test AI connection"}</button>}
        </div>
        {!ai.live && <p className="mt-2 text-sm text-muted">Set <code className="font-mono">LLM_PROVIDER=openai</code> (or <code className="font-mono">anthropic</code>) and the matching API key. Without a key, Hyperion scores incidents with its built-in rules.</p>}
        <Result k="ai" />
      </section>

      <section aria-labelledby="intel"><h2 id="intel" className="mb-3">Threat intelligence</h2>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {providers.map((p) => (
            <div key={p.source} className="card space-y-1.5">
              <div className="font-mono text-sm">{p.source}</div>
              <Badge tone={!p.configured ? "neutral" : cooling(p.cooldown_until) || !p.ok ? "high" : "low"}>{!p.configured ? "no key" : cooling(p.cooldown_until) ? "cooling down" : p.ok ? "ok" : "error"}</Badge>
              <div className="text-xs text-muted">{p.lookups} lookups · {p.cache_entries} cached</div>
              {!p.configured && <div className="text-xs text-muted">Set {ENV[p.source]}</div>}
              {p.last_error && <div className="truncate text-xs text-critical" title={p.last_error}>{p.last_error}</div>}
              {admin && p.configured && <button className="btn w-full" disabled={busy === p.source} onClick={() => run(p.source, `/api/v1/integrations/intel/${p.source}/test`)}>{busy === p.source ? "Testing…" : "Test"}</button>}
              <Result k={p.source} />
            </div>
          ))}
        </div>
      </section>

      <section aria-labelledby="src"><h2 id="src" className="mb-3">Alert sources (pulled automatically)</h2>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {d.collectors.map((c) => (
            <div key={c.name} className="card space-y-1.5">
              <div className="font-medium">{c.label}</div>
              <Badge tone={!c.configured ? "neutral" : c.last_error ? "high" : c.last_ok_at ? "low" : "info"}>{!c.configured ? "not configured" : c.last_error ? "error" : c.last_ok_at ? "collecting" : "waiting for first run"}</Badge>
              {!c.configured && <p className="text-xs text-muted">{c.hint}</p>}
              {c.configured && (
                <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs">
                  <dt className="text-muted">Every</dt><dd className="font-mono">{c.interval_seconds}s</dd>
                  <dt className="text-muted">Last success</dt><dd className="font-mono">{c.last_ok_at ? ago(c.last_ok_at) : "never"}</dd>
                  <dt className="text-muted">Alerts ingested</dt><dd className="font-mono">{c.alerts_ingested}</dd>
                  <dt className="text-muted">Runs / failures</dt><dd className="font-mono">{c.runs} / {c.failures}</dd>
                </dl>
              )}
              {c.last_error && <p className="break-words text-xs text-critical">{c.last_error}</p>}
              {admin && c.configured && <button className="btn w-full" disabled={busy === c.name} onClick={() => run(c.name, `/api/v1/integrations/collectors/${c.name}/run`)}>{busy === c.name ? "Running…" : "Run now"}</button>}
              <Result k={c.name} />
            </div>
          ))}
        </div>
      </section>

      <section aria-labelledby="notif" className="card">
        <div className="flex flex-wrap items-center gap-3">
          <h2 id="notif">Serious-alert notifications</h2>
          <span className="text-sm text-muted">sent once per incident at <strong className="text-fg">{d.notifications.min_tier}</strong> or above, plus the on-screen banner</span>
          {admin && <button className="btn ml-auto" disabled={busy === "notify"} onClick={() => run("notify", "/api/v1/notifications/test")}>{busy === "notify" ? "Sending…" : "Send test notification"}</button>}
        </div>
        <ul className="mt-3 flex flex-wrap gap-2">
          {Object.entries(d.notifications.channels).map(([name, on]) => <li key={name}><Badge tone={on ? "low" : "neutral"}>{name}: {on ? "configured" : "off"}</Badge></li>)}
        </ul>
        <Result k="notify" />
      </section>
    </div>
  );
}
