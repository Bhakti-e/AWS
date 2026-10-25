"use client";
import { apiFetch } from "@/lib/api";
import { useEffect, useRef, useState } from "react";
import { Shield, Download, Bell } from "lucide-react";

type EvidenceReport = {
  evidence: {
    attempt_id: string; device_id: string; mode: string; state: string;
    created_at: string; approved_by: string | null; real_isolation_verified: boolean;
    events: { timestamp: string; kind: string; state: string;
      evidence: { message?: string; [key: string]: unknown } }[];
    limitations: string[];
  };
  sha256: string; hash_scope: string;
};
type IsolationData = {
  isolated_devices: { device_id: string; verification_status: string }[];
  enforcement_available: boolean; limitation: string; attempts: EvidenceReport[];
};

export default function IsolationPage() {
  const [data, setData] = useState<IsolationData | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [sound, setSound] = useState(false);
  const audio = useRef<AudioContext | null>(null);
  const soundEnabled = useRef(false);
  const seen = useRef<Set<string> | null>(null);

  useEffect(() => {
    let alive = true;
    const refresh = async () => {
      try {
        const response = await apiFetch("/reports-db/isolation/details");
        const next: IsolationData = await response.json();
        if (!Array.isArray(next.attempts)) throw new Error("Isolation evidence unavailable");
        if (!alive) return;
        const current = new Set<string>();
        const messages: string[] = [];
        for (const report of next.attempts) {
          report.evidence.events.forEach((event, index) => {
            if (event.kind !== "notification") return;
            const key = report.evidence.attempt_id + ":" + index;
            current.add(key);
            if (seen.current && !seen.current.has(key)) {
              messages.push(event.evidence.message || "Containment record updated; inspect evidence.");
            }
          });
        }
        seen.current = current;
        if (messages.length) {
          setNotice(messages.join(" "));
          if (soundEnabled.current && audio.current?.state === "running") {
            const context = audio.current;
            const oscillator = context.createOscillator();
            const gain = context.createGain();
            oscillator.connect(gain); gain.connect(context.destination);
            gain.gain.setValueAtTime(0.08, context.currentTime);
            oscillator.frequency.value = 660;
            oscillator.start(); oscillator.stop(context.currentTime + 0.2);
          }
        }
        setData(next); setError("");
      } catch (e) {
        if (alive) setError(e instanceof Error ? e.message : "Cannot load isolation evidence");
      }
    };
    refresh();
    const timer = setInterval(refresh, 5000);
    return () => { alive = false; clearInterval(timer); audio.current?.close(); };
  }, []);

  const toggleSound = async () => {
    if (!sound) {
      try {
        if (!audio.current || audio.current.state === "closed") audio.current = new AudioContext();
        await audio.current.resume();
      } catch { setError("Notification sound is unavailable in this browser."); return; }
    }
    soundEnabled.current = !sound;
    setSound(!sound);
  };
  const download = (report: EvidenceReport) => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url; anchor.download = "containment-" + report.evidence.attempt_id + ".json";
    anchor.click(); setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return <div className="space-y-6">
    <div className="flex flex-wrap items-center justify-between gap-4">
      <h1 className="text-3xl font-bold flex items-center gap-3"><Shield />Isolation evidence</h1>
      <button onClick={toggleSound} aria-pressed={sound} className="glass rounded-lg px-4 py-2 flex gap-2">
        <Bell /> Sound {sound ? "on" : "off"}
      </button>
    </div>
    <div className="border border-amber-500/40 rounded-lg p-4">
      Live containment is not enabled. No lab-qualified enforcement point is connected.
      Simulation records never prove that a real device is isolated.
    </div>
    {error && <p role="alert" className="text-red-400">Cannot refresh evidence: {error}. Displayed records may be stale.</p>}
    {notice && <div role="alert" className="glass rounded-lg p-4">{notice}</div>}
    <p className="text-sm text-muted-foreground">Sound is opt-in and works while this page is open.
      Reports contain stored events, approval and verification results. No attacker attribution or recovery is inferred.</p>
    {!data ? <p>Loading isolation records...</p> : <>
      {data.isolated_devices.length > 0 && <div className="glass rounded-lg p-4">
        <h2 className="text-lg font-semibold">Unverified legacy records</h2>
        {data.isolated_devices.map(device => <p key={device.device_id}>
          {device.device_id}: {device.verification_status}
        </p>)}
        <p className="text-sm text-muted-foreground">A historical isolation flag is not verified traffic blocking.</p>
      </div>}
      {!data.attempts.length && <div className="glass rounded-lg p-6">
        No containment attempts recorded. This does not mean every device is safe.
      </div>}
      {data.attempts.map(report => <article key={report.evidence.attempt_id} className="glass rounded-lg p-5 space-y-3">
        <div className="flex flex-wrap justify-between gap-3">
          <h2 className="font-semibold">{report.evidence.device_id}</h2>
          <span>{report.evidence.mode.toUpperCase()} / {report.evidence.state}</span>
        </div>
        <p>Created: {new Date(report.evidence.created_at).toLocaleString()} · Approved by: {report.evidence.approved_by || "Not approved"}</p>
        <ol className="space-y-1 text-sm">{report.evidence.events.map((event, index) => <li key={index}>
          {new Date(event.timestamp).toLocaleString()} — {event.kind}: {event.state}
          {event.evidence.message && <p>{event.evidence.message}</p>}
        </li>)}</ol>
        <button onClick={() => download(report)} className="flex items-center gap-2 text-primary">
          <Download size={18} /> Download evidence JSON
        </button>
        <p className="text-xs text-muted-foreground break-all">SHA-256: {report.sha256}</p>
        <p className="text-xs text-muted-foreground">{report.hash_scope}</p>
      </article>)}
    </>}
  </div>;
}
