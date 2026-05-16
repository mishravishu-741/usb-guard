/**
 * USB Guard - Cybersecurity Dashboard
 * React Frontend Component
 * 
 * Features:
 * - Real-time USB device monitoring (simulated)
 * - Threat detection with risk level classification
 * - Live event logs with search + CSV export
 * - Quarantine vault management
 * - Interactive charts via Recharts
 * - Toast notifications for live alerts
 * - Dark hacker-terminal aesthetic
 */

import { useState, useEffect, useRef } from "react";
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from "recharts";

// ─────────────────────────────────────────────────────────────
// Color system & constants
// ─────────────────────────────────────────────────────────────

const C = {
  bg:      "#030308",
  sidebar: "#07070f",
  card:    "#0c0c18",
  border:  "#1a1a30",
  green:   "#00d97e",
  red:     "#ff4466",
  amber:   "#f0a030",
  blue:    "#4499ff",
  purple:  "#aa44ff",
  text:    "#d0d0e8",
  muted:   "#606080",
};

const THREAT_META = {
  Critical: { color: "#cc44ff", bg: "#cc44ff18" },
  High:     { color: "#ff4466", bg: "#ff446618" },
  Medium:   { color: "#f0a030", bg: "#f0a03018" },
  Low:      { color: "#00d97e", bg: "#00d97e18" },
};

/** Map file extension → risk level */
const EXT_RISK = {
  ".exe": "High",  ".bat": "High", ".vbs": "High",
  ".ps1": "High",  ".scr": "High", ".cmd": "High",
  ".dll": "High",  ".msi": "High", ".jar": "High",
  ".zip": "Medium",".rar": "Medium",".7z": "Medium",
  ".pdf": "Low",   ".doc": "Low",  ".xls": "Low",
  ".txt": "Low",   ".jpg": "Low",  ".png": "Low",
};

// ─────────────────────────────────────────────────────────────
// Mock data builders
// ─────────────────────────────────────────────────────────────

const fmtDate = (d) =>
  d.toLocaleDateString("en-US", { month: "short", day: "2-digit" }) +
  " " + d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });

const secsAgo = (s) => new Date(Date.now() - s * 1000);

const INIT_DEVICES = [
  { id: 1, name: "Kingston DataTraveler 32GB", letter: "E:", vendor: "Kingston Technology",
    status: "connected", insertedAt: fmtDate(secsAgo(3600)), removedAt: null,   suspicious: true,  files: 12 },
  { id: 2, name: "SanDisk Ultra USB 3.0",      letter: "F:", vendor: "SanDisk",
    status: "removed",   insertedAt: fmtDate(secsAgo(7200)), removedAt: fmtDate(secsAgo(5400)), suspicious: false, files: 4 },
  { id: 3, name: "Generic Flash Drive",         letter: "G:", vendor: "Unknown Manufacturer",
    status: "removed",   insertedAt: fmtDate(secsAgo(14400)),removedAt: fmtDate(secsAgo(12600)),suspicious: true,  files: 28 },
  { id: 4, name: "Seagate Backup Plus 1TB",    letter: "H:", vendor: "Seagate",
    status: "connected", insertedAt: fmtDate(secsAgo(900)), removedAt: null,    suspicious: false, files: 3 },
];

const INIT_THREATS = [
  { id: 1, filename: "malware_installer.exe", ext: ".exe", device: "Kingston DataTraveler", path: "E:\\malware_installer.exe", at: fmtDate(secsAgo(3540)), level: "High",     quarantined: true,  size: "2.3 MB" },
  { id: 2, filename: "autorun.bat",           ext: ".bat", device: "Kingston DataTraveler", path: "E:\\autorun.bat",           at: fmtDate(secsAgo(3520)), level: "High",     quarantined: true,  size: "4 KB"   },
  { id: 3, filename: "keylogger.vbs",         ext: ".vbs", device: "Generic Flash Drive",   path: "G:\\keylogger.vbs",         at: fmtDate(secsAgo(14350)),level: "Critical", quarantined: true,  size: "12 KB"  },
  { id: 4, filename: "deploy.ps1",            ext: ".ps1", device: "Generic Flash Drive",   path: "G:\\deploy.ps1",            at: fmtDate(secsAgo(14300)),level: "High",     quarantined: false, size: "8 KB"   },
  { id: 5, filename: "company_report.pdf",    ext: ".pdf", device: "SanDisk Ultra USB 3.0", path: "F:\\company_report.pdf",    at: fmtDate(secsAgo(7100)), level: "Low",      quarantined: false, size: "1.1 MB" },
  { id: 6, filename: "payload.scr",           ext: ".scr", device: "Generic Flash Drive",   path: "G:\\payload.scr",           at: fmtDate(secsAgo(14000)),level: "High",     quarantined: true,  size: "560 KB" },
  { id: 7, filename: "data_archive.zip",      ext: ".zip", device: "Kingston DataTraveler", path: "E:\\data_archive.zip",      at: fmtDate(secsAgo(3480)), level: "Medium",   quarantined: false, size: "14.2 MB"},
];

const INIT_LOGS = [
  { id: 1,  type: "USB_INSERT",  device: "Kingston DataTraveler 32GB",    msg: "USB device connected — E:",                        at: fmtDate(secsAgo(3600)),  level: "info"    },
  { id: 2,  type: "SCAN_START",  device: "Kingston DataTraveler 32GB",    msg: "Filesystem scan initiated on E:",                  at: fmtDate(secsAgo(3595)),  level: "info"    },
  { id: 3,  type: "THREAT",      device: "Kingston DataTraveler 32GB",    msg: "Suspicious file detected: malware_installer.exe",  at: fmtDate(secsAgo(3540)),  level: "danger"  },
  { id: 4,  type: "QUARANTINE",  device: "Kingston DataTraveler 32GB",    msg: "File quarantined: malware_installer.exe → vault",  at: fmtDate(secsAgo(3539)),  level: "warning" },
  { id: 5,  type: "THREAT",      device: "Kingston DataTraveler 32GB",    msg: "Suspicious file detected: autorun.bat",            at: fmtDate(secsAgo(3520)),  level: "danger"  },
  { id: 6,  type: "QUARANTINE",  device: "Kingston DataTraveler 32GB",    msg: "File quarantined: autorun.bat → vault",            at: fmtDate(secsAgo(3519)),  level: "warning" },
  { id: 7,  type: "USB_INSERT",  device: "SanDisk Ultra USB 3.0",         msg: "USB device connected — F:",                        at: fmtDate(secsAgo(7200)),  level: "info"    },
  { id: 8,  type: "USB_REMOVE",  device: "SanDisk Ultra USB 3.0",         msg: "USB device removed — F:",                          at: fmtDate(secsAgo(5400)),  level: "info"    },
  { id: 9,  type: "USB_INSERT",  device: "Generic Flash Drive",            msg: "USB device connected — G: (UNKNOWN VENDOR)",       at: fmtDate(secsAgo(14400)), level: "warning" },
  { id: 10, type: "THREAT",      device: "Generic Flash Drive",            msg: "CRITICAL: keylogger.vbs detected",                 at: fmtDate(secsAgo(14350)), level: "danger"  },
  { id: 11, type: "THREAT",      device: "Generic Flash Drive",            msg: "Suspicious file detected: payload.scr",            at: fmtDate(secsAgo(14000)), level: "danger"  },
  { id: 12, type: "USB_REMOVE",  device: "Generic Flash Drive",            msg: "USB device removed — G:",                          at: fmtDate(secsAgo(12600)), level: "info"    },
  { id: 13, type: "USB_INSERT",  device: "Seagate Backup Plus 1TB",       msg: "USB device connected — H:",                        at: fmtDate(secsAgo(900)),   level: "info"    },
];

const ACTIVITY_DATA = [
  { time: "08:00", usb: 1, threats: 0 },
  { time: "09:00", usb: 3, threats: 2 },
  { time: "10:00", usb: 2, threats: 1 },
  { time: "11:00", usb: 1, threats: 0 },
  { time: "12:00", usb: 4, threats: 3 },
  { time: "13:00", usb: 2, threats: 1 },
  { time: "14:00", usb: 5, threats: 4 },
  { time: "15:00", usb: 3, threats: 2 },
  { time: "16:00", usb: 2, threats: 1 },
  { time: "Now",   usb: 4, threats: 2 },
];

const THREAT_PIE = [
  { name: "Critical", value: 1, color: "#cc44ff" },
  { name: "High",     value: 4, color: "#ff4466" },
  { name: "Medium",   value: 2, color: "#f0a030" },
  { name: "Low",      value: 3, color: "#00d97e" },
];

// Pool of events used for real-time simulation
const RANDOM_FILES = [
  ["backdoor.exe", ".exe", "High"],   ["ransom_note.bat", ".bat", "High"],
  ["spyware.vbs",  ".vbs", "High"],   ["pwndrop.ps1",    ".ps1", "High"],
  ["notes.txt",    ".txt", "Low"],    ["photo.jpg",       ".jpg", "Low"],
  ["data.zip",     ".zip", "Medium"], ["archive.rar",     ".rar", "Medium"],
  ["svchost32.scr",".scr", "High"],   ["invoice.pdf",     ".pdf", "Low"],
  ["cryptomine.cmd",".cmd","High"],   ["readme.doc",      ".doc", "Low"],
];

const RANDOM_VENDORS = [
  "Kingston DataTraveler 64GB", "SanDisk Cruzer Blade",
  "Verbatim Store n Go", "Generic USB Device", "Corsair Flash Voyager",
  "Transcend JetFlash 790", "PNY Turbo 32GB",
];

// ─────────────────────────────────────────────────────────────
// Shared sub-components
// ─────────────────────────────────────────────────────────────

function Badge({ level }) {
  const m = THREAT_META[level] || THREAT_META.Low;
  return (
    <span style={{
      background: m.bg, color: m.color,
      border: `1px solid ${m.color}44`,
      borderRadius: 4, padding: "2px 8px",
      fontSize: 10, fontWeight: 700, letterSpacing: "0.1em",
    }}>
      {level.toUpperCase()}
    </span>
  );
}

function Card({ children, style }) {
  return (
    <div style={{
      background: C.card, border: `1px solid ${C.border}`,
      borderRadius: 8, padding: "1.25rem", ...style
    }}>
      {children}
    </div>
  );
}

function SectionTitle({ children }) {
  return (
    <div style={{ fontSize: 11, color: C.muted, letterSpacing: "0.14em", marginBottom: 14, fontWeight: 600 }}>
      {children}
    </div>
  );
}

function StatusDot({ active }) {
  return (
    <span style={{
      display: "inline-block", width: 7, height: 7, borderRadius: "50%",
      background: active ? C.green : C.muted, marginRight: 6,
    }} />
  );
}

// ─────────────────────────────────────────────────────────────
// Main Dashboard
// ─────────────────────────────────────────────────────────────

export default function USBGuard() {
  const [tab,        setTab]        = useState("dashboard");
  const [devices,    setDevices]    = useState(INIT_DEVICES);
  const [threats,    setThreats]    = useState(INIT_THREATS);
  const [logs,       setLogs]       = useState(INIT_LOGS);
  const [actData,    setActData]    = useState(ACTIVITY_DATA);
  const [search,     setSearch]     = useState("");
  const [toast,      setToast]      = useState(null);
  const [alertCount, setAlertCount] = useState(3);
  const [monitoring, setMonitoring] = useState(true);
  const [quarList,   setQuarList]   = useState(INIT_THREATS.filter(t => t.quarantined));
  const nextId = useRef(200);

  // ── Real-time simulation ────────────────────────────────────
  useEffect(() => {
    if (!monitoring) return;

    const interval = setInterval(() => {
      const roll = Math.random();

      if (roll < 0.45) {
        // Simulate threat detection
        const [fname, ext, level] = RANDOM_FILES[Math.floor(Math.random() * RANDOM_FILES.length)];
        const device = RANDOM_VENDORS[Math.floor(Math.random() * RANDOM_VENDORS.length)];
        const newThreat = {
          id: nextId.current++, filename: fname, ext, device, level,
          quarantined: level === "High" || level === "Critical",
          path: `E:\\${fname}`, at: fmtDate(new Date()),
          size: `${(Math.random() * 5 + 0.1).toFixed(1)} MB`,
        };
        setThreats(prev => [newThreat, ...prev].slice(0, 60));

        const logEntry = {
          id: nextId.current++, type: "THREAT", device,
          msg: `Suspicious file detected: ${fname}`, at: fmtDate(new Date()),
          level: level === "Critical" || level === "High" ? "danger" : "warning",
        };
        setLogs(prev => [logEntry, ...prev].slice(0, 120));

        if (level === "High" || level === "Critical") {
          showToast("danger", `🚨 THREAT DETECTED — ${fname} on ${device}`);
          setAlertCount(p => p + 1);

          // Also add quarantine entry
          if (newThreat.quarantined) {
            setQuarList(prev => [newThreat, ...prev]);
            const qLog = {
              id: nextId.current++, type: "QUARANTINE", device,
              msg: `File quarantined: ${fname} → /quarantine/`, at: fmtDate(new Date()), level: "warning",
            };
            setLogs(prev => [qLog, ...prev].slice(0, 120));
          }
        }

        // Update hourly chart with new threat
        setActData(prev => {
          const copy = [...prev];
          copy[copy.length - 1] = { ...copy[copy.length - 1], threats: copy[copy.length - 1].threats + 1 };
          return copy;
        });

      } else if (roll < 0.7) {
        // Simulate USB insertion
        const name   = RANDOM_VENDORS[Math.floor(Math.random() * RANDOM_VENDORS.length)];
        const letter = String.fromCharCode(73 + Math.floor(Math.random() * 10)) + ":";
        const isSuspicious = Math.random() < 0.35;
        const newDev = {
          id: nextId.current++, name, letter, vendor: "Unknown",
          status: "connected", insertedAt: fmtDate(new Date()),
          removedAt: null, suspicious: isSuspicious, files: Math.floor(Math.random() * 30),
        };
        setDevices(prev => [newDev, ...prev].slice(0, 25));

        const logEntry = {
          id: nextId.current++, type: "USB_INSERT", device: name,
          msg: `USB device connected — ${letter}${isSuspicious ? " ⚠ UNKNOWN VENDOR" : ""}`,
          at: fmtDate(new Date()), level: isSuspicious ? "warning" : "info",
        };
        setLogs(prev => [logEntry, ...prev].slice(0, 120));
        showToast("info", `🔌 USB Connected: ${name} (${letter})`);

        setActData(prev => {
          const copy = [...prev];
          copy[copy.length - 1] = { ...copy[copy.length - 1], usb: copy[copy.length - 1].usb + 1 };
          return copy;
        });
      }
    }, 8000);

    return () => clearInterval(interval);
  }, [monitoring]);

  function showToast(type, msg) {
    setToast({ type, msg });
    setTimeout(() => setToast(null), 4500);
  }

  function exportCSV() {
    const header = ["Timestamp", "Event Type", "Device", "Message", "Level"];
    const rows   = logs.map(l => [l.at, l.type, l.device, l.msg, l.level]);
    const csv    = [header, ...rows].map(r => r.map(c => `"${c}"`).join(",")).join("\n");
    const blob   = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url    = URL.createObjectURL(blob);
    const a      = document.createElement("a");
    a.href = url; a.download = "usb_guard_logs.csv"; a.click();
    URL.revokeObjectURL(url);
  }

  function deleteQuarantined(id) {
    setQuarList(prev => prev.filter(f => f.id !== id));
    setThreats(prev => prev.map(t => t.id === id ? { ...t, quarantined: false } : t));
  }

  // Filtered views
  const q = search.toLowerCase();
  const filteredThreats = threats.filter(t =>
    !q || t.filename.toLowerCase().includes(q) || t.device.toLowerCase().includes(q) || t.level.toLowerCase().includes(q)
  );
  const filteredLogs = logs.filter(l =>
    !q || l.msg.toLowerCase().includes(q) || l.device.toLowerCase().includes(q) || l.type.toLowerCase().includes(q)
  );

  // Stat cards data
  const connectedDevices = devices.filter(d => d.status === "connected").length;
  const highThreats      = threats.filter(t => t.level === "High" || t.level === "Critical").length;
  const quarantinedFiles = quarList.length;
  const stats = [
    { label: "USB DEVICES",      value: devices.length,    sub: `${connectedDevices} connected`,      color: C.blue,   icon: "🔌" },
    { label: "ACTIVE THREATS",   value: highThreats,        sub: "High + Critical",                    color: C.red,    icon: "⚠️" },
    { label: "QUARANTINED",      value: quarantinedFiles,   sub: "Files isolated",                     color: C.amber,  icon: "🔒" },
    { label: "TOTAL EVENTS",     value: logs.length,        sub: "Logged entries",                     color: C.green,  icon: "📋" },
  ];

  // ── Render ──────────────────────────────────────────────────
  return (
    <div style={{ fontFamily: "'Share Tech Mono', 'Courier New', monospace", background: C.bg, minHeight: "100vh", color: C.text, display: "flex", flexDirection: "column" }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&display=swap');
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; height: 4px; }
        ::-webkit-scrollbar-track { background: #030308; }
        ::-webkit-scrollbar-thumb { background: #1a1a30; border-radius: 2px; }
        .nav-btn {
          background: transparent; border: none; cursor: pointer;
          padding: 9px 14px; border-radius: 5px; color: #606080;
          font-family: inherit; font-size: 12px;
          display: flex; align-items: center; gap: 10px;
          width: 100%; text-align: left; transition: all 0.15s;
          border-left: 2px solid transparent;
        }
        .nav-btn:hover  { background: #1a1a3022; color: #d0d0e8; }
        .nav-btn.active { background: #00d97e12; color: #00d97e; border-left-color: #00d97e; }
        .row-hover:hover { background: #1a1a3030; }
        .blink { animation: blink 1.4s step-end infinite; }
        @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0.2} }
        .pulse-dot { animation: pdot 2.5s ease-in-out infinite; }
        @keyframes pdot { 0%,100%{box-shadow:0 0 0 0 #00d97e55} 50%{box-shadow:0 0 0 8px #00d97e00} }
        .slide-in { animation: slideIn 0.3s cubic-bezier(.25,.8,.25,1); }
        @keyframes slideIn { from{transform:translateX(120%);opacity:0} to{transform:translateX(0);opacity:1} }
        input::placeholder { color: #404060; }
        input:focus { outline: none; border-color: #00d97e66 !important; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 9px 12px; text-align: left; }
        th { font-size: 10px; font-weight: 600; letter-spacing: 0.12em; color: #606080; border-bottom: 1px solid #1a1a30; }
        td { font-size: 12px; border-bottom: 1px solid #1a1a3020; }
      `}</style>

      {/* ── Top Bar ── */}
      <header style={{ background: C.sidebar, borderBottom: `1px solid ${C.border}`, padding: "0 24px", height: 54, display: "flex", alignItems: "center", justifyContent: "space-between", flexShrink: 0, zIndex: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <span style={{ fontSize: 20 }}>🛡️</span>
          <div>
            <div style={{ fontSize: 14, letterSpacing: "0.16em", fontWeight: 700 }}>
              <span style={{ color: C.green }}>USB</span>
              <span style={{ color: C.text }}>GUARD</span>
            </div>
            <div style={{ fontSize: 9, color: C.muted, letterSpacing: "0.18em" }}>THREAT DETECTION SYSTEM v2.4.1</div>
          </div>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 24 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <div className={monitoring ? "pulse-dot" : ""} style={{ width: 8, height: 8, borderRadius: "50%", background: monitoring ? C.green : C.muted }} />
            <span style={{ fontSize: 11, color: monitoring ? C.green : C.muted, letterSpacing: "0.1em" }}>
              {monitoring ? "MONITORING ACTIVE" : "PAUSED"}
            </span>
          </div>

          <button
            onClick={() => setMonitoring(p => !p)}
            style={{ background: monitoring ? `${C.red}15` : `${C.green}15`, border: `1px solid ${monitoring ? C.red : C.green}44`, color: monitoring ? C.red : C.green, padding: "4px 14px", borderRadius: 4, fontSize: 11, cursor: "pointer", fontFamily: "inherit", letterSpacing: "0.08em" }}
          >
            {monitoring ? "⏸ PAUSE" : "▶ RESUME"}
          </button>

          <div style={{ position: "relative", cursor: "pointer" }} onClick={() => setAlertCount(0)} title="Clear alerts">
            <span style={{ fontSize: 18 }}>🔔</span>
            {alertCount > 0 && (
              <div style={{ position: "absolute", top: -5, right: -5, background: C.red, color: "#fff", fontSize: 9, padding: "1px 4px", borderRadius: 9, minWidth: 17, textAlign: "center", fontWeight: 700 }}>
                {alertCount > 99 ? "99+" : alertCount}
              </div>
            )}
          </div>
        </div>
      </header>

      <div style={{ display: "flex", flex: 1, overflow: "hidden" }}>

        {/* ── Sidebar ── */}
        <nav style={{ width: 195, background: C.sidebar, borderRight: `1px solid ${C.border}`, padding: "12px 8px", display: "flex", flexDirection: "column", gap: 3, flexShrink: 0 }}>
          {[
            { id: "dashboard",  icon: "📊", label: "Dashboard"  },
            { id: "devices",    icon: "🔌", label: "Devices"    },
            { id: "threats",    icon: "⚠️", label: "Threats"    },
            { id: "logs",       icon: "📋", label: "Live Logs"  },
            { id: "quarantine", icon: "🔒", label: "Quarantine" },
          ].map(({ id, icon, label }) => (
            <button key={id} className={`nav-btn${tab === id ? " active" : ""}`} onClick={() => setTab(id)}>
              <span>{icon}</span>
              <span style={{ flex: 1 }}>{label}</span>
              {id === "threats" && highThreats > 0 && (
                <span style={{ background: `${C.red}22`, color: C.red, fontSize: 10, padding: "1px 6px", borderRadius: 3 }}>{highThreats}</span>
              )}
              {id === "quarantine" && quarantinedFiles > 0 && (
                <span style={{ background: `${C.amber}22`, color: C.amber, fontSize: 10, padding: "1px 6px", borderRadius: 3 }}>{quarantinedFiles}</span>
              )}
            </button>
          ))}

          {/* System info footer */}
          <div style={{ marginTop: "auto", padding: "14px 8px", borderTop: `1px solid ${C.border}`, fontSize: 10, color: C.muted, lineHeight: 2 }}>
            <div>OS: Windows 11 Pro</div>
            <div>ENGINE: v2.4.1</div>
            <div>DB: <span style={{ color: C.green }}>CONNECTED</span></div>
            <div style={{ marginTop: 8, color: C.muted }}>
              <span className="blink">▌</span> SCANNING...
            </div>
          </div>
        </nav>

        {/* ── Main Content ── */}
        <main style={{ flex: 1, overflow: "auto", padding: 18, display: "flex", flexDirection: "column", gap: 14 }}>

          {/* Global search + export bar */}
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <input
              value={search} onChange={e => setSearch(e.target.value)}
              placeholder="🔍  Search devices, threats, file names, log entries..."
              style={{ flex: 1, background: C.card, border: `1px solid ${C.border}`, color: C.text, padding: "8px 14px", borderRadius: 6, fontSize: 12, fontFamily: "inherit" }}
            />
            {search && (
              <button onClick={() => setSearch("")} style={{ background: "transparent", border: `1px solid ${C.border}`, color: C.muted, padding: "8px 12px", borderRadius: 6, cursor: "pointer", fontFamily: "inherit", fontSize: 12 }}>
                ✕ Clear
              </button>
            )}
            <button onClick={exportCSV} style={{ background: `${C.green}15`, border: `1px solid ${C.green}44`, color: C.green, padding: "8px 16px", borderRadius: 6, fontSize: 12, cursor: "pointer", fontFamily: "inherit", whiteSpace: "nowrap", letterSpacing: "0.05em" }}>
              ⬇ Export CSV
            </button>
          </div>

          {/* ═══════════════════════════════════════════════
              TAB: DASHBOARD
          ═══════════════════════════════════════════════ */}
          {tab === "dashboard" && (
            <>
              {/* Stat cards */}
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12 }}>
                {stats.map((s, i) => (
                  <Card key={i} style={{ borderLeft: `3px solid ${s.color}` }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
                      <div>
                        <div style={{ fontSize: 10, color: C.muted, letterSpacing: "0.12em", marginBottom: 10 }}>{s.label}</div>
                        <div style={{ fontSize: 34, fontWeight: 700, color: s.color, lineHeight: 1 }}>{s.value}</div>
                        <div style={{ fontSize: 10, color: C.muted, marginTop: 8 }}>{s.sub}</div>
                      </div>
                      <span style={{ fontSize: 22, opacity: 0.5 }}>{s.icon}</span>
                    </div>
                  </Card>
                ))}
              </div>

              {/* Charts row */}
              <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 12 }}>
                {/* Activity area chart */}
                <Card>
                  <SectionTitle>USB &amp; THREAT ACTIVITY — TODAY (HOURLY)</SectionTitle>
                  <ResponsiveContainer width="100%" height={195}>
                    <AreaChart data={actData} margin={{ top: 5, right: 10, left: -20, bottom: 0 }}>
                      <defs>
                        <linearGradient id="gBlue" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%"  stopColor={C.blue} stopOpacity={0.35} />
                          <stop offset="95%" stopColor={C.blue} stopOpacity={0} />
                        </linearGradient>
                        <linearGradient id="gRed" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%"  stopColor={C.red} stopOpacity={0.35} />
                          <stop offset="95%" stopColor={C.red} stopOpacity={0} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="2 3" stroke={`${C.border}88`} />
                      <XAxis dataKey="time" tick={{ fill: C.muted, fontSize: 10 }} axisLine={false} tickLine={false} />
                      <YAxis tick={{ fill: C.muted, fontSize: 10 }} axisLine={false} tickLine={false} />
                      <Tooltip
                        contentStyle={{ background: C.card, border: `1px solid ${C.border}`, borderRadius: 6, fontFamily: "inherit", fontSize: 12 }}
                        labelStyle={{ color: C.muted }}
                      />
                      <Area type="monotone" dataKey="usb"     stroke={C.blue} fill="url(#gBlue)" strokeWidth={2} name="USB Events" dot={false} />
                      <Area type="monotone" dataKey="threats" stroke={C.red}  fill="url(#gRed)"  strokeWidth={2} name="Threats"    dot={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                  <div style={{ display: "flex", gap: 18, marginTop: 6 }}>
                    <span style={{ fontSize: 11, color: C.blue }}>● USB Events</span>
                    <span style={{ fontSize: 11, color: C.red  }}>● Threats</span>
                  </div>
                </Card>

                {/* Threat distribution pie */}
                <Card>
                  <SectionTitle>THREAT DISTRIBUTION</SectionTitle>
                  <ResponsiveContainer width="100%" height={155}>
                    <PieChart>
                      <Pie data={THREAT_PIE} cx="50%" cy="50%" innerRadius={38} outerRadius={65} paddingAngle={4} dataKey="value" strokeWidth={0}>
                        {THREAT_PIE.map((e, i) => <Cell key={i} fill={e.color} />)}
                      </Pie>
                      <Tooltip contentStyle={{ background: C.card, border: `1px solid ${C.border}`, fontFamily: "inherit", fontSize: 12 }} />
                    </PieChart>
                  </ResponsiveContainer>
                  <div style={{ display: "flex", flexDirection: "column", gap: 7, marginTop: 6 }}>
                    {THREAT_PIE.map((p, i) => (
                      <div key={i} style={{ display: "flex", justifyContent: "space-between", fontSize: 11 }}>
                        <span style={{ color: p.color }}>● {p.name}</span>
                        <span style={{ color: C.muted }}>{p.value} files</span>
                      </div>
                    ))}
                  </div>
                </Card>
              </div>

              {/* Recent activity split */}
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
                {/* Recent USB devices */}
                <Card>
                  <SectionTitle>RECENT USB DEVICES</SectionTitle>
                  {devices.slice(0, 4).map((d, i) => (
                    <div key={d.id} className="row-hover" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "9px 0", borderBottom: i < 3 ? `1px solid ${C.border}25` : "none" }}>
                      <div>
                        <div style={{ fontSize: 12 }}>{d.name}</div>
                        <div style={{ fontSize: 10, color: C.muted, marginTop: 3 }}>{d.insertedAt}</div>
                      </div>
                      <div style={{ display: "flex", gap: 7, alignItems: "center" }}>
                        {d.suspicious && <span style={{ fontSize: 10, color: C.amber, background: `${C.amber}18`, padding: "2px 7px", borderRadius: 3, border: `1px solid ${C.amber}33` }}>SUSPICIOUS</span>}
                        <StatusDot active={d.status === "connected"} />
                        <span style={{ fontSize: 10, color: d.status === "connected" ? C.green : C.muted }}>{d.status.toUpperCase()}</span>
                      </div>
                    </div>
                  ))}
                </Card>

                {/* Recent threats */}
                <Card>
                  <SectionTitle>RECENT THREATS</SectionTitle>
                  {threats.slice(0, 4).map((t, i) => (
                    <div key={t.id} className="row-hover" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "9px 0", borderBottom: i < 3 ? `1px solid ${C.border}25` : "none" }}>
                      <div>
                        <div style={{ fontSize: 12, color: THREAT_META[t.level]?.color || C.text }}>{t.filename}</div>
                        <div style={{ fontSize: 10, color: C.muted, marginTop: 3 }}>{t.device}</div>
                      </div>
                      <div style={{ display: "flex", gap: 7, alignItems: "center" }}>
                        <Badge level={t.level} />
                        {t.quarantined && <span style={{ fontSize: 12 }}>🔒</span>}
                      </div>
                    </div>
                  ))}
                </Card>
              </div>
            </>
          )}

          {/* ═══════════════════════════════════════════════
              TAB: DEVICES
          ═══════════════════════════════════════════════ */}
          {tab === "devices" && (
            <Card>
              <SectionTitle>USB DEVICE REGISTRY — {devices.length} TOTAL &nbsp;|&nbsp; {connectedDevices} CONNECTED</SectionTitle>
              <div style={{ overflowX: "auto" }}>
                <table>
                  <thead>
                    <tr>
                      <th>DEVICE NAME</th><th>DRIVE</th><th>VENDOR</th><th>STATUS</th>
                      <th>CONNECTED AT</th><th>REMOVED AT</th><th>FILES</th><th>RISK</th>
                    </tr>
                  </thead>
                  <tbody>
                    {devices.map(d => (
                      <tr key={d.id} className="row-hover">
                        <td>{d.name}</td>
                        <td style={{ color: C.blue, fontWeight: 700 }}>{d.letter}</td>
                        <td style={{ color: C.muted }}>{d.vendor}</td>
                        <td>
                          <StatusDot active={d.status === "connected"} />
                          <span style={{ color: d.status === "connected" ? C.green : C.muted, fontSize: 11 }}>{d.status.toUpperCase()}</span>
                        </td>
                        <td style={{ color: C.muted }}>{d.insertedAt}</td>
                        <td style={{ color: C.muted }}>{d.removedAt || "—"}</td>
                        <td>{d.files}</td>
                        <td>
                          {d.suspicious
                            ? <span style={{ color: C.amber, fontSize: 11 }}>⚠ SUSPICIOUS</span>
                            : <span style={{ color: C.green, fontSize: 11 }}>✓ CLEAN</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {/* ═══════════════════════════════════════════════
              TAB: THREATS
          ═══════════════════════════════════════════════ */}
          {tab === "threats" && (
            <Card>
              <SectionTitle>
                THREAT LOG — {filteredThreats.length} DETECTED
                {search && <span style={{ color: C.blue }}> (filtered: "{search}")</span>}
              </SectionTitle>
              <div style={{ overflowX: "auto" }}>
                <table>
                  <thead>
                    <tr>
                      <th>FILENAME</th><th>EXT</th><th>DEVICE</th><th>PATH</th>
                      <th>DETECTED AT</th><th>RISK</th><th>QUARANTINED</th><th>SIZE</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredThreats.map(t => (
                      <tr key={t.id} className="row-hover">
                        <td style={{ color: THREAT_META[t.level]?.color || C.text }}>{t.filename}</td>
                        <td><span style={{ background: C.border, padding: "2px 7px", borderRadius: 3, fontSize: 11 }}>{t.ext}</span></td>
                        <td style={{ color: C.muted }}>{t.device}</td>
                        <td style={{ color: C.muted, fontSize: 11 }}>{t.path}</td>
                        <td style={{ color: C.muted }}>{t.at}</td>
                        <td><Badge level={t.level} /></td>
                        <td>
                          {t.quarantined
                            ? <span style={{ color: C.green, fontSize: 11 }}>🔒 YES</span>
                            : <span style={{ color: C.muted,  fontSize: 11 }}>— NO</span>}
                        </td>
                        <td style={{ color: C.muted }}>{t.size}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {/* ═══════════════════════════════════════════════
              TAB: LIVE LOGS
          ═══════════════════════════════════════════════ */}
          {tab === "logs" && (
            <Card>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14 }}>
                <SectionTitle style={{ marginBottom: 0 }}>
                  LIVE EVENT LOG — {filteredLogs.length} ENTRIES
                  {search && <span style={{ color: C.blue }}> (filtered)</span>}
                </SectionTitle>
                <span className={monitoring ? "blink" : ""} style={{ fontSize: 11, color: monitoring ? C.green : C.muted }}>
                  ⬤ {monitoring ? "LIVE" : "PAUSED"}
                </span>
              </div>
              <div style={{ maxHeight: 480, overflowY: "auto" }}>
                <table>
                  <thead style={{ position: "sticky", top: 0, background: C.card, zIndex: 2 }}>
                    <tr>
                      <th>TIMESTAMP</th><th>EVENT TYPE</th><th>DEVICE</th><th>MESSAGE</th><th>SEVERITY</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredLogs.map(l => (
                      <tr key={l.id} className="row-hover">
                        <td style={{ color: C.muted, whiteSpace: "nowrap", fontSize: 11 }}>{l.at}</td>
                        <td>
                          <span style={{ fontSize: 10, letterSpacing: "0.08em", color: l.type.includes("THREAT") ? C.red : l.type.includes("QUARANTINE") ? C.amber : l.type.includes("REMOVE") ? C.muted : C.blue }}>
                            {l.type}
                          </span>
                        </td>
                        <td style={{ color: C.muted, fontSize: 11 }}>{l.device}</td>
                        <td>{l.msg}</td>
                        <td>
                          <span style={{ fontSize: 10, color: l.level === "danger" ? C.red : l.level === "warning" ? C.amber : C.blue }}>
                            {l.level === "danger" ? "⚠ HIGH" : l.level === "warning" ? "△ MED" : "ℹ INFO"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}

          {/* ═══════════════════════════════════════════════
              TAB: QUARANTINE
          ═══════════════════════════════════════════════ */}
          {tab === "quarantine" && (
            <Card>
              <SectionTitle>QUARANTINE VAULT — {quarList.length} FILES ISOLATED</SectionTitle>
              <div style={{ background: `${C.amber}0a`, border: `1px solid ${C.amber}33`, borderRadius: 6, padding: "10px 16px", marginBottom: 16, fontSize: 12, color: C.amber, display: "flex", gap: 10 }}>
                <span>⚠</span>
                <span>Quarantined files are sandboxed and cannot execute. Review carefully before permanent deletion.</span>
              </div>
              {quarList.length === 0 ? (
                <div style={{ textAlign: "center", padding: "40px 0", color: C.muted, fontSize: 14 }}>
                  ✅ Quarantine vault is empty
                </div>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>FILENAME</th><th>ORIGINAL PATH</th><th>DEVICE</th><th>QUARANTINED AT</th>
                      <th>RISK</th><th>SIZE</th><th>ACTION</th>
                    </tr>
                  </thead>
                  <tbody>
                    {quarList.map(f => (
                      <tr key={f.id} className="row-hover">
                        <td style={{ color: C.red }}>🔒 {f.filename}</td>
                        <td style={{ color: C.muted, fontSize: 11 }}>{f.path}</td>
                        <td style={{ color: C.muted }}>{f.device}</td>
                        <td style={{ color: C.muted }}>{f.at}</td>
                        <td><Badge level={f.level} /></td>
                        <td style={{ color: C.muted }}>{f.size}</td>
                        <td>
                          <button onClick={() => deleteQuarantined(f.id)} style={{ background: `${C.red}18`, border: `1px solid ${C.red}44`, color: C.red, padding: "3px 12px", borderRadius: 4, fontSize: 11, cursor: "pointer", fontFamily: "inherit" }}>
                            🗑 DELETE
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Card>
          )}
        </main>
      </div>

      {/* ── Toast Notifications ── */}
      {toast && (
        <div className="slide-in" style={{
          position: "fixed", bottom: 24, right: 24, maxWidth: 400, zIndex: 999,
          background: C.card, borderRadius: 8,
          border: `1px solid ${toast.type === "danger" ? C.red : C.blue}88`,
          borderLeft: `4px solid ${toast.type === "danger" ? C.red : C.blue}`,
          padding: "14px 18px",
        }}>
          <div style={{ fontSize: 13, color: toast.type === "danger" ? C.red : C.blue }}>{toast.msg}</div>
          <div style={{ fontSize: 10, color: C.muted, marginTop: 6 }}>{fmtDate(new Date())}</div>
        </div>
      )}
    </div>
  );
}