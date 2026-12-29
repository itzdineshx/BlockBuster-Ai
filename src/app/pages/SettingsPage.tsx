import { useEffect, useMemo, useState } from "react";
import { Bell, Mail, RefreshCw, Save, ShieldCheck, Smartphone, Trash2, Wallet } from "lucide-react";
import { getSession } from "../utils/walletSession";

interface WatchlistEntry {
  wallet_address: string;
  label: string;
  added_at: string;
  last_scanned_at?: string | null;
  last_risk_score?: number | null;
  last_tx_count?: number | null;
}

const SETTINGS_KEY = "blockbuster.settings";

function getApiBase(): string {
  return (import.meta.env.VITE_API_BASE_URL?.trim() || "http://localhost:5000").replace(/\/$/, "");
}

export function SettingsPage() {
  const session = getSession();
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [mediumAlerts, setMediumAlerts] = useState(true);
  const [highAlerts, setHighAlerts] = useState(true);
  const [smsAlerts, setSmsAlerts] = useState(false);
  const [saveStatus, setSaveStatus] = useState<string | null>(null);
  const [watchlist, setWatchlist] = useState<WatchlistEntry[]>([]);
  const [scanning, setScanning] = useState(false);
  const [scanMessage, setScanMessage] = useState<string | null>(null);

  useEffect(() => {
    try {
      const saved = JSON.parse(localStorage.getItem(SETTINGS_KEY) ?? "null");
      if (saved && typeof saved === "object") {
        if (typeof saved.emailAlerts === "boolean") setEmailAlerts(saved.emailAlerts);
        if (typeof saved.mediumAlerts === "boolean") setMediumAlerts(saved.mediumAlerts);
        if (typeof saved.highAlerts === "boolean") setHighAlerts(saved.highAlerts);
        if (typeof saved.smsAlerts === "boolean") setSmsAlerts(saved.smsAlerts);
      }
    } catch {
      // Ignore invalid stored settings
    }
  }, []);

  const loadWatchlist = async () => {
    try {
      const res = await fetch(`${getApiBase()}/api/watchlist`);
      if (!res.ok) return;
      const data = (await res.json()) as { items?: WatchlistEntry[] };
      setWatchlist(Array.isArray(data.items) ? data.items : []);
    } catch {
      // Backend optional
    }
  };

  useEffect(() => {
    void loadWatchlist();
  }, []);

  const handleScanWatchlist = async () => {
    setScanning(true);
    setScanMessage(null);
    try {
      const res = await fetch(`${getApiBase()}/api/watchlist/scan`, { method: "POST" });
      const data = (await res.json()) as { scanned?: number };
      setScanMessage(`Scanned ${data.scanned ?? 0} watched wallet(s).`);
      await loadWatchlist();
    } catch {
      setScanMessage("Watchlist scan failed.");
    } finally {
      setScanning(false);
    }
  };

  const handleRemoveWatchlist = async (address: string) => {
    try {
      await fetch(`${getApiBase()}/api/watchlist/${encodeURIComponent(address)}`, { method: "DELETE" });
      setWatchlist((prev) => prev.filter((item) => item.wallet_address !== address));
    } catch {
      // Ignore
    }
  };

  const profileType = useMemo(() => {
    if (session?.authType === "wallet") return "Wallet Session";
    return "Credential Session";
  }, [session?.authType]);

  const connectedIdentity = useMemo(() => {
    if (session?.authType === "wallet" && session.walletAddress) return session.walletAddress;
    if (session?.email) return session.email;
    return "No active identity";
  }, [session]);

  const handleSave = () => {
    localStorage.setItem(SETTINGS_KEY, JSON.stringify({ emailAlerts, mediumAlerts, highAlerts, smsAlerts }));
    setSaveStatus("Settings saved for this session.");
    setTimeout(() => setSaveStatus(null), 2200);
  };

  return (
    <div style={{ padding: "28px 32px", background: "#050912", minHeight: "100%", fontFamily: "'Space Grotesk', sans-serif" }}>
      <div style={{ marginBottom: 22 }}>
        <h1 style={{ margin: 0, color: "#e2f0ff", fontSize: 23, fontWeight: 700 }}>Settings</h1>
        <p style={{ margin: "5px 0 0", color: "#5b7fa6", fontSize: 13 }}>
          Configure alert routing, session identity, and profile preferences.
        </p>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "2fr 1fr", gap: 16 }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ background: "linear-gradient(135deg, #090f1e 0%, #0a1628 100%)", border: "1px solid #1a3050", borderRadius: 12, padding: 16 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
              <Bell size={14} color="#7eb5ff" />
              <div style={{ color: "#d7ebff", fontSize: 13, fontWeight: 700 }}>Alert Preferences</div>
            </div>

            <div style={{ display: "grid", gap: 8 }}>
              <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", color: "#98bddf", fontSize: 12 }}>
                Email alerts enabled
                <input type="checkbox" checked={emailAlerts} onChange={(e) => setEmailAlerts(e.target.checked)} />
              </label>
              <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", color: "#98bddf", fontSize: 12 }}>
                Medium risk escalation
                <input type="checkbox" checked={mediumAlerts} onChange={(e) => setMediumAlerts(e.target.checked)} />
              </label>
              <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", color: "#98bddf", fontSize: 12 }}>
                High risk escalation
                <input type="checkbox" checked={highAlerts} onChange={(e) => setHighAlerts(e.target.checked)} />
              </label>
              <label style={{ display: "flex", justifyContent: "space-between", alignItems: "center", color: "#98bddf", fontSize: 12 }}>
                SMS fallback alerts
                <input type="checkbox" checked={smsAlerts} onChange={(e) => setSmsAlerts(e.target.checked)} />
              </label>
            </div>
          </div>

          <div style={{ background: "linear-gradient(135deg, #090f1e 0%, #0a1628 100%)", border: "1px solid #1a3050", borderRadius: 12, padding: 16 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
              <Mail size={14} color="#7eb5ff" />
              <div style={{ color: "#d7ebff", fontSize: 13, fontWeight: 700 }}>EmailJS Runtime Summary</div>
            </div>

            <div style={{ display: "grid", gap: 7, color: "#8fb4d6", fontSize: 12 }}>
              <div>Service ID: {import.meta.env.VITE_EMAILJS_SERVICE_ID ? "Configured" : "Missing"}</div>
              <div>Template ID: {import.meta.env.VITE_EMAILJS_TEMPLATE_ID ? "Configured" : "Missing"}</div>
              <div>Public Key: {import.meta.env.VITE_EMAILJS_PUBLIC_KEY ? "Configured" : "Missing"}</div>
              <div>Recipient Email: {import.meta.env.VITE_EMAIL_ALERT_TO_EMAIL ? "Configured" : "Missing"}</div>
            </div>
          </div>

          <button
            onClick={handleSave}
            style={{
              width: 160,
              padding: "10px 12px",
              border: "none",
              borderRadius: 8,
              background: "linear-gradient(135deg, #0060cc, #00aaff)",
              color: "#041020",
              fontSize: 12,
              fontWeight: 700,
              letterSpacing: "0.04em",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              justifyContent: "center",
              gap: 8,
            }}
          >
            <Save size={13} />
            SAVE SETTINGS
          </button>
          {saveStatus && <div style={{ color: "#86d8a6", fontSize: 12 }}>{saveStatus}</div>}

          <div style={{ background: "linear-gradient(135deg, #090f1e 0%, #0a1628 100%)", border: "1px solid #1a3050", borderRadius: 12, padding: 16 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
              <div style={{ color: "#d7ebff", fontSize: 13, fontWeight: 700 }}>
                Live Watchlist ({watchlist.length})
              </div>
              <button
                onClick={() => void handleScanWatchlist()}
                disabled={scanning || watchlist.length === 0}
                style={{
                  padding: "6px 12px",
                  borderRadius: 6,
                  border: "1px solid #00e5a044",
                  background: "rgba(0,229,160,0.1)",
                  color: "#00e5a0",
                  fontSize: 11,
                  fontWeight: 700,
                  cursor: scanning || watchlist.length === 0 ? "not-allowed" : "pointer",
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                }}
              >
                <RefreshCw size={12} />
                {scanning ? "SCANNING..." : "SCAN ALL NOW"}
              </button>
            </div>
            {scanMessage && <div style={{ color: "#00e5a0", fontSize: 11, marginBottom: 8 }}>{scanMessage}</div>}
            {watchlist.length === 0 ? (
              <div style={{ color: "#5b7fa6", fontSize: 12 }}>
                No wallets in watchlist yet. Add wallets from Wallet Analyzer (+ WATCHLIST).
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {watchlist.map((item) => (
                  <div
                    key={item.wallet_address}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      background: "#050912",
                      border: "1px solid #0f1e35",
                      borderRadius: 8,
                      padding: "8px 12px",
                    }}
                  >
                    <div>
                      <div style={{ color: "#e2f0ff", fontSize: 12, fontFamily: "'JetBrains Mono', monospace" }}>
                        {item.wallet_address}
                      </div>
                      <div style={{ color: "#7a9cc0", fontSize: 10 }}>
                        {item.label}
                        {item.last_risk_score !== null && item.last_risk_score !== undefined
                          ? ` · Risk ${item.last_risk_score}/100 · ${item.last_tx_count ?? 0} tx`
                          : ""}
                      </div>
                    </div>
                    <button
                      onClick={() => void handleRemoveWatchlist(item.wallet_address)}
                      title="Remove from watchlist"
                      style={{ background: "none", border: "none", color: "#ff6b7a", cursor: "pointer", padding: 4 }}
                    >
                      <Trash2 size={14} />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div style={{ background: "#071325", border: "1px solid #173250", borderRadius: 12, padding: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
              <ShieldCheck size={14} color="#7eb5ff" />
              <div style={{ color: "#d7ebff", fontSize: 12, fontWeight: 700 }}>Session Security</div>
            </div>
            <div style={{ color: "#95badc", fontSize: 12, marginBottom: 6 }}>Type: {profileType}</div>
            <div style={{ color: "#95badc", fontSize: 12, wordBreak: "break-all" }}>Identity: {connectedIdentity}</div>
          </div>

          <div style={{ background: "#071325", border: "1px solid #173250", borderRadius: 12, padding: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
              <Wallet size={14} color="#7eb5ff" />
              <div style={{ color: "#d7ebff", fontSize: 12, fontWeight: 700 }}>Wallet Login</div>
            </div>
            <div style={{ color: "#95badc", fontSize: 12 }}>MetaMask profile redirection is active through the header profile icon.</div>
          </div>

          <div style={{ background: "#071325", border: "1px solid #173250", borderRadius: 12, padding: 14 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 10 }}>
              <Smartphone size={14} color="#7eb5ff" />
              <div style={{ color: "#d7ebff", fontSize: 12, fontWeight: 700 }}>Notification Delivery</div>
            </div>
            <div style={{ color: "#95badc", fontSize: 12 }}>Email: {emailAlerts ? "Enabled" : "Disabled"}</div>
            <div style={{ color: "#95badc", fontSize: 12 }}>SMS: {smsAlerts ? "Enabled" : "Disabled"}</div>
          </div>
        </div>
      </div>
    </div>
  );
}
