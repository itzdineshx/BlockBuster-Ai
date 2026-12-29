import type { Alert, Transaction, WalletNode } from "../data/mockData";
import type { MlAllFeaturesResponse } from "./walletAnalyzerApi";

export interface AnalyticsPayload {
  walletNodes: WalletNode[];
  transactions: Transaction[];
  alerts: Alert[];
  volumeData: { date: string; volume: number; suspicious: number }[];
  riskDistData: { range: string; count: number; label: string }[];
  hourlyAlerts: { hour: string; alerts: number }[];
  aiInsights?: Record<string, MlAllFeaturesResponse>;
  aiIntegration?: {
    enabled: boolean;
    scored_wallets: number;
    errors: Array<{ address: string; error: string }>;
  };
  liveStats?: {
    last_updated: string;
    live_alert_count: number;
    recent_analyses: Array<{
      wallet_address: string;
      risk_score: number;
      total_transactions: number;
      suspicious_count: number;
      warning_count: number;
      data_provider: string;
      analyzed_at: string;
      analysis_latency_ms: number;
    }>;
  };
}

function getApiBaseUrl(): string {
  const configured = import.meta.env.VITE_API_BASE_URL?.trim();
  if (!configured) {
    throw new Error("Missing VITE_API_BASE_URL. Set it in your frontend environment variables.");
  }
  return configured.replace(/\/$/, "");
}

export async function fetchAnalyticsPayload(): Promise<AnalyticsPayload> {
  const response = await fetch(`${getApiBaseUrl()}/api/analytics`);
  const payload = (await response.json().catch(() => null)) as AnalyticsPayload | { error?: string } | null;

  if (!response.ok) {
    const message = payload && typeof payload === "object" && "error" in payload && typeof payload.error === "string"
      ? payload.error
      : "Failed to load analytics data.";
    throw new Error(message);
  }

  if (!payload || typeof payload !== "object") {
    throw new Error("Unexpected analytics response format.");
  }

  return payload as AnalyticsPayload;
}

export async function fetchAnalyticsPayloadWithAi(): Promise<AnalyticsPayload> {
  // Request enrichment for the full analytics sample so every graph node can expose XAI details.
  const response = await fetch(`${getApiBaseUrl()}/api/analytics?include_ai=true&ai_limit=200`);
  const payload = (await response.json().catch(() => null)) as AnalyticsPayload | { error?: string } | null;

  if (!response.ok) {
    const message = payload && typeof payload === "object" && "error" in payload && typeof payload.error === "string"
      ? payload.error
      : "Failed to load AI-enriched analytics data.";
    throw new Error(message);
  }

  if (!payload || typeof payload !== "object") {
    throw new Error("Unexpected AI analytics response format.");
  }

  return payload as AnalyticsPayload;
}