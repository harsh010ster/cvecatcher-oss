import { workflowIds } from '@cvecatcher/contracts';
import { signals } from '@cvecatcher/contracts/temporal';

export interface InboundRequest {
  method: string;
  /** Path without query string. */
  path: string;
  /** Lower-cased header names. */
  headers: Record<string, string | undefined>;
  rawBody: Buffer;
}

export interface BridgeResponse {
  status: number;
  body: Record<string, unknown>;
}

export const json = (status: number, body: Record<string, unknown>): BridgeResponse => ({ status, body });

/** Which workflow receives each signal, given a finding id. Override for a different workflow topology. */
export interface SignalRoutes {
  humanVerdict(findingId: string): string;
  assign(findingId: string): string;
  ciResult(findingId: string): string;
  merged(findingId: string): string;
  registryReleased(findingId: string): string;
}

/**
 * Defaults follow the workflow signals: triage waits for humanVerdict, remediation waits for ciResult/merged,
 * fix-watch is cut short by registryReleased; "Take it" assigns on the long-lived lifecycle workflow.
 */
export const DEFAULT_SIGNAL_ROUTES: SignalRoutes = {
  humanVerdict: workflowIds.triage,
  assign: workflowIds.lifecycle,
  ciResult: workflowIds.remediation,
  merged: workflowIds.remediation,
  registryReleased: workflowIds.fixWatch,
};

export const SIGNAL_NAMES = {
  humanVerdict: signals.humanVerdict.name,
  assign: signals.assign.name,
  ciResult: signals.ciResult.name,
  merged: signals.merged.name,
  registryReleased: signals.registryReleased.name,
} as const;

export interface Outcome {
  signals: number;
  /** Signals whose target workflow was not running (no-op). */
  notRunning: number;
  started: number;
}
export const emptyOutcome = (): Outcome => ({ signals: 0, notRunning: 0, started: 0 });
