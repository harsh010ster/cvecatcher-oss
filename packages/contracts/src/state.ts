import type { FindingState } from './domain.js';

/**
 * The single source of truth for finding state transitions.
 * Workflows MUST call assertTransition() before persisting a new state.
 */
export const TRANSITIONS: Readonly<Record<FindingState, readonly FindingState[]>> = {
  NEW: ['NOT_AFFECTED', 'AFFECTED', 'NEEDS_HUMAN'],
  NEEDS_HUMAN: ['NOT_AFFECTED', 'AFFECTED'],
  AFFECTED: ['FIX_AVAILABLE', 'NOT_AFFECTED', 'FIXED'],
  FIX_AVAILABLE: ['PR_OPEN', 'AWAITING_REVIEW', 'NOT_AFFECTED', 'FIXED'],
  PR_OPEN: ['AUTO_MERGED', 'AWAITING_REVIEW', 'FIX_AVAILABLE', 'FIXED'],
  AWAITING_REVIEW: ['FIXED', 'FIX_AVAILABLE', 'NOT_AFFECTED'],
  AUTO_MERGED: ['FIXED', 'FIX_AVAILABLE'],
  // Terminal states may re-open if the asset reappears in a later SBOM.
  NOT_AFFECTED: ['NEW'],
  FIXED: ['NEW'],
};

export const TERMINAL_STATES: readonly FindingState[] = ['NOT_AFFECTED', 'FIXED'];

export function canTransition(from: FindingState, to: FindingState): boolean {
  return TRANSITIONS[from].includes(to);
}

export class InvalidTransitionError extends Error {
  constructor(
    readonly from: FindingState,
    readonly to: FindingState,
  ) {
    super(`Invalid finding transition ${from} -> ${to}`);
    this.name = 'InvalidTransitionError';
  }
}

export function assertTransition(from: FindingState, to: FindingState): void {
  if (!canTransition(from, to)) throw new InvalidTransitionError(from, to);
}
