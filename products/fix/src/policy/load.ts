/**
 * Loads an auto-merge policy from YAML (policy/auto-merge.yaml format). Missing keys take the defaults;
 * unknown keys, bad types and `allowAiAuthored: true` are rejected so a typo can never loosen the policy silently.
 */
import { parse } from 'yaml';
import type { AutoMergePolicyConfig, Bump } from '@cvecatcher/contracts';
import { DEFAULT_AUTO_MERGE_POLICY } from './auto-merge.js';

export class AutoMergePolicyError extends Error {
  constructor(message: string) {
    super(`invalid auto-merge policy: ${message}`);
    this.name = 'AutoMergePolicyError';
  }
}

const BUMPS: readonly Bump[] = ['patch', 'minor', 'major'];
const KNOWN_KEYS = new Set(['version', 'allowedBumps', 'minRiskConfidence', 'requireRiskAssessment', 'allowAiAuthored']);

export function parseAutoMergePolicy(value: unknown): AutoMergePolicyConfig {
  if (value === null || value === undefined) return cloneDefaults();
  if (typeof value !== 'object' || Array.isArray(value)) throw new AutoMergePolicyError('top level must be a mapping');
  const doc = value as Record<string, unknown>;

  const unknown = Object.keys(doc).filter((k) => !KNOWN_KEYS.has(k)).sort();
  if (unknown.length) throw new AutoMergePolicyError(`unknown key(s): ${unknown.join(', ')}`);

  if (doc['version'] !== undefined && doc['version'] !== 1) throw new AutoMergePolicyError(`unsupported version ${String(doc['version'])}`);

  const cfg = cloneDefaults();

  if (doc['allowedBumps'] !== undefined) {
    const b = doc['allowedBumps'];
    if (!Array.isArray(b) || !b.every((x): x is Bump => typeof x === 'string' && (BUMPS as readonly string[]).includes(x))) {
      throw new AutoMergePolicyError(`allowedBumps must be a list of ${BUMPS.join('|')}`);
    }
    // Canonical order, no duplicates.
    cfg.allowedBumps = BUMPS.filter((x) => b.includes(x));
  }

  if (doc['minRiskConfidence'] !== undefined) {
    const c = doc['minRiskConfidence'];
    if (typeof c !== 'number' || !Number.isFinite(c) || c < 0 || c > 1) throw new AutoMergePolicyError('minRiskConfidence must be a number in [0, 1]');
    cfg.minRiskConfidence = c;
  }

  if (doc['requireRiskAssessment'] !== undefined) {
    const r = doc['requireRiskAssessment'];
    if (typeof r !== 'boolean') throw new AutoMergePolicyError('requireRiskAssessment must be a boolean');
    cfg.requireRiskAssessment = r;
  }

  if (doc['allowAiAuthored'] !== undefined && doc['allowAiAuthored'] !== false) {
    throw new AutoMergePolicyError('allowAiAuthored must be false: AI-authored changes always require human review');
  }

  return cfg;
}

/** Parses YAML text. Empty documents yield the defaults. */
export function loadAutoMergePolicy(yamlText: string): AutoMergePolicyConfig {
  let value: unknown;
  try {
    value = parse(yamlText, { strict: true, uniqueKeys: true });
  } catch (err) {
    throw new AutoMergePolicyError(err instanceof Error ? err.message.split('\n')[0]! : 'unparseable YAML');
  }
  return parseAutoMergePolicy(value);
}

function cloneDefaults(): AutoMergePolicyConfig {
  return { ...DEFAULT_AUTO_MERGE_POLICY, allowedBumps: [...DEFAULT_AUTO_MERGE_POLICY.allowedBumps] };
}
