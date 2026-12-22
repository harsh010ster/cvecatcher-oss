import { readdir } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { PROMPT_IDS, loadPrompt, promptHashOf, validateAgainstSchema } from '../../src/prompts/index.js';

describe('prompts', () => {
  it('every prompt id has a .md file and a .schema.json file, and nothing else is in the directory', async () => {
    const files = (await readdir(new URL('../../src/prompts/', import.meta.url))).filter((f) => !f.endsWith('.ts')).sort();
    expect(files).toEqual(PROMPT_IDS.flatMap((id) => [`${id}.md`, `${id}.schema.json`]).sort());
  });

  it.each(PROMPT_IDS)('%s loads with promptVersion = file name and a stable hash', async (id) => {
    const p = await loadPrompt(id);
    expect(p.promptVersion).toBe(`${id}.md`);
    expect(p.system.length).toBeGreaterThan(200);
    expect(p.outputSchema.type).toBe('object');
    expect(p.promptHash).toMatch(/^[0-9a-f]{64}$/);
    expect(p.promptHash).toBe(promptHashOf(p.system, p.outputSchema));
  });

  it('prompt hash changes when the schema changes', async () => {
    const p = await loadPrompt('reachability.v1');
    expect(promptHashOf(p.system, { ...p.outputSchema, title: 'x' })).not.toBe(p.promptHash);
  });

  it('rejects unknown prompt ids', async () => {
    await expect(loadPrompt('nope.v9' as never)).rejects.toThrow(/unknown prompt/);
  });
});

describe('reachability.v1 output schema', () => {
  it('accepts valid output and rejects invalid output', async () => {
    const { outputSchema } = await loadPrompt('reachability.v1');
    expect(validateAgainstSchema({ verdict: 'not_affected', justification: 'vulnerable_code_not_present', confidence: 0.9, evidence: [{ kind: 'symbol_absent', detail: 'template is never called' }] }, outputSchema)).toEqual({ ok: true });
    for (const bad of [
      null,
      { verdict: 'maybe', confidence: 0.9, evidence: [] },
      { verdict: 'affected', confidence: 1.5, evidence: [] },
      { verdict: 'affected', confidence: 0.9 },
      { verdict: 'affected', confidence: 0.9, evidence: [], extra: true },
      { verdict: 'affected', confidence: 0.9, evidence: [{ kind: 'call_path', detail: 'x', line: 1.5 }] },
      { verdict: 'not_affected', justification: 'because', confidence: 0.9, evidence: [] },
    ]) expect(validateAgainstSchema(bad, outputSchema).ok).toBe(false);
  });
});

describe('release-risk.v1 output schema', () => {
  it('accepts valid output and rejects invalid output', async () => {
    const { outputSchema } = await loadPrompt('release-risk.v1');
    expect(validateAgainstSchema({ breaking: true, areas: ['removed API: foo()'], confidence: 0.85 }, outputSchema).ok).toBe(true);
    expect(validateAgainstSchema({ breaking: 'yes', areas: [], confidence: 0.5 }, outputSchema).ok).toBe(false);
    expect(validateAgainstSchema({ breaking: false, areas: [''], confidence: 0.5 }, outputSchema).ok).toBe(false);
    expect(validateAgainstSchema({ breaking: false, areas: Array(11).fill('a'), confidence: 0.5 }, outputSchema).ok).toBe(false);
    expect(validateAgainstSchema({ breaking: false, areas: [], confidence: Number.NaN }, outputSchema).ok).toBe(false);
  });
});
