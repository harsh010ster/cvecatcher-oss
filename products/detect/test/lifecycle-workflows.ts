/**
 * WP-77 test bundle: the detect test workflows (real detect workflows + Watch/Fix stand-ins) plus a stand-in for the
 * tenant's package-watch daemon (products/watch owns the real one; it is started by name on vc-watch).
 */
import { condition, defineQuery, setHandler } from '@temporalio/workflow';
import { signals, type PackagesReleasedSignal, type WatchedPackage } from '@cvecatcher/contracts/temporal';

export * from './workflows/index.js';

export const receivedPackagesQuery = defineQuery<WatchedPackage[]>('receivedPackages');

/** Records every package it is told about; runs until cancelled. */
export async function packageWatchWorkflow(_input: { tenantId: string }): Promise<void> {
  const received: WatchedPackage[] = [];
  setHandler(receivedPackagesQuery, () => received);
  setHandler(signals.packagesReleased, (s: PackagesReleasedSignal) => {
    for (const p of s.packages) received.push({ ecosystem: p.ecosystem, packageName: p.packageName });
  });
  await condition(() => false);
}
