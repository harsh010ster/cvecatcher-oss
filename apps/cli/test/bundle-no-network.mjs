// Preloaded (node --import) into the CLI processes of test/bundle.test.ts: any HTTP request fails the scan loudly,
// so the comparison can only pass when both entry points run from the warmed local database, never the network.
globalThis.fetch = async (input) => {
  throw new Error(`network disabled in this test: ${String(input instanceof Request ? input.url : input)}`);
};
