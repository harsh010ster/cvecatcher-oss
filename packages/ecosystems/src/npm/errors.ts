export class ManifestParseError extends Error {
  constructor(readonly manifestPath: string, reason: string) {
    super(`cannot parse ${manifestPath}: ${reason}`);
    this.name = 'ManifestParseError';
  }
}
