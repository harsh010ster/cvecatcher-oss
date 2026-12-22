/** Thrown by VersionScheme.compare (and friends) on input that is not a valid version for the scheme. */
export class InvalidVersionError extends Error {
  constructor(readonly scheme: string, readonly version: string) {
    super(`invalid ${scheme} version: ${JSON.stringify(version)}`);
    this.name = 'InvalidVersionError';
  }
}

/** Thrown by satisfies() when the constraint string cannot be parsed for the scheme. */
export class InvalidConstraintError extends Error {
  constructor(readonly scheme: string, readonly constraint: string) {
    super(`invalid ${scheme} constraint: ${JSON.stringify(constraint)}`);
    this.name = 'InvalidConstraintError';
  }
}
