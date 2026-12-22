/** Messages never contain key material, plaintext or ciphertext. */
export class KmsDecryptError extends Error {
  constructor(reason: string) {
    super(`Kms decrypt failed: ${reason}`);
    this.name = 'KmsDecryptError';
  }
}

/** A data key or master key is missing, malformed or belongs to another provider. */
export class KmsKeyError extends Error {
  constructor(reason: string) {
    super(`Kms key error: ${reason}`);
    this.name = 'KmsKeyError';
  }
}
