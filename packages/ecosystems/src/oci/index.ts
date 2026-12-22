// OCI base-image ecosystem adapter. See ./README.md.
export { OciAdapter, sameImage } from './adapter.js';
export type { OciAdapterOptions, RegistryCredentials } from './adapter.js';
export { parseDockerfile, parseFromLines } from './dockerfile.js';
export type { FromLine } from './dockerfile.js';
export { familiarName, parseImageReference, registryApiHost, tagFamily } from './reference.js';
export type { ImageReference } from './reference.js';
// Default `oci` version scheme and tag variants.
export { OciVersionScheme, InvalidTagError } from './scheme.js';
export { tagVariant } from './reference.js';
