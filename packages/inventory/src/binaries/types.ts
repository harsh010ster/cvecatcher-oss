import type { Ecosystem } from '@cvecatcher/contracts';
import type { Certainty } from '../vendored/components.js';
import type { CpeId } from '../vendored/rules.js';

/** One package found inside a binary or archive. Pure data: name/version and how, never content. */
export interface BinaryFinding {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  purl: string;
  cpe?: CpeId;
  certainty: Certainty;
  /** e.g. "jar:pom.properties", "go:buildinfo", "rust:cargo-auditable", "pe:version-resource", "strings". */
  how: string;
  /** Entry path inside the archive (nested jar, METADATA), when the evidence is not the file itself. */
  inner?: string;
  /** False: the version must not be matched on (shown as unresolved with a gap). */
  matchable: boolean;
  scope?: 'development' | 'build';
}

export interface BinaryIdentification {
  findings: BinaryFinding[];
  /** What the identifier saw but could not name (no secrets, no content). */
  gaps: string[];
}

/** The "binary identification" contract: bytes of one file (read in memory) -> packages. Pure. */
export interface BinaryIdentifier {
  /** Cheap pre-check on the path (and size) before the file is read at all. */
  accepts(path: string, size: number, executable: boolean): boolean;
  identify(path: string, bytes: Uint8Array): BinaryIdentification;
}
