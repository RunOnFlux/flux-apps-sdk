/**
 * App specification documents as the network carries them, of any version.
 * flux-spec reads and judges them; this package only moves them.
 */

export interface SpecDocument {
  name: string;
  version: number;
  owner: string;
  /** A v1-v8 term, in blocks. */
  expire?: unknown;
  instances?: unknown;
}

/** A published specification: the document, with the hash and height of the message that registered it. */
export interface PublishedSpec extends SpecDocument {
  hash: string;
  height: number;
}
