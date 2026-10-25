/**
 * App specification documents as the network carries them, of any version.
 * flux-spec reads and judges them; flux-cloud only moves them.
 */

export interface SpecDocument {
  name: string;
  version: number;
  owner: string;
  [field: string]: unknown;
}

/** A published specification: the document, with the hash and height of the message that registered it. */
export interface PublishedSpec extends SpecDocument {
  hash: string;
  height: number;
}
