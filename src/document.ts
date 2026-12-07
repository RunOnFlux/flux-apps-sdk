import type { SpecDocument } from '@runonflux/flux-spec';

/** A published specification: the document, with the hash and height of the message that registered it. */
export type PublishedSpec = SpecDocument & { hash: string; height: number };
