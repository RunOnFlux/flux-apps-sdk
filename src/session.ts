/** FluxOS sessions an owner signs for itself. */

import { randomBytes } from 'node:crypto';
import type { OwnerSigner } from './signer.js';

export interface Session {
  zelid: string;
  signature: string;
  loginPhrase: string;
}

/** A self-issued FluxOS session for the owner. */
export async function createSession(owner: OwnerSigner): Promise<Session> {
  const loginPhrase = `${Date.now()}${randomBytes(16).toString('hex')}`;
  return { zelid: owner.fluxId, signature: await owner.signMessage(loginPhrase), loginPhrase };
}

// Well inside the age FluxOS accepts a session for.
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const sessions = new WeakMap<OwnerSigner, { session: Session; issuedAt: number }>();

/** The same session for a signer, re-issued well before it ages out. */
export async function currentSession(owner: OwnerSigner): Promise<Session> {
  const held = sessions.get(owner);
  if (held && Date.now() - held.issuedAt < SESSION_TTL_MS) return held.session;
  const session = await createSession(owner);
  sessions.set(owner, { session, issuedAt: Date.now() });
  return session;
}
