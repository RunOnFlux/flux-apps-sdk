/**
 * FluxOS sessions.
 *
 * FluxOS accepts a login phrase it never issued as long as it starts with a
 * 13-digit millisecond timestamp less than 16 hours old, is 40-70 characters
 * long, and is signed by the ZelID (verificationHelperUtils.verifyUserSession).
 * That means one signed phrase authenticates against every node on the
 * network, with no login round-trip and no node affinity.
 */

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
