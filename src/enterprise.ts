/**
 * Private (sealed) specifications.
 *
 * A v8 enterprise app publishes an empty `compose` and carries the real
 * components and contacts sealed to a node key for that owner and app.
 * flux-spec owns the format: a private spec is written as
 * `SealedSpecV8.fromSpec(spec, EnterpriseSealProvider)`. Only ArcaneOS nodes
 * hold the private half, so only they can validate, accept or open one.
 *
 * Its owner reads one back from an ArcaneOS node over the channel its sealed
 * form names: `fetchPrivateSpec` (enterprise key) has the node re-encrypt the
 * components and contacts for a one-off AES key of ours; `fetchSpecView` (HPKE
 * view) has it seal the whole canonical spec to a throwaway key the owner signs.
 */

import {
  constants,
  createPublicKey,
  publicEncrypt,
  randomBytes,
  createDecipheriv,
} from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import {
  SPEC_VIEW_INFO,
  TransportEnvelope,
  buildSpecViewAad,
  buildViewerKeyMessage,
  type AppSpec as DomainSpec,
} from '@runonflux/flux-spec';
import { SealedSpecV8 } from '@runonflux/flux-spec-backend';
import { EnterpriseSealProvider, HpkeTransportProvider } from '@runonflux/flux-spec-crypto';
import type { FluxClient } from './fluxapi.js';
import type { Session } from './session.js';
import type { OwnerSigner } from './signer.js';
import type { SpecDocument } from './document.js';

/** What a v8 private app keeps sealed: its components and contacts. */
export interface PrivateContent {
  compose: Array<Record<string, unknown>>;
  contacts: string[];
}

function toPublicKey(raw: string): KeyObject {
  const s = raw.trim();
  if (s.includes('-----BEGIN')) return createPublicKey(s);
  return createPublicKey({ key: Buffer.from(s, 'base64'), format: 'der', type: 'spki' });
}

/** The node key a private app is sealed to, for one owner and app name. Needs the owner's session. */
export function appPublicKey(
  node: FluxClient,
  session: Session,
  owner: string,
  name: string,
): Promise<string> {
  return node.post<string>('/apps/getpublickey', { owner, name }, { session, timeoutMs: 60000 });
}

/** A cleartext spec sealed to `publicKey`: the private document its owner signs. */
export async function sealPrivateSpec(spec: DomainSpec, publicKey: string): Promise<SpecDocument> {
  const sealer = await EnterpriseSealProvider.fromPublicKey(publicKey);
  const sealed = await SealedSpecV8.fromSpec(spec, sealer);
  return sealed.serialize() as unknown as SpecDocument;
}

/**
 * Decrypt a node's session-encrypted payload: base64(nonce(12) || ciphertext || tag(16))
 * under an AES-256-GCM key we generated (enterpriseHelper.js encryptWithAesSession).
 */
export function decryptSessionPayload(base64Payload: string, aesKey: Buffer): string {
  const raw = Buffer.from(base64Payload, 'base64');
  if (raw.length < 28) throw new Error('Session payload too short');
  const nonce = raw.subarray(0, 12);
  const tag = raw.subarray(raw.length - 16);
  const body = raw.subarray(12, raw.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', aesKey, nonce);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
}

/** The header value FluxOS expects: RSA-OAEP-SHA256 of the base64 TEXT of the AES key, base64. */
export function sessionKeyHeader(publicKey: KeyObject, aesKey: Buffer): string {
  return publicEncrypt(
    { key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    Buffer.from(aesKey.toString('base64')),
  ).toString('base64');
}

/**
 * Fetch the decrypted components of a private app as its owner. The node
 * checks the session is the app owner, decrypts the spec and re-encrypts it
 * for a one-off AES key of ours. Only ArcaneOS nodes can do this.
 */
export async function fetchPrivateSpec(
  node: FluxClient,
  session: Session,
  owner: string,
  name: string,
): Promise<PrivateContent> {
  const publicKey = toPublicKey(await appPublicKey(node, session, owner, name));
  const aesKey = randomBytes(32);
  const spec = await node.get<{ enterprise?: string }>(
    `/apps/appspecifications/${encodeURIComponent(name)}/true`,
    {
      session,
      headers: { 'enterprise-key': sessionKeyHeader(publicKey, aesKey) },
      timeoutMs: 60000,
    },
  );
  if (!spec.enterprise) throw new Error(`Node returned no enterprise payload for ${name}`);
  const parsed = JSON.parse(decryptSessionPayload(spec.enterprise, aesKey)) as PrivateContent;
  return { compose: parsed.compose ?? [], contacts: parsed.contacts ?? [] };
}

/** A private spec's view as an ArcaneOS node seals it for its owner. */
interface SealedView {
  appName: string;
  /** Unix milliseconds the node sealed it: half of the view's AAD. */
  timestamp: number;
  transportEncrypted?: unknown;
}

/**
 * Fetch the canonical cleartext of a private app as its owner. The owner signs
 * a throwaway X25519 key; the node checks the session is the app owner and the
 * key is the owner's, opens the spec and HPKE-seals its canonical form to that
 * key, bound to `name` and the time it sealed it. Only ArcaneOS nodes can do this.
 */
export async function fetchSpecView(
  node: FluxClient,
  session: Session,
  owner: OwnerSigner,
  name: string,
): Promise<Record<string, unknown>> {
  const viewer = await HpkeTransportProvider.create();
  const publicKey = viewer.publicKey;
  const signedAt = Math.floor(Date.now() / 1000);
  const signature = await owner.signMessage(
    buildViewerKeyMessage({ appName: name, publicKey, timestamp: signedAt }),
  );
  const view = await node.get<SealedView>(
    `/apps/appspecifications/${encodeURIComponent(name)}/true`,
    {
      session,
      headers: {
        'flux-transport-pubkey': Buffer.from(publicKey).toString('base64'),
        'flux-transport-pubkey-signature': signature,
        'flux-transport-pubkey-timestamp': String(signedAt),
      },
      timeoutMs: 60000,
    },
  );
  if (!view.transportEncrypted) throw new Error(`Node returned no sealed view of ${name}`);
  const plaintext = await viewer.open({
    envelope: TransportEnvelope.fromJSON(view.transportEncrypted),
    aad: buildSpecViewAad({ appName: name, timestamp: view.timestamp }),
    info: SPEC_VIEW_INFO,
  });
  return JSON.parse(Buffer.from(plaintext).toString('utf8')) as Record<string, unknown>;
}
