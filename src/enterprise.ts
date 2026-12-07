/**
 * Private (sealed) specifications.
 *
 * A v8 private app publishes an empty `compose` and carries the real
 * components and contacts sealed to a node key for that app and owner.
 * flux-spec owns the format: a private spec is an OpenedSpec, sealed as its
 * message is built (deploy.ts). Only ArcaneOS nodes hold the private half, so
 * only they can validate, accept or open one.
 *
 * Its owner reads one back from an ArcaneOS node over the channel its sealed
 * form names: `fetchPrivateSpec` (RSA wrap, v8) has the node re-encrypt the
 * spec for a one-off key of ours and answers the owner's OpenedSpec;
 * `fetchSpecView` (HPKE view, v9) has it seal the whole canonical spec to a
 * throwaway key the owner signs.
 */

import { createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import {
  SPEC_VIEW_INFO,
  TransportEnvelope,
  buildSpecViewAad,
  buildViewerKeyMessage,
  type Chain,
  type OpenedSpec,
} from '@runonflux/flux-spec';
import { RegisteredSpec, SealedSpecV8 } from '@runonflux/flux-spec-backend';
import { HpkeTransportProvider, RsaWrapProvider } from '@runonflux/flux-spec-crypto';
import type { PublishedSpec } from './document.js';
import type { FluxClient } from './fluxapi.js';
import { createSession, type Session } from './session.js';
import { generateIdentity, ownerSignerFromWif, type OwnerSigner } from './signer.js';

function toPublicKey(raw: string): KeyObject {
  const s = raw.trim();
  if (s.includes('-----BEGIN')) return createPublicKey(s);
  return createPublicKey({ key: Buffer.from(s, 'base64'), format: 'der', type: 'spki' });
}

/** The node key for one app and owner, which a private v8 app is sealed or viewed under. Needs a user session. */
export function appPublicKey(
  node: Pick<FluxClient, 'post'>,
  session: Session,
  owner: string,
  name: string,
): Promise<string> {
  return node.post<string>('/apps/getpublickey', { owner, name }, { session, timeoutMs: 60000 });
}

/**
 * The key a private v8 app is sealed to, taken only when at least `minimum`
 * ArcaneOS nodes return the same one and none returns another: a single node's
 * answer would let that node have the components sealed to a key of its own.
 * The nodes are asked with a throwaway identity, so the owner's session goes to
 * no node picked for this.
 */
export async function agreedAppPublicKey(
  nodes: Array<Pick<FluxClient, 'post'>>,
  owner: string,
  name: string,
  { minimum = 2 }: { minimum?: number } = {},
): Promise<string> {
  const session = await createSession(ownerSignerFromWif(generateIdentity().wif));
  const answers = await Promise.all(
    nodes.map(async (node) => {
      try {
        const raw = await appPublicKey(node, session, owner, name);
        const der = toPublicKey(raw).export({ type: 'spki', format: 'der' }).toString('base64');
        return { raw, der };
      } catch {
        return undefined;
      }
    }),
  );
  const keys = answers.filter((answer) => answer !== undefined);
  if (new Set(keys.map((answer) => answer.der)).size > 1) {
    throw new Error(
      `ArcaneOS nodes returned different sealing keys for ${name}; nothing was sealed. Try again.`,
    );
  }
  const [agreed] = keys;
  if (!agreed || keys.length < minimum) {
    throw new Error(
      `${keys.length} of ${nodes.length} ArcaneOS nodes returned ${name}'s sealing key; ${minimum} must agree before its components are sealed to it. Try again.`,
    );
  }
  return agreed.raw;
}

/**
 * A private v8 app as its owner reads it, from an ArcaneOS node: the node opens
 * the stored spec and re-encrypts it for a one-off key of ours, sent wrapped to
 * the app's node key for its ORIGINAL owner (the owner of its latest
 * registration), which is the key the node unwraps it with. The answer must be
 * the published record's own: a sealed v8 spec of the same name and hash.
 */
export async function fetchPrivateSpec(
  node: FluxClient,
  session: Session,
  published: PublishedSpec,
  chain: Chain,
): Promise<OpenedSpec> {
  const { name } = published;
  const originalOwner = await node.get<string>(
    `/apps/apporiginalowner/${encodeURIComponent(name)}`,
  );
  const viewer = await RsaWrapProvider.fromPublicKey(
    await appPublicKey(node, session, originalOwner, name),
  );
  const answer = await node.get<Record<string, unknown>>(
    `/apps/appspecifications/${encodeURIComponent(name)}/true`,
    { session, headers: { 'enterprise-key': await viewer.viewKey() }, timeoutMs: 60000 },
  );
  const registered = RegisteredSpec.deserialize(answer, { chain });
  if (!(registered.spec instanceof SealedSpecV8)) {
    throw new Error(`The node answered ${name} in the clear, not sealed to the key we sent.`);
  }
  if (registered.name !== name || registered.hash !== published.hash) {
    throw new Error(
      `The node answered ${registered.name} at ${registered.hash}, not ${name} at ${published.hash}.`,
    );
  }
  return registered.spec.decrypt(viewer);
}

/** A private spec's view as an ArcaneOS node seals it for its owner. */
interface SealedView {
  appName: string;
  /** Unix milliseconds the node sealed it: half of the view's AAD. */
  timestamp: number;
  transportEncrypted?: Parameters<typeof TransportEnvelope.fromJSON>[0];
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
