/**
 * Deploying an app is two halves that must agree:
 *
 *   1. A signed specification message, handed to one FluxOS node and gossiped
 *      to the network. The node answers with a 64-character hash and keeps the
 *      message in a temporary store for one hour.
 *   2. An on-chain payment to the network deployment address carrying that
 *      hash in an OP_RETURN. When nodes index the transaction they pair it with
 *      the stored message, check the amount, and publish the app globally.
 *
 * If the payment never lands the message just expires and nothing is spent.
 * The amount paid is the Flux Cloud USD quote converted to FLUX. Consensus
 * would accept far less, but that minimum is checked here only as a guard:
 * underpaying it burns the FLUX with no refund, since the message is dropped
 * silently and the same hash cannot be paid twice.
 */

import {
  FluxAppSpecBase,
  TRANSPORT_PURPOSE,
  ValidationPurpose,
  appPaymentAddress,
  buildSignaturePayload,
  type AppSpec,
  type AppSpecClass,
  type Chain,
} from '@runonflux/flux-spec';
import { RegisteredSpec, VIEW_MECHANISM, deserializeSpec } from '@runonflux/flux-spec-backend';
import type { FluxCloudSettings } from './settings.js';
import type { OwnerSigner, PaymentSigner } from './signer.js';
import type { PublishedSpec, SpecDocument } from './document.js';
import { Explorer, draftPayment, selectSpendable, toFlux, SATOSHIS } from './chain.js';
import { FluxClient, findHealthyNodes, type HealthyNode } from './fluxapi.js';
import { currentSession } from './session.js';
import { appPublicKey, fetchPrivateSpec, fetchSpecView, sealPrivateSpec } from './enterprise.js';
import {
  consensusMinimumFlux,
  quoteFromNetwork,
  type DeploymentInformation,
  type Quote,
} from './pricing.js';

const TEMP_MESSAGE_TTL_MS = 3600 * 1000;
const MESSAGE_VERSION = 1;
const FEE_ALLOWANCE_SAT = 100000;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Who deploys: the app owner, and the address that pays. */
export interface Signers {
  owner: OwnerSigner;
  payer: PaymentSigner;
}

/** A block: its height and its `time`, the clock v9 terms are measured against. */
export interface ChainTip {
  height: number;
  time: number;
}

export function api(settings: FluxCloudSettings): FluxClient {
  return new FluxClient(settings.apiUrl, settings.requestTimeoutMs);
}

export function explorer(settings: FluxCloudSettings): Explorer {
  return new Explorer(settings.explorerUrls);
}

/** The spec class for a document's own version. */
function versionClass(version: number): AppSpecClass {
  const VersionClass = FluxAppSpecBase.getVersionClass(version);
  if (!VersionClass) throw new Error(`flux-spec has no class for spec version ${version}`);
  return VersionClass;
}

export async function publishedSpec(
  client: FluxClient,
  name: string,
): Promise<PublishedSpec | null> {
  try {
    const raw = await client.raw('GET', `/apps/appspecifications/${name}`, { timeoutMs: 30000 });
    const payload = raw as { status: string; data: PublishedSpec };
    return payload.status === 'success' && payload.data?.name === name ? payload.data : null;
  } catch {
    return null;
  }
}

/**
 * Refuses a node whose deployment address is not the network's app payment
 * address at the height: it disagrees with flux-spec about where payments go.
 */
function assertPaymentAddress(
  deployment: DeploymentInformation,
  chain: Chain,
  height: number,
): void {
  const expected = appPaymentAddress(chain, height);
  if (deployment.address !== expected) {
    throw new Error(
      `The node asked for payment to ${deployment.address}, but app payments at height ${height} go to ${expected}; nothing was paid.`,
    );
  }
}

/** The chain's best block: one header, so its height and time belong together. */
export async function chainTip(client: FluxClient): Promise<ChainTip> {
  const info = await client.get<{ bestblockhash: string }>('/daemon/getblockchaininfo', {
    timeoutMs: 20000,
  });
  const header = await client.get<{ height: number; time: number }>(
    `/daemon/getblockheader/${info.bestblockhash}`,
    { timeoutMs: 20000 },
  );
  return { height: header.height, time: header.time };
}

export interface Location {
  ip: string;
  name: string;
  broadcastedAt?: string;
  expireAt?: string;
  hash?: string;
  runningSince?: string;
  osUptime?: number;
  staticIp?: boolean;
}

export async function appLocations(client: FluxClient, name: string): Promise<Location[]> {
  const raw = (await client.raw('GET', `/apps/location/${name}`, { timeoutMs: 30000 })) as {
    status: string;
    data: Location[];
  };
  return raw.status === 'success' && Array.isArray(raw.data) ? raw.data : [];
}

/**
 * Where to send a registration. The load balancer at `apiUrl` comes first:
 * sessions are self-signed and valid on every node, so no affinity is needed
 * and it is the most reliable front door. If it refuses, a few healthy nodes
 * from the deterministic list are probed and tried in turn. Enterprise specs
 * skip the balancer, since only ArcaneOS nodes can decrypt them. A pinned
 * `nodeUrl` is used alone.
 */
export async function selectNodes(
  settings: FluxCloudSettings,
  {
    arcane = false,
    count = 3,
    log = () => {},
  }: { arcane?: boolean; count?: number; log?: (m: string) => void } = {},
): Promise<Array<() => Promise<FluxClient[]>>> {
  if (settings.nodeUrl) {
    const pinned = new FluxClient(settings.nodeUrl, settings.requestTimeoutMs);
    return [async () => [pinned]];
  }
  const probe = async () => {
    const nodes = await findHealthyNodes(api(settings), count, { arcane, log });
    return nodes.map((node: HealthyNode) => node.client);
  };
  if (arcane) return [probe];
  return [async () => [api(settings)], probe];
}

/** Whether an error means "this node cannot serve right now" rather than "the request is wrong". */
function isNodeSideFailure(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return /Unavailable|still reconciling|ECONNRESET|ECONNREFUSED|timeout|timed out|HTTP 5\d\d|fetch failed/i.test(
    message,
  );
}

/** How an owner reads a sealed spec back from a node, for each way flux-spec says one is viewed. */
const VIEWERS: Record<
  string,
  (node: FluxClient, owner: OwnerSigner, published: PublishedSpec) => Promise<object>
> = {
  [VIEW_MECHANISM.ENTERPRISE_KEY]: async (node, owner, published) => {
    const session = await currentSession(owner);
    const { compose, contacts } = await fetchPrivateSpec(
      node,
      session,
      published.owner,
      published.name,
    );
    return { ...published, compose, contacts, enterprise: '' };
  },
  [VIEW_MECHANISM.HPKE_VIEW]: async (node, owner, published) =>
    fetchSpecView(node, await currentSession(owner), owner, published.name),
};

/**
 * A published specification in the clear, as its owner reads it. A cleartext
 * one is read as published. A sealed one is opened by an ArcaneOS node and
 * handed back over the channel its sealed form names (`viewMechanism`); only
 * the app's owner can ask.
 */
export async function openPublishedSpec(
  settings: FluxCloudSettings,
  owner: OwnerSigner,
  published: PublishedSpec,
  log: (m: string) => void = () => {},
): Promise<AppSpec> {
  const registered = RegisteredSpec.deserialize(published, { chain: settings.chain });
  if (!registered.isEncrypted) return registered.spec;
  const mechanism = registered.spec.viewMechanism;
  const view = mechanism === undefined ? undefined : VIEWERS[mechanism];
  if (!view) {
    throw new Error(
      `${published.name} is sealed for viewing by ${String(mechanism)}, which flux-cloud cannot open.`,
    );
  }

  let lastError: unknown;
  for (const source of await selectNodes(settings, { arcane: true, log })) {
    for (const node of await source()) {
      try {
        return deserializeSpec(await view(node, owner, published), { chain: settings.chain });
      } catch (error) {
        lastError = error;
        if (!isNodeSideFailure(error)) throw error;
        log(
          `${node.baseUrl} could not open ${published.name} (${(error as Error).message}), trying another node`,
        );
      }
    }
  }
  throw new Error(
    `No node could open ${published.name}: ${lastError instanceof Error ? lastError.message : String(lastError)}. Try again in a minute.`,
  );
}

export interface Plan {
  action: 'register' | 'update';
  /** The cleartext specification. */
  cleartext: SpecDocument;
  /** What is submitted: the cleartext specification, or it sealed for a private app. */
  spec: SpecDocument;
  /** What the owner signs: flux-spec's canonical form of `spec`. */
  toSign: SpecDocument;
  previous: PublishedSpec | null;
  quote: Quote;
  consensusMinimumFlux: number;
  deployment: DeploymentInformation;
  height: number;
  payer: string;
  balanceFlux: number;
  requiredFlux: number;
  funded: boolean;
  warnings: string[];
  node: FluxClient;
}

/**
 * Everything needed to decide whether a deployment can proceed, without
 * signing, spending or broadcasting anything. `input` is the complete cleartext
 * specification, owned by the owner signer's Flux ID; flux-spec judges it at
 * the chain's current height and throws its ValidationError when it is refused.
 * With `private`, what is verified, signed and paid for is that spec sealed to
 * the verifying node's key for this owner and app.
 */
export async function plan(
  settings: FluxCloudSettings,
  signers: Signers,
  input: SpecDocument,
  options: { private?: boolean | undefined; log?: (m: string) => void } = {},
): Promise<Plan> {
  const { log = () => {} } = options;
  const isPrivate = options.private === true;
  const lb = api(settings);

  const spec: SpecDocument = { ...input, owner: signers.owner.fluxId };
  const { blocks: height } = await lb.get<{ blocks: number }>('/daemon/getinfo', {
    timeoutMs: 20000,
  });
  const cleartext = versionClass(spec.version).fromSubmission(spec, {
    purpose: ValidationPurpose.REGISTRATION,
    chain: settings.chain,
    height,
  });

  const [previous, nodeSources] = await Promise.all([
    publishedSpec(lb, spec.name),
    selectNodes(settings, { arcane: isPrivate, log }),
  ]);
  const action = previous ? 'update' : 'register';
  if (previous && previous.owner !== signers.owner.fluxId) {
    throw new Error(
      `${spec.name} is already registered on the network by ${previous.owner}. Pick another name.`,
    );
  }

  const verifyPath =
    action === 'update'
      ? '/apps/verifyappupdatespecifications'
      : '/apps/verifyappregistrationspecifications';

  // Try the balancer, then probed nodes; a validation error is final, a
  // node-side failure moves on to the next candidate.
  let node: FluxClient | undefined;
  let candidate = spec;
  let lastError: unknown;
  for (const source of nodeSources) {
    if (node) break;
    for (const attempt of await source()) {
      try {
        let toVerify = spec;
        if (isPrivate) {
          const session = await currentSession(signers.owner);
          const key = await appPublicKey(attempt, session, spec.owner, spec.name);
          toVerify = await sealPrivateSpec(cleartext, key);
        }
        await attempt.post<SpecDocument>(verifyPath, toVerify, { timeoutMs: 120000 });
        candidate = toVerify;
        node = attempt;
        break;
      } catch (error) {
        lastError = error;
        if (!isNodeSideFailure(error)) throw error;
        log(
          `${attempt.baseUrl} could not verify (${(error as Error).message}), trying another node`,
        );
      }
    }
  }
  if (!node) {
    throw new Error(
      `No node could verify the specification: ${lastError instanceof Error ? lastError.message : String(lastError)}. Try again in a minute.`,
    );
  }
  if (isPrivate) log('private specification sealed for the network');
  log(`node ${node.baseUrl} validated the specification (${action})`);

  const [quote, deployment, balance] = await Promise.all([
    quoteFromNetwork(lb, candidate, { chain: settings.chain, height }),
    lb.get<DeploymentInformation>('/apps/deploymentinformation', { timeoutMs: 30000 }),
    explorer(settings).balance(signers.payer.address),
  ]);

  assertPaymentAddress(deployment, settings.chain, height);
  const minimum = consensusMinimumFlux(candidate, {
    chain: settings.chain,
    chainRates: deployment.price,
    height,
  });
  const requiredSat = Math.round(quote.flux * SATOSHIS) + FEE_ALLOWANCE_SAT;

  const warnings: string[] = [];
  if (quote.flux < minimum) {
    warnings.push(
      `The network quoted ${quote.flux} FLUX but consensus needs at least ${minimum} FLUX; the payment will be raised to ${minimum} FLUX.`,
    );
  }

  return {
    action,
    cleartext: spec,
    spec: candidate,
    toSign: deserializeSpec(candidate, {
      chain: settings.chain,
    }).toCanonical() as unknown as SpecDocument,
    previous,
    quote,
    consensusMinimumFlux: minimum,
    deployment,
    height,
    payer: signers.payer.address,
    balanceFlux: toFlux(balance.spendable),
    requiredFlux: toFlux(requiredSat),
    funded: balance.spendable >= requiredSat,
    warnings,
    node,
  };
}

export interface DeployResult {
  action: 'register' | 'update';
  name: string;
  messageHash: string;
  messageExpiresAt: string;
  txid: string;
  paidFlux: number;
  paidUsd: number;
  feeFlux: number;
  deploymentAddress: string;
}

/** Sign, broadcast the message, then pay for it. Spends FLUX. */
export async function execute(
  settings: FluxCloudSettings,
  signers: Signers,
  prepared: Plan,
  log: (m: string) => void = () => {},
): Promise<DeployResult> {
  if (signers.payer.address !== prepared.payer) {
    throw new Error(
      `The plan was funded from ${prepared.payer}, but the payment signer signs for ${signers.payer.address}; nothing was paid.`,
    );
  }
  if (!prepared.funded) {
    throw new Error(
      `Payer ${prepared.payer} holds ${prepared.balanceFlux} FLUX spendable but needs about ${prepared.requiredFlux} FLUX. Fund the address and try again.`,
    );
  }

  const type = prepared.action === 'update' ? TRANSPORT_PURPOSE.UPDATE : TRANSPORT_PURPOSE.REGISTER;
  const timestamp = Date.now();
  const signature = await signers.owner.signMessage(
    buildSignaturePayload(type, MESSAGE_VERSION, prepared.toSign, timestamp),
  );
  const session = await currentSession(signers.owner);
  const message = {
    type,
    version: MESSAGE_VERSION,
    appSpecification: prepared.toSign,
    timestamp,
    signature,
  };
  const hash = await prepared.node.post<string>(
    prepared.action === 'update' ? '/apps/appupdate' : '/apps/appregister',
    message,
    { session, timeoutMs: 180000 },
  );
  if (typeof hash !== 'string' || hash.length !== 64) {
    throw new Error(`Node returned an unexpected message hash: ${JSON.stringify(hash)}`);
  }
  log(`message broadcast, hash ${hash}`);

  // Re-check against a fresh price table and height right before spending:
  // consensus enforces the interval in force where the payment CONFIRMS.
  const lb = api(settings);
  const [freshDeployment, info] = await Promise.all([
    lb.get<DeploymentInformation>('/apps/deploymentinformation', { timeoutMs: 30000 }),
    lb.get<{ blocks: number }>('/daemon/getinfo', { timeoutMs: 20000 }),
  ]);
  const minimum = consensusMinimumFlux(prepared.spec, {
    chain: settings.chain,
    chainRates: freshDeployment.price,
    height: info.blocks + 5,
  });
  const payFlux = Math.max(prepared.quote.flux, minimum);
  const amountSat = Math.round(payFlux * SATOSHIS);

  const chain = explorer(settings);
  const utxos = selectSpendable(await chain.utxos(signers.payer.address));
  const payment = draftPayment({
    chain: settings.chain,
    payer: signers.payer.address,
    amountSat,
    hash,
    utxos,
    height: info.blocks,
  });
  const txid = await chain.broadcast(await signers.payer.signTransaction(payment.unsigned));
  log(`paid ${payFlux} FLUX, txid ${txid}`);

  return {
    action: prepared.action,
    name: prepared.toSign.name,
    messageHash: hash,
    messageExpiresAt: new Date(timestamp + TEMP_MESSAGE_TTL_MS).toISOString(),
    txid,
    paidFlux: payFlux,
    paidUsd: prepared.quote.usd,
    feeFlux: toFlux(payment.fee),
    deploymentAddress: appPaymentAddress(settings.chain, info.blocks),
  };
}

export interface WaitResult {
  accepted: PublishedSpec | null;
  paymentConfirmations: number;
  instances: Location[];
  wantedInstances: number;
  done: boolean;
  timedOut: boolean;
}

/**
 * Poll until the message is accepted and instances run, within `timeoutMs`.
 * Returns partial progress on timeout so a caller can simply call again.
 */
export async function waitForApp(
  settings: FluxCloudSettings,
  name: string,
  options: {
    txid?: string | undefined;
    previousHash?: string | undefined;
    timeoutMs?: number;
    pollMs?: number;
  } = {},
): Promise<WaitResult> {
  const { txid, previousHash, timeoutMs = 5 * 60 * 1000, pollMs = 20000 } = options;
  const lb = api(settings);
  const chain = explorer(settings);
  const deadline = Date.now() + timeoutMs;
  let confirmations = 0;
  let accepted: PublishedSpec | null = null;
  let instances: Location[] = [];

  for (;;) {
    if (txid && confirmations < 1) {
      confirmations = Number(
        (await chain.transaction(txid).catch(() => ({ confirmations: 0 }))).confirmations ?? 0,
      );
    }
    const current = await publishedSpec(lb, name);
    if (current && (!previousHash || current.hash !== previousHash)) accepted = current;
    if (accepted) instances = await appLocations(lb, name);
    const wanted = Number(accepted?.instances ?? 0);
    const done = Boolean(accepted) && instances.length >= wanted;
    const remaining = deadline - Date.now();
    if (done || remaining <= 1000) {
      return {
        accepted,
        paymentConfirmations: confirmations,
        instances,
        wantedInstances: wanted,
        done,
        timedOut: !done,
      };
    }
    await sleep(Math.min(pollMs, remaining));
  }
}
