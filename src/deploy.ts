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
 *
 * What is paid depends on the spec's pricing model. Under CHAIN_FLOOR (v1-v8)
 * it is the network's display price: the Flux Cloud USD quote converted to
 * FLUX. A quote of 0 is a free update, which the network pays itself, so the
 * message is submitted and nothing is paid. A quote below the chain's floor is
 * refused before anything is signed, since a payment below it buys nothing.
 * Under UNIFIED
 * (v9) the price is fixed by the
 * message's signed time: the node quotes it for that time and exactly that is
 * paid, mined before the quote's `payBy`.
 *
 * `check` stamps nothing and holds no message: it checks the spec, has a node
 * verify it and prices a message signed at that moment. `plan` is a check
 * with the payer's balance beside it. `execute` stamps the message's time,
 * builds and seals it, prices it at that time, and signs, submits and pays it,
 * so a plan can be kept for any time before it is run.
 */

import {
  AppEvent,
  DEFAULT_LIFETIME_SECONDS,
  PricingModel,
  TRANSPORT_ATTESTATION_MAX_AGE_MS,
  APP_EVENT_TYPE,
  VIEW_MECHANISM,
  ValidationPurpose,
  appEventFor,
  appPaymentAddress,
  verifyTransportPubkeyAttestation,
  type AppEventLegacy,
  type AppSpec,
  type AppSpecClass,
  type Chain,
} from '@runonflux/flux-spec';
import {
  RegisteredSpec,
  computeMessageHash,
  computeMessageHashV2,
  deserializeSpec,
  versionClassFor,
} from '@runonflux/flux-spec-backend';
import { HpkeTransportProvider, RsaWrapProvider } from '@runonflux/flux-spec-crypto';
import type { FluxAppsSettings } from './settings.js';
import type { OwnerSigner, PaymentSigner } from './signer.js';
import type { SpecDocument } from '@runonflux/flux-spec';
import type { PublishedSpec } from './document.js';
import { Explorer, draftPayment, selectSpendable, toFlux, SATOSHIS } from './chain.js';
import { FluxClient, findHealthyNodes, instanceEndpoint, type HealthyNode } from './fluxapi.js';
import { currentSession } from './session.js';
import { agreedAppPublicKey, fetchPrivateSpec, fetchSpecView } from './enterprise.js';
import {
  consensusMinimumFlux,
  quoteFromNetwork,
  type DeploymentInformation,
  type Quote,
} from './pricing.js';

const TEMP_MESSAGE_TTL_MS = 3600 * 1000;
/** What the payment transaction's own miner fee may take, on top of the price. */
const FEE_ALLOWANCE_SAT = 100000;
/**
 * The time a UNIFIED payment is left to be mined in before its quote's
 * `payBy`: forty 30-second blocks. A payment broadcast with less is refused,
 * since one mined after `payBy` buys nothing and is not refunded.
 */
const PAYMENT_MARGIN_MS = 40 * 30 * 1000;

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

export function api(settings: FluxAppsSettings): FluxClient {
  return new FluxClient(settings.apiUrl, settings.requestTimeoutMs);
}

export function explorer(settings: FluxAppsSettings): Explorer {
  return new Explorer(settings.explorerUrls);
}

/** The spec class for a document's own version. */
function versionClass(version: number): AppSpecClass {
  const VersionClass = versionClassFor(version);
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
 * The instance to send an owner-authenticated call to: the first running one,
 * or the one the caller names, which must be in the app's own location list,
 * so the owner's session goes to no host the caller merely names. A bare IP
 * matches an instance on any port.
 */
export function pickInstance(
  name: string,
  locations: Array<Pick<Location, 'ip'>>,
  nodeIp?: string,
): string {
  const wanted = nodeIp?.trim();
  if (!wanted) {
    const first = locations[0]?.ip;
    if (!first) throw new Error(`${name} has no running instance.`);
    return first;
  }
  const wantedEndpoint = instanceEndpoint(wanted);
  const hostOnly = !wanted.includes(':');
  const found = locations.find((location) => {
    let endpoint: string;
    try {
      endpoint = instanceEndpoint(location.ip);
    } catch {
      return false;
    }
    return (
      endpoint === wantedEndpoint ||
      (hostOnly && endpoint.startsWith(`${wantedEndpoint.replace(/:\d+$/, '')}:`))
    );
  });
  if (!found) {
    const running = locations.map((location) => location.ip).join(', ');
    throw new Error(
      `${wanted} is not running ${name}. Pass the address of one of its instances${running ? `: ${running}` : ''}.`,
    );
  }
  return found.ip;
}

/**
 * Where to send a registration: the load balancer at `apiUrl`, then healthy
 * nodes probed from the deterministic list. A private spec skips the balancer,
 * since only ArcaneOS nodes can open one. A pinned `nodeUrl` is used alone.
 */
export async function selectNodes(
  settings: FluxAppsSettings,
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
  (node: FluxClient, owner: OwnerSigner, published: PublishedSpec, chain: Chain) => Promise<AppSpec>
> = {
  [VIEW_MECHANISM.RSA_WRAP]: async (node, owner, published, chain) =>
    fetchPrivateSpec(node, await currentSession(owner), published, chain),
  [VIEW_MECHANISM.HPKE_VIEW]: async (node, owner, published, chain) => {
    const view = await fetchSpecView(node, await currentSession(owner), owner, published.name);
    const spec = deserializeSpec(view, { chain });
    if (spec.sealed)
      throw new Error(`The node answered ${published.name} still sealed, not as a view.`);
    return spec;
  },
};

/**
 * A published specification as its owner reads it. A cleartext one is read as
 * published. A sealed one is opened by an ArcaneOS node and handed back over
 * the channel its sealed form names (`viewMechanism`); only the app's owner can
 * ask. A private v8 app comes back as its OpenedSpec, still private.
 */
export async function openPublishedSpec(
  settings: FluxAppsSettings,
  owner: OwnerSigner,
  published: PublishedSpec,
  log: (m: string) => void = () => {},
): Promise<AppSpec> {
  const { spec } = RegisteredSpec.deserialize(published, { chain: settings.chain });
  if (!spec.sealed) return spec;
  const mechanism = spec.viewMechanism;
  const view = mechanism == null ? undefined : VIEWERS[mechanism];
  if (!view) {
    throw new Error(
      `${published.name} is sealed for viewing by ${String(mechanism)}, which flux-apps-sdk cannot open.`,
    );
  }

  // The owner's session goes only to nodes already running the app, which hold
  // its opened spec anyway, or to a pinned node.
  const nodes = settings.nodeUrl
    ? [new FluxClient(settings.nodeUrl, settings.requestTimeoutMs)]
    : (await appLocations(api(settings), published.name)).slice(0, 3).flatMap((location) => {
        try {
          return [new FluxClient(instanceEndpoint(location.ip), settings.requestTimeoutMs)];
        } catch {
          return [];
        }
      });
  if (!nodes.length) {
    throw new Error(
      `${published.name} has no running instance to open it; its spec can be read once one runs.`,
    );
  }
  let lastError: unknown;
  for (const node of nodes) {
    try {
      return await view(node, owner, published, settings.chain);
    } catch (error) {
      lastError = error;
      if (!isNodeSideFailure(error)) throw error;
      log(
        `${node.baseUrl} could not open ${published.name} (${(error as Error).message}), trying another node`,
      );
    }
  }
  throw new Error(
    `No node could open ${published.name}: ${lastError instanceof Error ? lastError.message : String(lastError)}. Try again in a minute.`,
  );
}

/** A spec checked against the network: verified by a node and priced, as `check` answers it. */
export interface Check {
  action: 'register' | 'update';
  /** The cleartext specification document. */
  cleartext: SpecDocument;
  /** The spec flux-spec validated: a cleartext spec, or the OpenedSpec of a private one. */
  spec: AppSpec;
  /** Whether the message buys a new term: always on a registration, on an update when asked. */
  extend: boolean;
  previous: PublishedSpec | null;
  /** The price of a message signed when the plan was made. */
  quote: Quote;
  /** CHAIN_FLOOR only: the least consensus accepts for a paid message, at the plan's height. */
  consensusMinimumFlux: number | null;
  /** A free update: the network pays it, and `execute` submits it without paying. */
  free: boolean;
  deployment: DeploymentInformation;
  height: number;
  /** What the payment needs: the price and the payment transaction's own fee allowance. */
  requiredFlux: number;
  warnings: string[];
  /** The node that verified the spec, and that the message is submitted to. */
  node: FluxClient;
  /** A private v8 spec only: the node key the ArcaneOS nodes agreed it is sealed to. */
  sealKey?: string;
}

/** A check with what its payer holds. */
export interface Plan extends Check {
  payer: string;
  balanceFlux: number;
  funded: boolean;
}

/**
 * The owner a check is made for: the signer, or a Flux ID alone.
 */
export type CheckOwner = OwnerSigner | string;

const fluxIdOf = (owner: CheckOwner): string => (typeof owner === 'string' ? owner : owner.fluxId);

/**
 * The seal a private spec's message takes on `node`, by its view mechanism: the
 * node key the ArcaneOS nodes agreed the app is sealed to (`sealKey`) under the
 * enterprise key; a fresh transport provider and the network's attested
 * transport key under the HPKE view. Undefined for a cleartext spec.
 */
async function sealOn(
  node: FluxClient,
  spec: AppSpec,
  chain: Chain,
  sealKey: string | undefined,
): Promise<Parameters<typeof appEventFor>[0]['seal']> {
  if (!spec.isEncrypted) return undefined;
  if (spec.viewMechanism === VIEW_MECHANISM.RSA_WRAP) {
    if (sealKey === undefined) throw new Error(`No agreed sealing key for ${spec.name}.`);
    return { provider: await RsaWrapProvider.fromPublicKey(sealKey) };
  }
  if (spec.viewMechanism === VIEW_MECHANISM.HPKE_VIEW) {
    const offered = await node.get<{ publicKey: string; timestamp: number; attestation: string }>(
      `/apps/transportpubkey/${encodeURIComponent(spec.name)}?fluxid=${encodeURIComponent(spec.owner)}`,
      { timeoutMs: 60000 },
    );
    const recipient = await verifyTransportPubkeyAttestation({
      appName: spec.name,
      fluxID: spec.owner,
      publicKey: new Uint8Array(Buffer.from(offered.publicKey, 'base64')),
      timestamp: offered.timestamp,
      attestation: new Uint8Array(Buffer.from(offered.attestation, 'base64')),
      chain,
      maxAgeMs: TRANSPORT_ATTESTATION_MAX_AGE_MS,
    });
    if (!recipient) {
      throw new Error(
        `${node.baseUrl} offered a transport key for ${spec.name} the network did not attest; nothing was sent.`,
      );
    }
    return { provider: await HpkeTransportProvider.create(), recipient };
  }
  throw new Error(
    `${spec.name} is a private spec viewed by ${String(spec.viewMechanism)}, which flux-apps-sdk cannot seal.`,
  );
}

/** An unsigned app message of either envelope version. */
type AppMessage = AppEvent | AppEventLegacy;

/** The document a node prices for a v1-v8 message: the spec in the form its signature covers. */
function legacyDocument(message: AppMessage): SpecDocument {
  if (message instanceof AppEvent) throw new Error('A v1-v8 price is asked of a v1-v8 message.');
  return message.verifyRequest();
}

/**
 * The hash a node gives `message` signed with `signature`. The payment carries
 * this hash, so it pays for the message that was signed whatever a node answers.
 */
export function messageHashOf(message: AppMessage, signature: string): string {
  if (message instanceof AppEvent) {
    const sent = message.submission(signature);
    return computeMessageHashV2(
      sent.type,
      sent.version,
      sent.contentHash,
      sent.timestamp,
      sent.extend,
      signature,
    );
  }
  const sent = message.submission(signature);
  return computeMessageHash(
    sent.type,
    sent.version,
    sent.appSpecification,
    sent.timestamp,
    signature,
  );
}

/**
 * The message for `fields`'s spec signed at `timestamp`, sealed on `node` when
 * the spec is private: a registration, or an update of the published app,
 * built at `height`, that keeps its term unless it extends it.
 */
async function messageAt(
  settings: FluxAppsSettings,
  node: FluxClient,
  fields: {
    spec: AppSpec;
    extend: boolean;
    previous: PublishedSpec | null;
    height: number;
    sealKey?: string | undefined;
  },
  timestamp: number,
): Promise<AppMessage> {
  const seal = await sealOn(node, fields.spec, settings.chain, fields.sealKey);
  const sealed = seal ? { seal } : {};
  if (!fields.previous) {
    return appEventFor({ type: APP_EVENT_TYPE.REGISTER, spec: fields.spec, timestamp, ...sealed });
  }
  return appEventFor({
    type: APP_EVENT_TYPE.UPDATE,
    spec: fields.spec,
    timestamp,
    extend: fields.extend,
    updating: RegisteredSpec.deserialize(fields.previous, { chain: settings.chain }),
    height: fields.height,
    ...sealed,
  });
}

/** Has `node` check `message` as its submission will. */
async function verifyOn(node: FluxClient, spec: AppSpec, message: AppMessage): Promise<void> {
  if (spec.pricingModel === PricingModel.UNIFIED) {
    await node.postV2('/apps/verifications', message.verifyRequest(), { timeoutMs: 120000 });
    return;
  }
  await node.post(
    message.type === APP_EVENT_TYPE.UPDATE
      ? '/apps/verifyappupdatespecifications'
      : '/apps/verifyappregistrationspecifications',
    message.verifyRequest(),
    { timeoutMs: 120000 },
  );
}

/** A UNIFIED message's price, as `node` quotes it for the message's signed time. */
interface UnifiedPrice {
  sats: bigint;
  usd: number | null;
  /** The latest block time, in ms, its payment can be mined at. */
  payBy: number;
}

async function unifiedPrice(node: FluxClient, message: AppMessage): Promise<UnifiedPrice> {
  const quoted = await node.postV2<{ fee: string; usd: number | null; payBy: number }>(
    '/apps/quotes',
    message.verifyRequest(),
    { timeoutMs: 60000 },
  );
  return { sats: BigInt(quoted.fee), usd: quoted.usd, payBy: quoted.payBy };
}

/** A UNIFIED price as a Quote, over the term `spec` buys at `height`. */
function unifiedQuote(price: UnifiedPrice, spec: AppSpec, height: number): Quote {
  const flux = toFlux(Number(price.sats));
  const months = Math.round((spec.termSeconds({ height }) / DEFAULT_LIFETIME_SECONDS) * 100) / 100;
  return {
    usd: price.usd,
    flux,
    fluxDiscountPercent: 0,
    expireBlocks: null,
    months,
    usdPerMonth:
      price.usd === null || months <= 0 ? price.usd : Math.round((price.usd / months) * 100) / 100,
    fluxUsdRate: price.usd === null || flux <= 0 ? null : Number((price.usd / flux).toFixed(4)),
    source: 'flux-cloud',
  };
}

/**
 * A spec checked against the network, without signing, spending or
 * broadcasting anything: verified by a node as its submission would be, and
 * priced. `input` is the complete cleartext specification, owned by `owner`;
 * flux-spec judges it at the chain's current height and throws its
 * ValidationError when it is refused. With `private` it is validated as a
 * private spec and every message for it is sealed for the network. `extend`
 * has an update buy a new term. `transferTo` makes the update hand the app to
 * that Flux ID: the spec names it as owner, and `owner`, the owner on record,
 * signs.
 */
export async function check(
  settings: FluxAppsSettings,
  owner: CheckOwner,
  input: SpecDocument,
  options: {
    private?: boolean | undefined;
    extend?: boolean | undefined;
    transferTo?: string | undefined;
    log?: (m: string) => void;
  } = {},
): Promise<Check> {
  const { log = () => {}, transferTo } = options;
  const isPrivate = options.private === true;
  const lb = api(settings);
  const signer = fluxIdOf(owner);

  const document: SpecDocument = { ...input, owner: transferTo ?? signer };
  const { blocks: height } = await lb.get<{ blocks: number }>('/daemon/getinfo', {
    timeoutMs: 20000,
  });
  const context = { purpose: ValidationPurpose.REGISTRATION, chain: settings.chain, height };
  const VersionClass = versionClass(document.version);
  const spec = isPrivate
    ? VersionClass.fromPrivateSubmission(document, context)
    : VersionClass.fromSubmission(document, context);

  const [previous, nodeSources] = await Promise.all([
    publishedSpec(lb, document.name),
    selectNodes(settings, { arcane: isPrivate, log }),
  ]);
  const action = previous ? 'update' : 'register';
  if (transferTo !== undefined) {
    if (!previous)
      throw new Error(`${document.name} is not registered, so it cannot be transferred.`);
    if (previous.owner !== signer) {
      throw new Error(
        `${document.name} is owned by ${previous.owner}; only that Flux ID can transfer it.`,
      );
    }
    if (transferTo === signer) throw new Error(`${document.name} is already owned by ${signer}.`);
  } else if (previous && previous.owner !== document.owner) {
    throw new Error(
      `${document.name} is already registered on the network by ${previous.owner}. Pick another name.`,
    );
  }
  const extend = action === 'register' || options.extend === true;

  const plannedAt = Date.now();
  let node: FluxClient | undefined;
  let message: AppMessage | undefined;
  let sealKey: string | undefined;
  let lastError: unknown;
  for (const source of nodeSources) {
    if (node) break;
    const attempts = await source();
    if (spec.isEncrypted && spec.viewMechanism === VIEW_MECHANISM.RSA_WRAP && !sealKey) {
      // A pinned node is trusted alone.
      sealKey = await agreedAppPublicKey(attempts, spec.owner, spec.name, {
        minimum: settings.nodeUrl ? 1 : 2,
      });
    }
    for (const attempt of attempts) {
      try {
        const candidate = await messageAt(
          settings,
          attempt,
          { spec, extend, previous, height, sealKey },
          plannedAt,
        );
        await verifyOn(attempt, spec, candidate);
        message = candidate;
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
  if (!node || !message) {
    throw new Error(
      `No node could verify the specification: ${lastError instanceof Error ? lastError.message : String(lastError)}. Try again in a minute.`,
    );
  }
  if (isPrivate) log('private specification sealed for the network');
  log(`node ${node.baseUrl} validated the specification (${action})`);

  const unified = spec.pricingModel === PricingModel.UNIFIED;
  const [quote, deployment] = await Promise.all([
    unified
      ? unifiedPrice(node, message).then((price) => unifiedQuote(price, spec, height))
      : quoteFromNetwork(lb, legacyDocument(message), {
          chain: settings.chain,
          height,
        }),
    lb.get<DeploymentInformation>('/apps/deploymentinformation', { timeoutMs: 30000 }),
  ]);

  assertPaymentAddress(deployment, settings.chain, height);
  const warnings: string[] = [];
  let minimum: number | null = null;
  if (!unified) {
    minimum = consensusMinimumFlux(legacyDocument(message), {
      chain: settings.chain,
      chainRates: deployment.price,
      height,
    });
    if (quote.flux > 0 && quote.flux < minimum) {
      warnings.push(
        `The network quoted ${quote.flux} FLUX but consensus needs at least ${minimum} FLUX; deploying would be refused.`,
      );
    }
  }
  const free = !unified && quote.flux === 0;
  const requiredSat = free ? 0 : Math.round(quote.flux * SATOSHIS) + FEE_ALLOWANCE_SAT;

  return {
    action,
    cleartext: document,
    spec,
    extend,
    previous,
    quote,
    consensusMinimumFlux: minimum,
    free,
    deployment,
    height,
    requiredFlux: toFlux(requiredSat),
    warnings,
    node,
    ...(sealKey === undefined ? {} : { sealKey }),
  };
}

/**
 * Everything needed to decide whether a deployment can proceed: the check of
 * `input` for the owner signer's Flux ID, and whether the payer can pay it.
 */
export async function plan(
  settings: FluxAppsSettings,
  signers: Signers,
  input: SpecDocument,
  options: {
    private?: boolean | undefined;
    extend?: boolean | undefined;
    transferTo?: string | undefined;
    log?: (m: string) => void;
  } = {},
): Promise<Plan> {
  const [checked, balance] = await Promise.all([
    check(settings, signers.owner, input, options),
    explorer(settings).balance(signers.payer.address),
  ]);
  return {
    ...checked,
    payer: signers.payer.address,
    balanceFlux: toFlux(balance.spendable),
    funded: balance.spendable >= Math.round(checked.requiredFlux * SATOSHIS),
  };
}

export interface DeployResult {
  action: 'register' | 'update';
  name: string;
  messageHash: string;
  messageExpiresAt: string;
  /** The payment; null for a free update, which the network pays. */
  txid: string | null;
  paidFlux: number;
  /** What a customer paying in dollars is charged; null with no oracle rate. */
  paidUsd: number | null;
  /** The payment transaction's miner fee. */
  feeFlux: number;
  deploymentAddress: string;
}

/**
 * Stamp the message's time, build and seal it, price it at that time, then
 * sign, submit and pay it. Spends FLUX; a free update is submitted and not
 * paid. Refuses, before anything is signed, a price that with the transaction
 * fee allowance comes to more than `maxFlux`, the figure a plan reports as
 * `requiredFlux`, and a v1-v8 price below the chain's floor.
 */
export async function execute(
  settings: FluxAppsSettings,
  signers: Signers,
  prepared: Plan,
  log: (m: string) => void = () => {},
  options: { maxFlux?: number | null | undefined } = {},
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

  const { node, spec } = prepared;
  const unified = spec.pricingModel === PricingModel.UNIFIED;
  const lb = api(settings);
  // The height the message keeps its term from: read last, so the network
  // finds the app's end where the message put it.
  const { blocks: height } = await lb.get<{ blocks: number }>('/daemon/getinfo', {
    timeoutMs: 20000,
  });
  const timestamp = Date.now();
  const message = await messageAt(settings, node, { ...prepared, height }, timestamp);

  let amountSat: number;
  let paidUsd: number | null;
  let payBy: number | null = null;
  if (unified) {
    const price = await unifiedPrice(node, message);
    amountSat = Number(price.sats);
    paidUsd = price.usd;
    payBy = price.payBy;
  } else {
    // Re-check against a fresh price table and height right before spending:
    // consensus enforces the interval in force where the payment CONFIRMS.
    const [freshDeployment, info] = await Promise.all([
      lb.get<DeploymentInformation>('/apps/deploymentinformation', { timeoutMs: 30000 }),
      lb.get<{ blocks: number }>('/daemon/getinfo', { timeoutMs: 20000 }),
    ]);
    const minimum = consensusMinimumFlux(legacyDocument(message), {
      chain: settings.chain,
      chainRates: freshDeployment.price,
      height: info.blocks + 5,
    });
    amountSat = Math.round(prepared.quote.flux * SATOSHIS);
    if (amountSat > 0 && prepared.quote.flux < minimum) {
      throw new Error(
        `The network quoted ${prepared.quote.flux} FLUX, below the ${minimum} FLUX consensus accepts; nothing was signed or paid.`,
      );
    }
    paidUsd = prepared.quote.usd;
  }
  const free = !unified && amountSat === 0;
  const payFlux = toFlux(amountSat);
  const requiredFlux = free ? 0 : toFlux(amountSat + FEE_ALLOWANCE_SAT);
  if (options.maxFlux !== null && options.maxFlux !== undefined && requiredFlux > options.maxFlux) {
    throw new Error(
      `Deploying costs about ${requiredFlux} FLUX with the fee, more than the ${options.maxFlux} FLUX allowed; nothing was signed or paid.`,
    );
  }

  const signature = await signers.owner.signMessage(message.signaturePayload);
  const session = await currentSession(signers.owner);
  const submission = message.submission(signature);
  const hash = messageHashOf(message, signature);
  const answered = unified
    ? (
        await node.postV2<{ hash: string }>('/apps/submissions', submission, {
          session,
          timeoutMs: 180000,
        })
      ).hash
    : await node.post<string>(
        prepared.action === 'update' ? '/apps/appupdate' : '/apps/appregister',
        submission,
        { session, timeoutMs: 180000 },
      );
  if (answered !== hash) {
    throw new Error(
      `${node.baseUrl} answered with message hash ${JSON.stringify(answered)}, but the signed message hashes to ${hash}; nothing was paid.`,
    );
  }
  log(`message broadcast, hash ${hash}`);
  if (free) {
    log('a free update: the network pays it');
    return {
      action: prepared.action,
      name: spec.name,
      messageHash: hash,
      messageExpiresAt: new Date(timestamp + TEMP_MESSAGE_TTL_MS).toISOString(),
      txid: null,
      paidFlux: 0,
      paidUsd: prepared.quote.usd,
      feeFlux: 0,
      deploymentAddress: appPaymentAddress(settings.chain, prepared.height),
    };
  }

  if (payBy !== null && Date.now() + PAYMENT_MARGIN_MS > payBy) {
    throw new Error(
      `The payment for ${hash} must be mined by ${new Date(payBy).toISOString()}, too soon to broadcast it; nothing was paid.`,
    );
  }
  const info = await lb.get<{ blocks: number }>('/daemon/getinfo', { timeoutMs: 20000 });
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
    name: spec.name,
    messageHash: hash,
    messageExpiresAt: new Date(timestamp + TEMP_MESSAGE_TTL_MS).toISOString(),
    txid,
    paidFlux: payFlux,
    paidUsd,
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
  settings: FluxAppsSettings,
  name: string,
  options: {
    txid?: string | null | undefined;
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
