/**
 * Pricing.
 *
 * Flux Cloud has two price tables and this server deliberately quotes only one:
 *
 *   USD table   what Flux Cloud (home.runonflux.io) charges. Per-resource USD
 *               rates, a $0.99 minimum, hardware and term discounts, converted
 *               to FLUX at market rate with a 5% discount for paying in FLUX.
 *               Served by every node at POST /apps/calculatefiatandfluxprice.
 *               THIS IS THE PRICE.
 *
 *   chain table what consensus enforces as the bare minimum for a message to
 *               be accepted (messageVerifier.js). It has no USD floor and is
 *               several times lower. It is used here only as a safety guard
 *               before broadcasting a payment, never shown as a quote.
 */

import {
  DEFAULT_LIFETIME_SECONDS,
  type AppSpec as DomainSpec,
  type Chain,
} from '@runonflux/flux-spec';
import { deserializeSpec } from '@runonflux/flux-spec-backend';
import { LegacyPricingEngine, PricingEngine } from '@runonflux/flux-spec-policy';
import type { FluxClient } from './fluxapi.js';
import type { SpecDocument } from './document.js';

export interface UsdRates {
  cpu: number;
  ram: number;
  hdd: number;
  minPrice: number;
  port: number;
  scope: number;
  staticip: number;
  fluxmultiplier: number;
  multiplier: number;
  minUSDPrice: number;
}

/** Bundled fallback, identical to ZelBack/config/default.js `usdprice` (Sept 2026). */
export const DEFAULT_USD_RATES: UsdRates = {
  cpu: 0.15,
  ram: 0.05,
  hdd: 0.02,
  minPrice: 0.01,
  port: 2,
  scope: 4,
  staticip: 2,
  fluxmultiplier: 0.95,
  multiplier: 1,
  minUSDPrice: 0.99,
};

export interface ChainPriceInterval {
  height: number;
  cpu: number;
  ram: number;
  hdd: number;
  minPrice: number;
  port: number;
  scope: number;
  staticip: number;
}

export interface DeploymentInformation {
  price: ChainPriceInterval[];
  address: string;
  minimumInstances?: number;
  maximumInstances?: number;
  minBlocksAllowance?: number;
  maxBlocksAllowance?: number;
  blocksLasting?: number;
}

export interface Quote {
  /** The price, in US dollars, for the whole term; null for a UNIFIED price with no oracle rate. */
  usd: number | null;
  /** FLUX to send for the whole term, at market rate, with the pay-in-FLUX discount applied. */
  flux: number;
  /** Discount in percent for paying with FLUX rather than card. */
  fluxDiscountPercent: number | string;
  /** Term length in blocks (a v1-v8 `expire`; null for a spec that states its term in time) and in network months. */
  expireBlocks: number | null;
  months: number;
  usdPerMonth: number | null;
  /** FLUX/USD market rate implied by the quote. */
  fluxUsdRate: number | null;
  /** `flux-cloud`: a node quoted it; `prices-in-force`: priced here from the prices a node serves. */
  source: 'flux-cloud' | 'prices-in-force';
}

/** The term a v1-v8 spec states in blocks, or null. */
function termBlocks(spec: SpecDocument): number | null {
  return typeof spec.expire === 'number' ? spec.expire : null;
}

/** Live USD quote from the network, for a registration or an update of an existing app. */
export async function quoteFromNetwork(
  api: FluxClient,
  spec: SpecDocument,
  context: Pick<PricingContext, 'chain' | 'height'>,
): Promise<Quote> {
  const price = await api.post<{ usd: number; flux: number; fluxDiscount: number | string }>(
    '/apps/calculatefiatandfluxprice',
    spec,
    { timeoutMs: 60000 },
  );
  const months = monthsOf(spec, context);
  const usd = Number(price.usd);
  const flux = Number(price.flux);
  const discount = typeof price.fluxDiscount === 'number' ? price.fluxDiscount : 0;
  const rate = flux > 0 && usd > 0 ? (usd / flux) * (1 - discount / 100) : null;
  return {
    usd,
    flux,
    fluxDiscountPercent: price.fluxDiscount,
    expireBlocks: termBlocks(spec),
    months: round2(months),
    usdPerMonth: months > 0 ? round2(usd / months) : usd,
    fluxUsdRate: rate === null ? null : Number(rate.toFixed(4)),
    source: 'flux-cloud',
  };
}

export async function fetchUsdRates(statsUrl: string): Promise<UsdRates> {
  try {
    const response = await fetch(`${statsUrl}/apps/getappspecsusdprice`, {
      signal: AbortSignal.timeout(10000),
    });
    const payload = (await response.json()) as { status: string; data: UsdRates };
    if (payload.status === 'success' && payload.data && payload.data.cpu) return payload.data;
  } catch {
    // fall through to the bundled table
  }
  return DEFAULT_USD_RATES;
}

/** FLUX price in USD, the way FluxOS derives it: BTC/USD from the rates service times FLUX/BTC. */
export async function fetchFluxUsdRate(ratesUrl: string): Promise<number> {
  const response = await fetch(`${ratesUrl}/rates`, { signal: AbortSignal.timeout(10000) });
  const payload = (await response.json()) as [
    Array<{ code: string; rate: number }>,
    Record<string, number>,
  ];
  const usd = payload[0]?.find((rate) => rate.code === 'USD');
  const fluxInBtc = payload[1]?.FLUX;
  if (!usd || fluxInBtc === undefined) throw new Error('Rates service returned no FLUX/USD rate');
  return usd.rate * fluxInBtc;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

/**
 * What a v1-v8 price is judged against: the chain's rate cards and the
 * height they are read at (`/apps/deploymentinformation`, `/daemon/getblockcount`).
 */
export interface PricingContext {
  chain: Chain;
  chainRates: ChainPriceInterval[];
  height: number;
}

/** The chain's rate cards and current height, fetched through the load-balanced API. */
export async function pricingContext(api: FluxClient, chain: Chain): Promise<PricingContext> {
  const [deployment, info] = await Promise.all([
    api.get<DeploymentInformation>('/apps/deploymentinformation', { timeoutMs: 30000 }),
    api.get<{ blocks: number }>('/daemon/getinfo', { timeoutMs: 20000 }),
  ]);
  return { chain, chainRates: deployment.price, height: info.blocks };
}

/** The domain spec flux-spec prices, read permissively so an invalid spec can still be quoted. */
function priced(spec: SpecDocument, chain: Chain): DomainSpec {
  return deserializeSpec(spec, { chain });
}

function engine(
  context: PricingContext,
  rates: UsdRates,
  fluxUsdRate?: number,
): LegacyPricingEngine {
  return new LegacyPricingEngine({ chainRates: context.chainRates, usdRates: rates, fluxUsdRate });
}

/** Network months in the term a spec buys when registered at the context's height. */
export function monthsOf(
  spec: SpecDocument,
  context: Pick<PricingContext, 'chain' | 'height'>,
): number {
  return (
    priced(spec, context.chain).termSeconds({ height: context.height }) / DEFAULT_LIFETIME_SECONDS
  );
}

// ---------------------------------------------------------------------------
// v9: the prices in force, served by a node and priced here.
// ---------------------------------------------------------------------------

/** The prices in force for a v9 message signed at a time, as a node serves them (`GET /v2/apps/prices`). */
export interface PricesInForce {
  /** The moment priced: the signed time in seconds and the next block's height. */
  pricedAt: { time: number; height: number };
  /** The price message's values in force: commodity rates and feature fees, in microdollars. */
  prices: Record<string, number>;
  /** FLUX/USD × 10000; null with no oracle rate in force. */
  fluxUsdPriceE4: number | null;
  /** The price-modifier values in force. */
  modifiers: Record<string, number>;
}

/** The prices in force for a v9 message signed at `timestamp` (ms; now when absent). */
export async function pricesInForce(node: FluxClient, timestamp?: number): Promise<PricesInForce> {
  return node.getV2<PricesInForce>(
    `/apps/prices${timestamp === undefined ? '' : `?timestamp=${timestamp}`}`,
    { timeoutMs: 30000 },
  );
}

/**
 * A v9 spec's registration price, priced here with flux-spec-policy's engine on
 * the prices a node served: the figure the node's quote gives a registration
 * signed at the same time. An update's credit for its unused term is the node's
 * to work out, so an update is quoted by the node.
 */
export async function quoteInForce(inForce: PricesInForce, spec: DomainSpec): Promise<Quote> {
  const engine = PricingEngine.from(inForce);
  const { height } = inForce.pricedAt;
  const duration = spec.termSeconds({ height });
  const breakdown = await engine.price(spec, { height, duration, isEncrypted: spec.isEncrypted });
  const usd = engine.fiatPriceOf(breakdown.total);
  const months = duration / DEFAULT_LIFETIME_SECONDS;
  return {
    usd,
    flux: breakdown.total / 1e8,
    fluxDiscountPercent: 0,
    expireBlocks: null,
    months: round2(months),
    usdPerMonth: usd === null || months <= 0 ? usd : round2(usd / months),
    fluxUsdRate: inForce.fluxUsdPriceE4 === null ? null : inForce.fluxUsdPriceE4 / 10000,
    source: 'prices-in-force',
  };
}

// ---------------------------------------------------------------------------
// Consensus floor. Guard only; never quoted.
// ---------------------------------------------------------------------------

/**
 * The minimum FLUX consensus accepts for registering this spec at the
 * context's height. An update is credited the unused part of the previous term,
 * so its true minimum is lower; using the registration fee errs on the safe side.
 */
export function consensusMinimumFlux(spec: SpecDocument, context: PricingContext): number {
  const fee = engine(context, DEFAULT_USD_RATES).registrationFee(
    priced(spec, context.chain),
    context.height,
  );
  return Number(fee) / 1e8;
}
