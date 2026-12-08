/**
 * Where this package reaches the network, and which chain's rules it applies.
 * A front end builds these from its own inputs; this package reads no
 * environment.
 */

import type { Chain } from '@runonflux/flux-spec';

export interface FluxAppsSettings {
  /** The chain whose rules specs are judged, priced and paid by. */
  chain: Chain;
  /** Load-balanced FluxOS API, fine for reads and price quotes. */
  apiUrl: string;
  /** A specific FluxOS node to use for sessions and registrations, if pinned. */
  nodeUrl?: string | undefined;
  /** Insight explorers, tried in order, for coins and broadcasting. */
  explorerUrls: readonly string[];
  requestTimeoutMs: number;
}

/** Mainnet's public endpoints. */
export const MAINNET_ENDPOINTS = Object.freeze({
  apiUrl: 'https://api.runonflux.io',
  explorerUrls: Object.freeze([
    'https://explorer.runonflux.io',
    'https://flux-explorer.sspwallet.io',
  ]),
  requestTimeoutMs: 60000,
});

/**
 * Mainnet's price services, for `fetchUsdRates` (stats) and `fetchFluxUsdRate`
 * (rates). A deployment prices through its FluxOS node and needs neither.
 */
export const MAINNET_PRICE_SOURCES = Object.freeze({
  statsUrl: 'https://stats.runonflux.io',
  ratesUrl: 'https://viprates.runonflux.io',
});
