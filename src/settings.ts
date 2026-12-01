/**
 * Where this package reaches the network, and which chain's rules it applies.
 * A front end builds these from its own inputs; this package reads no
 * environment.
 */

import type { Chain } from '@runonflux/flux-spec';

export interface FluxAppsSettings {
  /** The chain whose rules specs are judged and priced by (fluxd's name: main, testnet, labnet). */
  chain: Chain;
  /** Load-balanced FluxOS API, fine for reads and price quotes. */
  apiUrl: string;
  /** A specific FluxOS node to use for sessions and registrations, if pinned. */
  nodeUrl?: string | undefined;
  /** Insight explorers, tried in order, for coins and broadcasting. */
  explorerUrls: readonly string[];
  statsUrl: string;
  ratesUrl: string;
  requestTimeoutMs: number;
}

/** Mainnet's public endpoints. */
export const MAINNET_ENDPOINTS = Object.freeze({
  apiUrl: 'https://api.runonflux.io',
  explorerUrls: Object.freeze([
    'https://explorer.runonflux.io',
    'https://flux-explorer.sspwallet.io',
  ]),
  statsUrl: 'https://stats.runonflux.io',
  ratesUrl: 'https://viprates.runonflux.io',
  requestTimeoutMs: 60000,
});
