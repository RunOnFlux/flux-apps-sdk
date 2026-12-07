import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FluxAppSpecV9, ValidationPurpose } from '@runonflux/flux-spec';
import { PricingEngine } from '@runonflux/flux-spec-policy';
import { FluxClient } from '../src/fluxapi.js';
import {
  consensusMinimumFlux,
  monthsOf,
  pricesInForce,
  quoteInForce,
  type PricesInForce,
  type PricingContext,
} from '../src/pricing.js';

import { MAINNET, MONTH_BLOCKS, OWNER, v8App } from './fixtures.js';

const START = { chain: MAINNET, height: 2900000 };
const app = (cpu: number, ram: number, hdd: number, instances = 3, months = 1) =>
  v8App({ cpu, ram, hdd, instances, months });

const context: PricingContext = {
  chain: MAINNET,
  chainRates: [
    {
      height: -1,
      cpu: 0.03,
      ram: 0.01,
      hdd: 0.004,
      minPrice: 0.01,
      port: 0.4,
      scope: 0.8,
      staticip: 0.4,
    },
  ],
  height: START.height,
};

test("the consensus floor is the chain table's price for the term", () => {
  const spec = app(4, 8000, 100);
  // cpu 1.2 + ram 0.8 + hdd 0.4 = 2.4 / 3 = 0.8 per instance, x3 = 2.4 FLUX/month
  assert.equal(consensusMinimumFlux(spec, context), 2.4);
  assert.equal(consensusMinimumFlux({ ...spec, expire: 1 }, context), 0.01);
  assert.equal(spec.expire, MONTH_BLOCKS);
});

test("a v1-v8 spec's months are the term it buys", () => {
  assert.equal(monthsOf(app(1, 1000, 10, 3, 3), context), 3);
  assert.equal(monthsOf(app(1, 1000, 10), context), 1);
});

// Prices as a node serves them at GET /v2/apps/prices, with a FLUX/USD rate of $0.0653.
const IN_FORCE: PricesInForce = {
  pricedAt: { time: 1_800_000_000, height: 2_000_000 },
  prices: {
    cpuRate: 142857,
    memoryRate: 47619,
    storageRate: 19048,
    stdPortRate: 0,
    premPortRate: 1904762,
    staticIpRate: 1904762,
    minPrice: 942857,
    minPriceFluxSats: 1000000,
    standardPeriodSeconds: 2640000,
  },
  fluxUsdPriceE4: 653,
  modifiers: {
    fiatMarkupBp: 500,
    durationBucket1MinSeconds: 7776000,
    durationBucket1DiscountBp: 300,
    durationBucket2MinSeconds: 15552000,
    durationBucket2DiscountBp: 600,
    durationBucket3MinSeconds: 31536000,
    durationBucket3DiscountBp: 1200,
    instanceTier1Breakpoint: 10,
    instanceTier1SurchargeBp: 500,
    instanceTier2Breakpoint: 25,
    instanceTier2SurchargeBp: 1000,
    instanceTier3Breakpoint: 50,
    instanceTier3SurchargeBp: 1500,
  },
};

const v9App = (instances: number, ttl: number) =>
  FluxAppSpecV9.fromSubmission(
    {
      version: 9,
      name: 'pricedapp',
      description: 'a priced app',
      owner: OWNER,
      instances,
      ttl,
      contacts: { email: ['owner@example.com'] },
      components: {
        web: {
          name: 'web',
          image: 'nginx:1.27',
          cpu: 2,
          memory: 4000,
          rootFsGb: 10,
          persistentStorage: { sizeGb: 40, mounts: {} },
          ports: { http: { hostPort: 31000, containerPort: 80 } },
        },
      },
    },
    { purpose: ValidationPurpose.REGISTRATION, chain: MAINNET, height: IN_FORCE.pricedAt.height },
  );

test('the v1-v8 consensus floor refuses a v9 spec', () => {
  assert.throws(
    () => consensusMinimumFlux(v9App(3, 2640000).serialize(), context),
    /a v9 spec is priced by the prices in force/,
  );
});

test('a v9 registration is priced with the engine the served prices build', async () => {
  // Fifty instances for a year: an instance tier and a duration bucket apply.
  const spec = v9App(50, 31536000);
  const quote = await quoteInForce(IN_FORCE, spec);
  const breakdown = await PricingEngine.from(IN_FORCE).price(spec, {
    height: IN_FORCE.pricedAt.height,
    duration: 31536000,
    isEncrypted: false,
  });
  assert.deepEqual(
    breakdown.surcharges.map((e) => e.name),
    ['instance-tier-3'],
  );
  assert.deepEqual(
    breakdown.discounts.map((e) => e.name),
    ['duration-365d'],
  );
  assert.equal(quote.flux, breakdown.total / 1e8);
  assert.equal(quote.usd, PricingEngine.from(IN_FORCE).fiatPriceOf(breakdown.total));
  assert.equal(quote.fluxUsdRate, 0.0653);
  assert.equal(quote.months, 11.95);
  assert.equal(quote.source, 'prices-in-force');
});

test('a v9 quote without a FLUX/USD rate has no dollar figure', async () => {
  const quote = await quoteInForce({ ...IN_FORCE, fluxUsdPriceE4: null }, v9App(3, 2640000));
  assert.equal(quote.usd, null);
  assert.equal(quote.usdPerMonth, null);
  assert.equal(quote.fluxUsdRate, null);
});

test('the prices in force are read from the v2 route, at the timestamp asked', async (t) => {
  const asked: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    asked.push(url);
    return new Response(JSON.stringify({ data: IN_FORCE, meta: {} }), { status: 200 });
  });
  const node = new FluxClient('https://node.example');
  assert.deepEqual(await pricesInForce(node), IN_FORCE);
  await pricesInForce(node, 1_800_000_000_000);
  assert.deepEqual(asked, [
    'https://node.example/v2/apps/prices',
    'https://node.example/v2/apps/prices?timestamp=1800000000000',
  ]);
});

test('a node that has no prices in force refuses by name', async (t) => {
  t.mock.method(
    globalThis,
    'fetch',
    async () =>
      new Response(
        JSON.stringify({
          error: { code: 'UNPROCESSABLE', message: 'not active', reason: 'PricingNotActive' },
        }),
        { status: 422 },
      ),
  );
  await assert.rejects(pricesInForce(new FluxClient('https://node.example')), /PricingNotActive/);
});
