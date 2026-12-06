import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { RegisteredSpec } from '@runonflux/flux-spec-backend';
import { consensusMinimumFlux, type PricingContext } from '../src/pricing.js';
import { MAINNET, sealedV8, v8App } from './fixtures.js';

const START = { chain: MAINNET, height: 2900000 };

const cleartextDoc = () =>
  v8App({
    name: 'secretapp',
    image: 'ghcr.io/x/y:1',
    cpu: 0.5,
    ram: 500,
    hdd: 5,
    port: 31873,
    containerPort: 8080,
    environmentParameters: ['API_KEY=s3cr3t-value'],
    contacts: ['ops@example.com'],
  });

function nodeKeys() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { pem: publicKey.export({ type: 'spki', format: 'pem' }).toString(), privateKey };
}

test('a sealed private spec is priced as the network prices it: in the clear, without its resources', async () => {
  const { pem } = nodeKeys();
  const doc = cleartextDoc();
  const sealed = await sealedV8(doc, pem);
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
  assert.equal(
    RegisteredSpec.deserialize({ ...sealed, hash: 'h', height: START.height }, { chain: MAINNET })
      .isEncrypted,
    true,
  );
  assert.ok(consensusMinimumFlux(sealed, context) > 0);
});
