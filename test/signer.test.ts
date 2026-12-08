import { test } from 'node:test';
import assert from 'node:assert/strict';
import utxolib from '@runonflux/utxo-lib';
import { Chain } from '@runonflux/flux-spec';
import { verifyBtcMessage } from '@runonflux/flux-spec-backend';
import {
  generateIdentity,
  identityFromWif,
  ownerSignerFromWif,
  paymentSignerFromWif,
  signMessage,
} from '../src/signer.js';
import { createSession, currentSession } from '../src/session.js';

test('a generated identity derives both a Flux ID and a Flux address from one key', () => {
  const id = generateIdentity();
  assert.match(id.zelid, /^1[1-9A-HJ-NP-Za-km-z]{25,34}$/);
  assert.match(id.fluxAddress, /^t1[1-9A-HJ-NP-Za-km-z]{33}$/);
  assert.equal(identityFromWif(id.wif).zelid, id.zelid);
  assert.equal(identityFromWif(id.wif).fluxAddress, id.fluxAddress);
});

test('signatures verify against the Flux ID as every node checks them', async () => {
  const id = generateIdentity();
  const signature = signMessage('hello flux', id.wif);
  assert.equal(await verifyBtcMessage('hello flux', id.zelid, signature), true);
  assert.equal(await verifyBtcMessage('hello flux!', id.zelid, signature), false);
});

test('an owner signer signs as its Flux ID', async () => {
  const id = generateIdentity();
  const owner = ownerSignerFromWif(id.wif);
  assert.equal(owner.fluxId, id.zelid);
  assert.equal(
    await verifyBtcMessage('hello flux', id.zelid, await owner.signMessage('hello flux')),
    true,
  );
});

test('a self-issued session satisfies the FluxOS phrase rules', async () => {
  const id = generateIdentity();
  const session = await createSession(ownerSignerFromWif(id.wif));
  assert.equal(session.zelid, id.zelid);
  assert.ok(session.loginPhrase.length >= 40 && session.loginPhrase.length <= 70);
  const stamp = Number(session.loginPhrase.slice(0, 13));
  assert.ok(Math.abs(Date.now() - stamp) < 5000);
  assert.equal(await verifyBtcMessage(session.loginPhrase, id.zelid, session.signature), true);
});

test('a signer keeps one session, and another signer gets its own', async () => {
  const owner = ownerSignerFromWif(generateIdentity().wif);
  const other = ownerSignerFromWif(generateIdentity().wif);
  const first = await currentSession(owner);
  assert.equal(await currentSession(owner), first);
  assert.notEqual((await currentSession(other)).zelid, first.zelid);
});

test('an invalid WIF is rejected with a clear error', () => {
  assert.throws(() => identityFromWif('not-a-key'), /Not a valid WIF/);
});

test('a payment signer pays from one key in its chain’s address format', () => {
  const id = generateIdentity();
  const main = paymentSignerFromWif(id.wif, Chain.MAIN);
  const harness = paymentSignerFromWif(id.wif, Chain.named('harness'));
  const labnet = paymentSignerFromWif(id.wif, Chain.named('labnet'));
  assert.equal(main.address, id.fluxAddress);
  assert.equal(harness.address, id.fluxAddress);
  assert.match(labnet.address, /^tm[1-9A-HJ-NP-Za-km-z]{33}$/);
  const keyHash = (address: string) =>
    utxolib.address.fromBase58Check(address).hash.toString('hex');
  assert.equal(keyHash(labnet.address), keyHash(main.address));
});
