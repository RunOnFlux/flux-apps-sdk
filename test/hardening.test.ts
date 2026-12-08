import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { APP_EVENT_TYPE, appEventFor } from '@runonflux/flux-spec';
import { FluxAppSpecV8 } from '@runonflux/flux-spec-backend';
import { messageHashOf, pickInstance } from '../src/deploy.js';
import { agreedAppPublicKey } from '../src/enterprise.js';
import { instanceEndpoint } from '../src/fluxapi.js';
import { generateIdentity } from '../src/signer.js';
import { MAINNET } from './fixtures.js';

/** A real v8 app update message at height 3096903, as the network stores it, with the hash the network gave it. */
const onChain = JSON.parse(
  readFileSync(new URL('./cloudmcp-update.json', import.meta.url), 'utf8'),
) as {
  type: 'fluxappupdate';
  appSpecifications: Record<string, unknown>;
  timestamp: number;
  signature: string;
  hash: string;
};

test('instanceEndpoint accepts only an IPv4 address with an optional port', () => {
  assert.equal(instanceEndpoint('203.0.113.7'), 'http://203.0.113.7:16127');
  assert.equal(instanceEndpoint('203.0.113.7:16137'), 'http://203.0.113.7:16137');
  for (const bad of [
    '',
    'example.com',
    'example.com:16127',
    '203.0.113.7:16127/apps/x?',
    '203.0.113.7:16127#',
    'user@203.0.113.7',
    '203.0.113.7:0',
    '203.0.113.7:70000',
    '203.0.113.256',
    '[::1]:16127',
    '203.0.113.7:16127:1',
  ]) {
    assert.throws(() => instanceEndpoint(bad), /Not a node address/, bad);
  }
});

test("pickInstance only targets one of the app's own instances", () => {
  const locations = [{ ip: '198.51.100.1:16137' }, { ip: '198.51.100.2' }];
  assert.equal(pickInstance('web', locations), '198.51.100.1:16137');
  assert.equal(pickInstance('web', locations, '198.51.100.1:16137'), '198.51.100.1:16137');
  assert.equal(pickInstance('web', locations, '198.51.100.1'), '198.51.100.1:16137');
  assert.equal(pickInstance('web', locations, '198.51.100.2:16127'), '198.51.100.2');
  assert.throws(() => pickInstance('web', locations, '198.51.100.1:16127'), /not running web/);
  assert.throws(() => pickInstance('web', locations, '203.0.113.9'), /not running web/);
  assert.throws(() => pickInstance('web', locations, '127.0.0.1:3000'), /not running web/);
  assert.throws(() => pickInstance('web', locations, 'evil.example:80'), /Not a node address/);
  assert.throws(() => pickInstance('web', []), /no running instance/);
  assert.throws(() => pickInstance('web', [], '198.51.100.1'), /not running web/);
});

test('messageHashOf reproduces the hash the network gave a real app message', async () => {
  const spec = FluxAppSpecV8.deserialize(onChain.appSpecifications, { chain: MAINNET });
  // The message bought the term its spec states: an update that extends.
  const renewal = {
    type: APP_EVENT_TYPE.UPDATE,
    spec,
    extend: true,
    updating: { spec, expiresAtHeight: null },
    height: 3096903,
  } as const;
  const message = await appEventFor({ ...renewal, timestamp: onChain.timestamp });
  assert.equal(messageHashOf(message, onChain.signature), onChain.hash);
  const later = await appEventFor({ ...renewal, timestamp: onChain.timestamp + 1 });
  assert.notEqual(messageHashOf(later, onChain.signature), onChain.hash);
});

function pemKey(): string {
  return generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({
    type: 'spki',
    format: 'pem',
  }) as string;
}

function fakeNode(answer: string | Error, sessions: Array<{ zelid: string }> = []) {
  return {
    async post<T>(_path: string, _body: unknown, options?: { session?: unknown }): Promise<T> {
      sessions.push(options?.session as { zelid: string });
      if (answer instanceof Error) throw answer;
      return answer as T;
    },
  };
}

test('the sealing key is taken only when ArcaneOS nodes agree on it, asked with a throwaway session', async () => {
  const key = pemKey();
  const owner = generateIdentity().zelid;

  const sessions: Array<{ zelid: string }> = [];
  const agreed = await agreedAppPublicKey(
    [fakeNode(key, sessions), fakeNode(key, sessions), fakeNode(new Error('down'), sessions)],
    owner,
    'web',
  );
  assert.equal(agreed, key);
  assert.equal(sessions.length, 3);
  for (const session of sessions) assert.notEqual(session.zelid, owner);

  await assert.rejects(
    agreedAppPublicKey([fakeNode(key), fakeNode(pemKey()), fakeNode(key)], owner, 'web'),
    /different sealing keys/,
  );
  await assert.rejects(
    agreedAppPublicKey([fakeNode(key), fakeNode(new Error('down'))], owner, 'web'),
    /2 must agree/,
  );
  assert.equal(await agreedAppPublicKey([fakeNode(key)], owner, 'web', { minimum: 1 }), key);
});
