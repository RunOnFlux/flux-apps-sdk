import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  constants,
  createCipheriv,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
  randomBytes,
} from 'node:crypto';
import {
  SPEC_VIEW_INFO,
  VIEWER_KEY_MAX_AGE_MS,
  FluxAppSpecV9,
  ValidationPurpose,
  authorizeViewerKey,
  buildSpecViewAad,
  canonicalJson,
} from '@runonflux/flux-spec';
import {
  RegisteredSpec,
  SealedSpecV9,
  verifyBtcMessage,
  versionClassFor,
} from '@runonflux/flux-spec-backend';
import { sealView } from '@runonflux/flux-spec-crypto';
import { InsecureTestCryptoProvider } from '@runonflux/flux-spec-crypto/testing';
import { openPublishedSpec } from '../src/deploy.js';
import type { SpecDocument } from '@runonflux/flux-spec';
import type { PublishedSpec } from '../src/document.js';
import type { FluxAppsSettings } from '../src/settings.js';
import { generateIdentity, ownerSignerFromWif, type OwnerSigner } from '../src/signer.js';
import { MAINNET, sealedV8, v8App } from './fixtures.js';

const OWNER = generateIdentity();
const owner = ownerSignerFromWif(OWNER.wif);
const HEIGHT = 2900000;
const v9Storage = new InsecureTestCryptoProvider();

/** What a view that is not this app's, as sealed to this viewer, fails with. */
const NOT_OPENED = /does not open under this key, info and aad/;

const canonical = (spec: { toCanonical(): unknown }) => canonicalJson(spec.toCanonical());
const cleartextOf = (doc: SpecDocument) =>
  versionClassFor(doc.version)!.fromSubmission(doc, {
    purpose: ValidationPurpose.REGISTRATION,
    chain: MAINNET,
  });
/** The spec its owner holds for a private app: its OpenedSpec. */
const privateOf = (doc: SpecDocument) =>
  versionClassFor(doc.version)!.fromPrivateSubmission(doc, {
    purpose: ValidationPurpose.REGISTRATION,
    chain: MAINNET,
  });

const v8Doc = () =>
  v8App({
    name: 'vault',
    owner: OWNER.zelid,
    environmentParameters: ['TOKEN=s3cr3t'],
    contacts: ['ops@example.com'],
  });

const v9Doc = (): SpecDocument =>
  ({
    version: 9,
    name: 'vault9',
    description: 'A private v9 app',
    owner: OWNER.zelid,
    instances: 3,
    ttl: 2592000,
    components: {
      web: {
        name: 'web',
        description: 'Web server',
        image: 'nginx:latest',
        cpu: 0.5,
        memory: 300,
        persistentStorage: {
          sizeGb: 5,
          mounts: { '/data': { source: 'data', destination: '/data' } },
          sync: null,
        },
        ports: { http: { containerPort: 80, hostPort: 31000 } },
        rootFsGb: 2,
      },
    },
    contacts: { email: ['ops@example.com'], storageRef: null },
  }) as SpecDocument;

const encode = (text: string) => new TextEncoder().encode(text);

/** A request's body, as text. */
const bodyOf = (req: IncomingMessage) =>
  new Promise<string>((resolve, reject) => {
    let text = '';
    req.on('data', (chunk) => {
      text += String(chunk);
    });
    req.on('end', () => resolve(text));
    req.on('error', reject);
  });
interface NodeOptions {
  /** Private reads still to answer with HTTP 503; nodes given the same object share the count. */
  busy?: { reads: number };
  /** Changes the sealed view's reply before it is sent. */
  tamper?: (reply: { appName: string; timestamp: number; transportEncrypted?: unknown }) => void;
  /** Answers with the view of an app of this name instead of the one asked for. */
  viewOf?: string;
  /** The owner of each app's latest registration, by app name; the record's owner when absent. */
  registeredBy?: Record<string, string>;
  /** Changes the v8 view's answer before it is sent. */
  tamperV8?: (answer: Record<string, unknown>) => Record<string, unknown>;
}

/**
 * One ArcaneOS node holding the network's private apps, answering
 * `GET /apps/appspecifications/:app/true` as FluxOS does: the session must be
 * the app owner's; `flux-transport-pubkey` is honoured only with the owner's
 * signature over it and gets the canonical spec HPKE-sealed to it;
 * `enterprise-key` gets a v8 app's components and contacts re-encrypted for
 * the caller's AES key, and is refused for a v9 app. As SAS does, it holds one
 * RSA key pair per app and owner: a stored blob opens under the key of the
 * owner its spec names, and a view key unwraps under the key of the app's
 * original owner, the owner of its latest registration.
 */
async function arcaneNode(published: PublishedSpec[], options: NodeOptions = {}) {
  const keys = new Map<string, ReturnType<typeof generateKeyPairSync>>();
  const keyFor = (name: string, appOwner: string) => {
    const id = `${name}:${appOwner}`;
    if (!keys.has(id)) keys.set(id, generateKeyPairSync('rsa', { modulusLength: 2048 }));
    return keys.get(id)!;
  };
  const pemFor = (name: string, appOwner: string) =>
    keyFor(name, appOwner).publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const originalOwner = (record: PublishedSpec) =>
    options.registeredBy?.[record.name] ?? record.owner;
  const asked: Array<{ name: string; channel: string }> = [];
  const busy = options.busy ?? { reads: 0 };
  let reads = 0;

  const unwrap = (wrapped: Buffer, name: string, appOwner: string) =>
    Buffer.from(
      privateDecrypt(
        {
          key: keyFor(name, appOwner).privateKey,
          padding: constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: 'sha256',
        },
        wrapped,
      ).toString('utf8'),
      'base64',
    );
  const openEnterprise = (blob: string, record: PublishedSpec) => {
    const raw = Buffer.from(blob, 'base64');
    const decipher = createDecipheriv(
      'aes-256-gcm',
      unwrap(raw.subarray(0, 256), record.name, record.owner),
      raw.subarray(256, 268),
    );
    decipher.setAuthTag(raw.subarray(raw.length - 16));
    return Buffer.concat([
      decipher.update(raw.subarray(268, raw.length - 16)),
      decipher.final(),
    ]).toString('utf8');
  };
  const forSession = (aesKey: Buffer, plaintext: string) => {
    const nonce = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', aesKey, nonce);
    const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    return Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64');
  };

  async function view(req: IncomingMessage, record: PublishedSpec): Promise<unknown> {
    const registered = RegisteredSpec.deserialize(record, { chain: MAINNET });
    const transportKey = req.headers['flux-transport-pubkey'];
    if (transportKey) {
      asked.push({ name: record.name, channel: 'flux-transport-pubkey' });
      const viewer = await authorizeViewerKey(
        {
          appName: record.name,
          owner: record.owner,
          publicKey: new Uint8Array(Buffer.from(String(transportKey), 'base64')),
          timestamp: Number(req.headers['flux-transport-pubkey-timestamp']),
          signature: String(req.headers['flux-transport-pubkey-signature']),
          maxAgeMs: VIEWER_KEY_MAX_AGE_MS,
        },
        verifyBtcMessage,
      );
      if (!viewer) throw new Error('The viewer key is not signed by the application owner');
      const opened = await (
        registered.spec as unknown as { decrypt(p: unknown): Promise<{ toCanonical(): unknown }> }
      ).decrypt(v9Storage);
      const timestamp = Date.now();
      const sealed = (
        await sealView({
          plaintext: encode(canonical(opened)),
          aad: buildSpecViewAad({ appName: options.viewOf ?? record.name, timestamp }),
          publicKey: viewer.publicKey,
          info: SPEC_VIEW_INFO,
        })
      ).toJSON();
      const reply: { appName: string; timestamp: number; transportEncrypted?: unknown } = {
        appName: options.viewOf ?? record.name,
        timestamp,
        transportEncrypted: sealed,
      };
      options.tamper?.(reply);
      return { encrypted: true, ...reply };
    }
    asked.push({ name: record.name, channel: 'enterprise-key' });
    if (record.version >= 9) {
      throw new Error(
        'A version 9 application must be viewed via the flux-transport-pubkey channel.',
      );
    }
    const aesKey = unwrap(
      Buffer.from(String(req.headers['enterprise-key']), 'base64'),
      record.name,
      originalOwner(record),
    );
    const { enterprise } = record as unknown as { enterprise: string };
    const stored = JSON.parse(openEnterprise(enterprise, record)) as {
      compose: unknown;
      contacts: unknown;
    };
    const answer = {
      ...record,
      enterprise: forSession(
        aesKey,
        JSON.stringify({ contacts: stored.contacts, compose: stored.compose }),
      ),
      compose: [],
      contacts: [],
    };
    return options.tamperV8 ? options.tamperV8(answer) : answer;
  }

  const server: Server = createServer((req, res) => {
    const reply = (data: unknown, status = 'success') => {
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ status, data }));
    };
    void (async () => {
      const url = req.url ?? '';
      if (url === '/flux/connectedpeersinfo') return reply(new Array(8).fill({}));
      if (url === '/flux/incomingconnectionsinfo') return reply(new Array(4).fill({}));
      if (url === '/flux/info') return reply({ flux: { arcaneVersion: '1.0.0' } });
      if (url === '/apps/getpublickey') {
        const asked = JSON.parse(await bodyOf(req)) as { name: string; owner: string };
        return reply(pemFor(asked.name, asked.owner));
      }
      const registeredApp = published.find((p) => url === `/apps/apporiginalowner/${p.name}`);
      if (registeredApp) return reply(originalOwner(registeredApp));
      const record = published.find((p) => url === `/apps/appspecifications/${p.name}/true`);
      if (!record) return reply({ message: 'not found' }, 'error');
      reads += 1;
      if (busy.reads > 0) {
        busy.reads -= 1;
        res.statusCode = 503;
        return res.end('busy');
      }
      const session = JSON.parse(String(req.headers.zelidauth ?? '{}')) as { zelid?: string };
      if (session.zelid !== record.owner) {
        return reply(
          { code: 401, name: 'Unauthorized', message: 'Unauthorized. Access denied.' },
          'error',
        );
      }
      try {
        return reply(await view(req, record));
      } catch (error) {
        return reply({ message: (error as Error).message }, 'error');
      }
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    port,
    pemFor,
    base: `http://127.0.0.1:${port}`,
    asked,
    /** Every private read it received, refused or not. */
    reads: () => reads,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

/**
 * A load balancer whose deterministic node list is `ports`, and whose app
 * locations are `running` (every node in the list unless given).
 */
async function balancer(ports: number[], running: number[] = ports) {
  const server = createServer((req, res) => {
    const listed = (req.url ?? '').startsWith('/apps/location/') ? running : ports;
    res.setHeader('Content-Type', 'application/json');
    res.end(
      JSON.stringify({
        status: 'success',
        data: listed.map((port) => ({ ip: `127.0.0.1:${port}`, tier: 'CUMULUS', network: 'ipv4' })),
      }),
    );
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    base: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function settingsFor({ apiUrl, nodeUrl }: { apiUrl: string; nodeUrl?: string }): FluxAppsSettings {
  return {
    chain: MAINNET,
    apiUrl,
    nodeUrl,
    explorerUrls: [apiUrl],
    statsUrl: apiUrl,
    ratesUrl: apiUrl,
    requestTimeoutMs: 60000,
  };
}

/** A private v8 app as its owner seals it: to the node's key for the owner its spec names. */
async function publishedV8(node: {
  pemFor(name: string, appOwner: string): string;
}): Promise<PublishedSpec> {
  const doc = v8Doc();
  const sealed = await sealedV8(doc, node.pemFor(doc.name, doc.owner));
  return { ...sealed, hash: 'a'.repeat(64), height: HEIGHT };
}

async function publishedV9(): Promise<PublishedSpec> {
  const sealed = await SealedSpecV9.fromSpec(
    FluxAppSpecV9.fromSubmission(v9Doc(), {
      purpose: ValidationPurpose.REGISTRATION,
      chain: MAINNET,
    }),
    v9Storage,
  );
  return {
    ...(sealed.serialize() as SpecDocument),
    hash: 'b'.repeat(64),
    height: HEIGHT,
    registeredAt: 1790000000,
  } as PublishedSpec;
}

/** One node pinned, serving `records` built from its own RSA keys. */
async function pinned(
  build: (node: Awaited<ReturnType<typeof arcaneNode>>) => Promise<PublishedSpec[]>,
  options: NodeOptions = {},
) {
  const records: PublishedSpec[] = [];
  const node = await arcaneNode(records, options);
  records.push(...(await build(node)));
  return { node, records, settings: settingsFor({ apiUrl: node.base, nodeUrl: node.base }) };
}

test('a private v8 app opens to the spec its owner sealed, over the RSA wrap channel', async () => {
  const { node, records, settings } = await pinned(async (arcane) => [await publishedV8(arcane)]);
  try {
    const opened = await openPublishedSpec(settings, owner, records[0]!);
    assert.equal(canonical(opened), canonical(privateOf(v8Doc())));
    assert.deepEqual(node.asked, [{ name: 'vault', channel: 'enterprise-key' }]);
  } finally {
    await node.close();
  }
});

test('a private v8 app opens still private: its OpenedSpec, not a cleartext spec', async () => {
  const { node, records, settings } = await pinned(async (arcane) => [await publishedV8(arcane)]);
  try {
    const opened = await openPublishedSpec(settings, owner, records[0]!);
    assert.equal(opened.isEncrypted, true);
    assert.equal(opened.sealed, false);
  } finally {
    await node.close();
  }
});

test("a private v8 app its owner received from another opens: the view key is wrapped to its original owner's key", async () => {
  const original = generateIdentity();
  const { node, records, settings } = await pinned(async (arcane) => [await publishedV8(arcane)], {
    registeredBy: { vault: original.zelid },
  });
  try {
    const opened = await openPublishedSpec(settings, owner, records[0]!);
    assert.equal(canonical(opened), canonical(privateOf(v8Doc())));
  } finally {
    await node.close();
  }
});

test('a v8 view naming another version of the app, or answered in the clear, is not believed', async () => {
  const another = await pinned(async (arcane) => [await publishedV8(arcane)], {
    tamperV8: (answer) => ({ ...answer, hash: 'f'.repeat(64) }),
  });
  const clear = await pinned(async (arcane) => [await publishedV8(arcane)], {
    tamperV8: () => ({ ...v8Doc(), hash: 'a'.repeat(64), height: HEIGHT }),
  });
  try {
    await assert.rejects(
      openPublishedSpec(another.settings, owner, another.records[0]!),
      /not vault at a{64}/,
    );
    await assert.rejects(
      openPublishedSpec(clear.settings, owner, clear.records[0]!),
      /in the clear/,
    );
  } finally {
    await Promise.all([another.node.close(), clear.node.close()]);
  }
});

test('a private v9 app opens to its canonical cleartext, sealed to a key its owner signed', async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()]);
  try {
    const opened = await openPublishedSpec(settings, owner, records[0]!);
    assert.equal(canonical(opened), canonical(cleartextOf(v9Doc())));
    assert.deepEqual(node.asked, [{ name: 'vault9', channel: 'flux-transport-pubkey' }]);
  } finally {
    await node.close();
  }
});

test('a cleartext app is read as published, without asking a node', async () => {
  const doc = { ...v8Doc(), hash: 'c'.repeat(64), height: HEIGHT } as PublishedSpec;
  const { node, settings } = await pinned(async () => [doc]);
  try {
    const opened = await openPublishedSpec(settings, owner, doc);
    assert.equal(canonical(opened), canonical(cleartextOf(v8Doc())));
    assert.deepEqual(node.asked, []);
  } finally {
    await node.close();
  }
});

test("a node answering with another app's view is not believed", async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()], {
    viewOf: 'other',
  });
  try {
    await assert.rejects(openPublishedSpec(settings, owner, records[0]!), NOT_OPENED);
  } finally {
    await node.close();
  }
});

test('a view whose sealing time was changed in transit does not open', async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()], {
    tamper: (reply) => {
      reply.timestamp += 1;
    },
  });
  try {
    await assert.rejects(openPublishedSpec(settings, owner, records[0]!), NOT_OPENED);
  } finally {
    await node.close();
  }
});

test('a reply without a sealed view is refused by name', async () => {
  const { node, records, settings } = await pinned(async () => [await publishedV9()], {
    tamper: (reply) => {
      delete reply.transportEncrypted;
    },
  });
  try {
    await assert.rejects(
      openPublishedSpec(settings, owner, records[0]!),
      /Node returned no sealed view of vault9/,
    );
  } finally {
    await node.close();
  }
});

test('only the owner can open a private app', async () => {
  const stranger: OwnerSigner = ownerSignerFromWif(generateIdentity().wif);
  const { node, records, settings } = await pinned(async () => [await publishedV9()]);
  try {
    await assert.rejects(openPublishedSpec(settings, stranger, records[0]!), /Unauthorized/);
  } finally {
    await node.close();
  }
});

test('a busy node is passed over for the next ArcaneOS node; a refusal is final', async () => {
  const v9 = await publishedV9();
  const busy = { reads: 1 };
  const nodes = [await arcaneNode([v9], { busy }), await arcaneNode([v9], { busy })];
  const lb = await balancer(nodes.map((n) => n.port));
  try {
    const settings = settingsFor({ apiUrl: lb.base });
    const opened = await openPublishedSpec(settings, owner, v9);
    assert.equal(canonical(opened), canonical(cleartextOf(v9Doc())));

    const stranger = ownerSignerFromWif(generateIdentity().wif);
    const reads = () => nodes.reduce((sum, n) => sum + n.reads(), 0);
    assert.equal(reads(), 2);
    await assert.rejects(openPublishedSpec(settings, stranger, v9), /Unauthorized/);
    assert.equal(reads(), 3);
  } finally {
    await Promise.all([...nodes.map((n) => n.close()), lb.close()]);
  }
});

test("the owner's session goes only to nodes running the app", async () => {
  const records: PublishedSpec[] = [];
  const running = await arcaneNode(records);
  const idle = await arcaneNode(records);
  records.push(await publishedV8(running));
  const lb = await balancer([idle.port, running.port], [running.port]);
  try {
    const opened = await openPublishedSpec(settingsFor({ apiUrl: lb.base }), owner, records[0]!);
    assert.equal(canonical(opened), canonical(privateOf(v8Doc())));
    assert.equal(running.reads(), 1);
    assert.equal(idle.reads(), 0, 'a node not running the app was sent the session');
  } finally {
    await Promise.all([running.close(), idle.close(), lb.close()]);
  }
});

test('a private app with no running instance is not opened, and no node is sent the session', async () => {
  const v9 = await publishedV9();
  const node = await arcaneNode([v9]);
  const lb = await balancer([node.port], []);
  try {
    await assert.rejects(
      openPublishedSpec(settingsFor({ apiUrl: lb.base }), owner, v9),
      /vault9 has no running instance/,
    );
    assert.equal(node.reads(), 0);
  } finally {
    await Promise.all([node.close(), lb.close()]);
  }
});
