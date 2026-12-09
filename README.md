# @runonflux/flux-apps-sdk

The client for the Flux decentralized cloud: check an app specification, plan a deployment, sign it, pay for it and follow it until its instances run, through the FluxOS API and a Flux Insight explorer.

Every rule a specification is held to comes from [`@runonflux/flux-spec`](https://github.com/RunOnFlux/flux-spec): validation, the canonical form an owner signs, pricing, sealing a private app, and the layout of the payment. This package moves documents and payments, and refuses a node whose answers disagree with flux-spec.

## Install

```sh
npm install @runonflux/flux-apps-sdk @runonflux/flux-spec
```

Node.js 24 or later. Specifications of every version, 1 to 9, deploy through the same calls; flux-spec applies each version's own rules.

## Deploying

```ts
import { Chain, type SpecDocument } from '@runonflux/flux-spec';
import {
  MAINNET_ENDPOINTS,
  ownerSignerFromWif,
  paymentSignerFromWif,
  plan,
  execute,
  waitForApp,
} from '@runonflux/flux-apps-sdk';

declare const spec: SpecDocument; // the complete specification, owned by the owner signer's Flux ID

const settings = { chain: Chain.named('main'), ...MAINNET_ENDPOINTS };
const signers = {
  owner: ownerSignerFromWif(process.env.FLUX_ID_PRIVATE_KEY!),
  payer: paymentSignerFromWif(process.env.FLUX_PAYMENT_PRIVATE_KEY!, settings.chain),
};

const prepared = await plan(settings, signers, spec); // nothing signed or spent
if (!prepared.funded) throw new Error(`${prepared.payer} needs ${prepared.requiredFlux} FLUX`);

const result = await execute(settings, signers, prepared, console.log, { maxFlux: 50 });
await waitForApp(settings, spec.name, { txid: result.txid });
```

- `plan` registers a new app, or updates the one its owner already has. It throws flux-spec's `ValidationError` for a specification the network refuses, and refuses a node whose deployment address is not flux-spec's payment address. Its `quote` is the price of the message; `requiredFlux` adds the payment transaction's own fee allowance.
- `execute` stamps the message's time, prices it at that time and refuses, before anything is signed, a price above `maxFlux`. Then it signs, submits and pays. A version 1 to 8 spec is paid the network's display price; a free update (quoted 0) is submitted and not paid, since the network pays it, and `txid` is null.
- `waitForApp` follows the message until the network accepts it and its instances run. On a timeout it returns its progress, so a caller can call it again.
- `{ extend: true }` has an update buy a new term; a registration always does.
- `{ transferTo: fluxId }` has an update hand the app to that Flux ID: the spec names it as owner and the owner on record signs. A private app is sealed to the new owner's key.

## Private apps

```ts
const prepared = await plan(settings, signers, spec, { private: true });
```

A private app's contents are sealed before they leave this process: a version 8 app to the node key ArcaneOS nodes agree on for its owner, a version 9 app to a transport key the network has attested. Only the app's owner can read it back.

## Checking without keys

```ts
import { check } from '@runonflux/flux-apps-sdk';

const checked = await check(settings, 'YOUR_FLUX_ID', spec); // a Flux ID, or an owner signer
console.log(checked.action, checked.quote.usd, checked.requiredFlux);
```

`check` has a node verify the specification as its submission would be, and prices it, without signing, spending or broadcasting anything. A Flux ID alone checks every specification but a private version 8 one, whose seal key a node gives only to its owner's session; pass the owner signer for that.

## Reading a published app

```ts
import { api, publishedSpec, openPublishedSpec } from '@runonflux/flux-apps-sdk';

const published = await publishedSpec(api(settings), 'myapp'); // null when no app has that name
if (published) {
  const app = await openPublishedSpec(settings, signers.owner, published);
  console.log(app.instances, app.componentCount);
}
```

`openPublishedSpec` reads a cleartext app as published. A private app is opened by an ArcaneOS node and handed back to its owner over the channel its sealed form names; a version 8 one comes back as flux-spec's `OpenedSpec`, still private.

## Pricing

`check` and `plan` give the price of a deployment. For a price on its own:

- **Version 9:** `pricesInForce(node)` reads the prices a node serves, and `quoteInForce(inForce, spec)` prices a registration of a flux-spec spec on them.
- **Versions 1 to 8:** `quoteFromNetwork(client, spec, context)` is the node's quote, with `context` from `pricingContext(client, chain)`; `consensusMinimumFlux(spec, context)` is the least the network accepts for registering it.
- `monthsOf(spec, context)` is the term a specification buys, in network months.

## Signers

This package holds no private key. A deployment takes two signers:

- **owner** (`OwnerSigner`): the app owner's Flux ID. It signs the registration message and the FluxOS session.
- **payer** (`PaymentSigner`): a Flux transparent address. This package drafts the payment unsigned and the signer signs every input.

`ownerSignerFromWif` and `paymentSignerFromWif` sign with keys the caller holds; the payment signer pays on the chain it is given, in that chain's address format. A wallet supplies its own implementation of the two interfaces.

## Settings

A front end builds `FluxAppsSettings` from its own inputs: the chain, the FluxOS API, an optional pinned node and the explorers. It reads no environment. `MAINNET_ENDPOINTS` holds mainnet's public endpoints; `MAINNET_PRICE_SOURCES` holds the stats and rates services that `fetchUsdRates` and `fetchFluxUsdRate` read, which a deployment does not need.

## License

MIT
