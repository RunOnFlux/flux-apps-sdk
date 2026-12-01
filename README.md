# @runonflux/flux-apps-sdk

The client for the Flux decentralized cloud: plan a deployment, sign it, pay for it and follow it until its instances run, through the FluxOS API and a Flux Insight explorer.

Every rule a specification is held to comes from [`@runonflux/flux-spec`](https://github.com/RunOnFlux/flux-spec): validation, the canonical form an owner signs, pricing, and the layout of the payment. This package moves documents and payments, and refuses a node whose answers disagree with flux-spec.

## Deploying

```ts
import { Chain } from '@runonflux/flux-spec';
import {
  MAINNET_ENDPOINTS,
  ownerSignerFromWif,
  paymentSignerFromWif,
  plan,
  execute,
  waitForApp,
} from '@runonflux/flux-apps-sdk';

const settings = { chain: Chain.named('main'), ...MAINNET_ENDPOINTS };
const signers = {
  owner: ownerSignerFromWif(process.env.FLUX_ID_PRIVATE_KEY!),
  payer: paymentSignerFromWif(process.env.FLUX_PAYMENT_PRIVATE_KEY!),
};

const prepared = await plan(settings, signers, spec); // nothing signed or spent
const result = await execute(settings, signers, prepared); // signs, broadcasts, pays
await waitForApp(settings, spec.name, { txid: result.txid });
```

`plan` throws flux-spec's `ValidationError` for a specification the network refuses, and refuses a node whose deployment address is not flux-spec's payment address.

## Signers

This package holds no private key. A deployment takes two signers:

- **owner** (`OwnerSigner`): the app owner's Flux ID. It signs the registration message and the FluxOS session.
- **payer** (`PaymentSigner`): a Flux transparent address. This package drafts the payment unsigned and the signer signs every input.

`ownerSignerFromWif` and `paymentSignerFromWif` sign with keys the caller holds. A wallet supplies its own implementation of the two interfaces.

## Settings

A front end builds `FluxAppsSettings` from its own inputs: the chain, the FluxOS API, an optional pinned node, the explorers, and the stats and rates services. It reads no environment. `MAINNET_ENDPOINTS` holds mainnet's public endpoints.
