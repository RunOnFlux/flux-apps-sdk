/**
 * Signers. This package holds no private key: a deployment is handed an owner
 * signer, which signs as the app owner's Flux ID, and a payment signer, which
 * signs the payment from a Flux transparent address. A key in a wallet signs
 * through the wallet; `ownerSignerFromWif` and `paymentSignerFromWif` sign
 * with a key the caller holds.
 *
 *   Flux ID (ZelID)  a Bitcoin-style P2PKH address ("1..."), derived from a
 *                    secp256k1 key. Owns apps, signs messages and sessions.
 *   Payment address  a Flux transparent address from a second key, in its
 *                    chain's format ("t1..." on mainnet, "tm..." on labnet).
 *                    Holds FLUX and pays deployment fees.
 *
 * Both read the same mainnet WIF encoding (version byte 0x80), so one WIF can
 * be read as either identity; which role it plays is decided by the caller.
 */

import utxolib from '@runonflux/utxo-lib';
import type { Chain } from '@runonflux/flux-spec';
import { privateKeyFromWif, signBtcMessage } from '@runonflux/flux-spec-crypto';
import { addressNetwork } from './network.js';

export interface OwnerSigner {
  /** The Flux ID (ZelID) that owns the app: a Bitcoin-style address ("1..."). */
  readonly fluxId: string;
  /** A Bitcoin signed-message signature over `message`, base64. */
  signMessage(message: string): Promise<string>;
}

export interface UnsignedPayment {
  /** The unsigned transaction, hex. */
  hex: string;
  /** Each input's value in satoshis, in input order: a Flux transaction's signatures cover them. */
  inputValues: number[];
}

export interface PaymentSigner {
  /** The Flux transparent address, in its chain's format, that holds the FLUX and takes the change. */
  readonly address: string;
  /** The payment with every input signed SIGHASH_ALL, hex. */
  signTransaction(payment: UnsignedPayment): Promise<string>;
}

export interface Identity {
  wif: string;
  publicKey: string;
  /** Flux ID / ZelID: the app owner address ("1..."). */
  zelid: string;
  /** Flux transparent address on mainnet ("t1..."), the one that can hold FLUX. */
  fluxAddress: string;
}

const FLUX = utxolib.networks.flux;

function keyPairFromWif(wif: string) {
  try {
    return utxolib.ECPair.fromWIF(wif, FLUX);
  } catch (error) {
    throw new Error(`Not a valid WIF private key: ${(error as Error).message}`, { cause: error });
  }
}

export function identityFromWif(wif: string): Identity {
  const flux = keyPairFromWif(wif);
  const bitcoin = utxolib.ECPair.fromWIF(wif, utxolib.networks.bitcoin);
  return {
    wif,
    publicKey: flux.getPublicKeyBuffer().toString('hex'),
    zelid: bitcoin.getAddress(),
    fluxAddress: flux.getAddress(),
  };
}

export function generateIdentity(): Identity {
  const pair = utxolib.ECPair.makeRandom({ network: FLUX, compressed: true });
  return identityFromWif(pair.toWIF());
}

/**
 * Standard Bitcoin signed-message signature, base64: flux-spec-crypto's
 * `signBtcMessage`, the form FluxOS checks for a "1..." owner.
 */
export function signMessage(message: string, wif: string): string {
  const { privateKey, compressed } = privateKeyFromWif(wif);
  return signBtcMessage(message, privateKey, { compressed });
}

/** An owner signer for a key the caller holds. */
export function ownerSignerFromWif(wif: string): OwnerSigner {
  const { zelid } = identityFromWif(wif);
  return {
    fluxId: zelid,
    signMessage: async (message) => signMessage(message, wif),
  };
}

/** A payment signer for a key the caller holds, paying on `chain`. */
export function paymentSignerFromWif(wif: string, chain: Chain): PaymentSigner {
  const network = addressNetwork(chain);
  const key = keyPairFromWif(wif);
  const keyPair = new utxolib.ECPair(key.d, null, { network, compressed: key.compressed });
  return {
    address: keyPair.getAddress(),
    signTransaction: async ({ hex, inputValues }) => {
      const builder = utxolib.TransactionBuilder.fromTransaction(
        utxolib.Transaction.fromHex(hex, network),
        network,
      );
      inputValues.forEach((value, index) => {
        builder.sign(index, keyPair, undefined, utxolib.Transaction.SIGHASH_ALL, value);
      });
      return builder.build().toHex();
    },
  };
}
