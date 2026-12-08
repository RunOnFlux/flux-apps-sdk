import utxolib, { type Network } from '@runonflux/utxo-lib';
import { appPaymentAddress, type Chain } from '@runonflux/flux-spec';

const ADDRESS_NETWORKS = [utxolib.networks.flux, utxolib.networks.fluxtestnet] as const;

/**
 * The utxo-lib network a chain's transparent addresses are written in: the one
 * its app payment address, as flux-spec states it, belongs to. Mainnet and the
 * harness chain write `t1...`/`t3...`, labnet `tm...`.
 */
export function addressNetwork(chain: Chain): Network {
  const address = appPaymentAddress(chain, 0);
  const network = ADDRESS_NETWORKS.find((candidate) => {
    try {
      utxolib.address.toOutputScript(address, candidate);
      return true;
    } catch {
      return false;
    }
  });
  if (!network) {
    throw new Error(
      `Chain ${chain.name} pays ${address}, an address in no Flux format this package signs for.`,
    );
  }
  return network;
}
