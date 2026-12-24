import {
  CONTRACT_ADDRESS,
  getEvidenceContract
} from "./services/blockchainService";

export { CONTRACT_ADDRESS };

export async function getContract() {
  const { contract } = await getEvidenceContract();
  return contract;
}
