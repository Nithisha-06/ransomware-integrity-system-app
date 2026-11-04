import { ethers } from "ethers";
import contractABI from "./contracts/EvidenceStorage.json";

const CONTRACT_ADDRESS =
  import.meta.env.VITE_CONTRACT_ADDRESS ||
  "0x682d176254E6F1b86f24E0fCA3e8255853871cD7";

export async function getContract() {
  if (!window.ethereum) {
    throw new Error("MetaMask is not installed. Please install MetaMask to use Ethereum Sepolia.");
  }

  // Ensure Sepolia (Chain ID: 11155111 / 0xaa36a7)
  try {
    await window.ethereum.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: "0xaa36a7" }]
    });
  } catch (err) {
    console.warn("Could not auto-switch network in getContract:", err);
  }

  const provider = new ethers.BrowserProvider(window.ethereum);

  await provider.send("eth_requestAccounts", []);

  const signer = await provider.getSigner();

  const contract = new ethers.Contract(
    CONTRACT_ADDRESS,
    contractABI,
    signer
  );

  return contract;
}