import { ethers } from "ethers";
import fs from "fs";

// Ethereum Sepolia Public RPC
const SEPOLIA_RPC = "https://ethereum-sepolia-rpc.publicnode.com";
const CONTRACT_ADDRESS = "0x682d176254E6F1b86f24E0fCA3e8255853871cD7";

const abi = JSON.parse(
  fs.readFileSync("./frontend/src/contracts/EvidenceStorage.json", "utf-8")
);

async function testConnection() {
  console.log("Connecting to Ethereum Sepolia Testnet (Chain ID: 11155111)...");
  const provider = new ethers.JsonRpcProvider(SEPOLIA_RPC);

  const network = await provider.getNetwork();
  if (network.chainId !== 11155111n) {
    throw new Error(`Expected Ethereum Sepolia (11155111), received chain ${network.chainId}.`);
  }
  const blockNumber = await provider.getBlockNumber();

  console.log("Connected to Network:", network.name, "| Chain ID:", network.chainId.toString());
  console.log("Current Sepolia Block Number:", blockNumber);

  const code = await provider.getCode(CONTRACT_ADDRESS);
  if (!code || code === "0x") {
    throw new Error(`No contract bytecode found at ${CONTRACT_ADDRESS} on Sepolia.`);
  }
  console.log("EvidenceStorage Contract Address:", CONTRACT_ADDRESS);
  console.log("Contract Bytecode Size (bytes):", (code.length - 2) / 2);

  const contract = new ethers.Contract(CONTRACT_ADDRESS, abi, provider);
  const requiredFunctions = [
    "registerEvidence(string,string,string,string,string)",
    "getEvidence(string)"
  ];
  for (const signature of requiredFunctions) {
    const fragment = contract.interface.getFunction(signature);
    if (!fragment || !code.toLowerCase().includes(fragment.selector.slice(2).toLowerCase())) {
      throw new Error(`The deployed contract does not expose ABI function ${signature}.`);
    }
  }
  console.log("EvidenceStorage Contract loaded successfully!");
  console.log("Verified ABI functions:", requiredFunctions.join(", "));
}

testConnection().catch((error) => {
  console.error("Sepolia contract check failed:", error.shortMessage || error.message);
  process.exitCode = 1;
});
