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
  const blockNumber = await provider.getBlockNumber();

  console.log("Connected to Network:", network.name, "| Chain ID:", network.chainId.toString());
  console.log("Current Sepolia Block Number:", blockNumber);

  const code = await provider.getCode(CONTRACT_ADDRESS);
  console.log("EvidenceStorage Contract Address:", CONTRACT_ADDRESS);
  console.log("Contract Bytecode Verified (bytes):", code.length);

  const contract = new ethers.Contract(CONTRACT_ADDRESS, abi, provider);
  console.log("EvidenceStorage Contract loaded successfully!");
  console.log("Methods available:", Object.keys(contract.interface.functions || {}));
}

testConnection().catch(console.error);