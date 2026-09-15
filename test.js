import { ethers } from "ethers";

const provider = new ethers.JsonRpcProvider("http://127.0.0.1:7545");

const blockNumber = await provider.getBlockNumber();

console.log("Connected to Ganache!");
console.log("Current Block:", blockNumber);