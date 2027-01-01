import fs from "node:fs";
import path from "node:path";
import solc from "solc";

const rootDir = path.resolve(import.meta.dirname);
const sourcePath = path.join(rootDir, "src", "CyberShieldRegistry.sol");
const source = fs.readFileSync(sourcePath, "utf8");

const input = {
  language: "Solidity",
  sources: {
    "CyberShieldRegistry.sol": { content: source },
  },
  settings: {
    optimizer: { enabled: true, runs: 200 },
    outputSelection: {
      "*": {
        "*": ["abi", "evm.bytecode.object"],
      },
    },
  },
};

const output = JSON.parse(solc.compile(JSON.stringify(input)));
if (output.errors) {
  const fatal = output.errors.filter((e) => e.severity === "error");
  if (fatal.length > 0) {
    console.error(fatal);
    process.exit(1);
  }
}

const contract = output.contracts["CyberShieldRegistry.sol"]["CyberShieldRegistry"];
const artifact = {
  contractName: "CyberShieldRegistry",
  compiler: solc.version(),
  abi: contract.abi,
  bytecode: "0x" + contract.evm.bytecode.object,
};

const outDir = path.join(rootDir, "abi");
fs.mkdirSync(outDir, { recursive: true });
const outPath = path.join(outDir, "CyberShieldRegistry.json");
fs.writeFileSync(outPath, JSON.stringify(artifact, null, 2));
console.log("Compiled CyberShieldRegistry to", outPath);
