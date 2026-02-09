require("@nomicfoundation/hardhat-toolbox");
require("dotenv").config();

const { BASE_SEPOLIA_RPC, DEPLOYER_PK } = process.env;

module.exports = {
  solidity: {
    version: "0.8.20",
    settings: {
      optimizer: {
        enabled: true,
        runs: 200 // Low runs value optimizes for bytecode size
      },
      viaIR: false // Disable IR-based code generation for smaller bytecode
    }
  },
  networks: {
    hardhat: {}, // local testing
    baseSepolia: {
      url: BASE_SEPOLIA_RPC || "",
      accounts: DEPLOYER_PK ? [DEPLOYER_PK] : [],
      chainId: 84532 // Base Sepolia chain ID
    }
  }
};