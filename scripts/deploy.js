import "dotenv/config";
import hre from "hardhat";

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  if (!deployer) {
    throw new Error("No deployer account found. Check your Hardhat network configuration and .env file.");
  }
  const deployerAddress = deployer.address;
  console.log("Deploying with account:", deployerAddress);

  let totalGasUsed = 0n;
  let totalCost = 0n;
  let effectiveGasPrice = 0n;

  // Helper to deploy and track gas/cost
  async function deployAndLog(name, factory, ...args) {
    const contract = await factory.deploy(...args);
    const deploymentTx = await contract.deploymentTransaction();
    const receipt = await deploymentTx.wait();
    const gasUsed = hre.ethers.toBigInt(receipt.gasUsed);
    const gasPriceValue = receipt.effectiveGasPrice ?? receipt.gasPrice;
    if (gasPriceValue == null) {
      console.log(`${name} deployed to: ${contract.target}`);
      console.log(`  Gas used: ${gasUsed.toString()}, Gas price unavailable.`);
      return contract;
    }
    const gasPrice = hre.ethers.toBigInt(gasPriceValue);
    const cost = gasUsed * gasPrice;

    totalGasUsed += gasUsed;
    totalCost += cost;
    effectiveGasPrice = gasPrice; // last tx gas price

    const costETH = hre.ethers.formatEther(cost);
    const gasPriceETH = hre.ethers.formatEther(gasPrice);

    console.log(`${name} deployed to:`, contract.target);
    console.log(`  Gas used: ${gasUsed}`);
    console.log(`  Effective gas price: ${gasPriceETH} ETH`);
    console.log(`  Cost: ${costETH} ETH\n`);
    return contract;
  }

  // 1️⃣ Deploy IdentityRegistry
  const IdentityRegistry = await hre.ethers.getContractFactory("IdentityRegistry");
  await deployAndLog("IdentityRegistry", IdentityRegistry);

  // 2️⃣ Deploy IssuerRegistry
  const IssuerRegistry = await hre.ethers.getContractFactory("IssuerRegistry");
  const issuerRegistry = await deployAndLog("IssuerRegistry", IssuerRegistry);

  // 3️⃣ Deploy VerifierRegistry
  const VerifierRegistry = await hre.ethers.getContractFactory("VerifierRegistry");
  const verifierRegistry = await deployAndLog("VerifierRegistry", VerifierRegistry);

  // 4️⃣ Deploy CertificateRequestRegistry
  const CertificateRequestRegistry = await hre.ethers.getContractFactory("CertificateRequestRegistry");
  await deployAndLog("CertificateRequestRegistry", CertificateRequestRegistry);

  // 5️⃣ Deploy CertificateSoulbound
  const Certificate = await hre.ethers.getContractFactory("CertificateSoulbound");
  const certificate = await deployAndLog("CertificateSoulbound", Certificate, issuerRegistry.target, verifierRegistry.target);

  // 6️⃣ Deploy FieldPolicyRegistry (requires CertificateSoulbound and IssuerRegistry)
  const FieldPolicyRegistry = await hre.ethers.getContractFactory("FieldPolicyRegistry");
  await deployAndLog("FieldPolicyRegistry", FieldPolicyRegistry, certificate.target, issuerRegistry.target);

  // Note: VerifierClient.sol is not used in the frontend and has been removed from deployment
  // It was a demo contract for external integrations that is not needed for the main application

  // Summary
  console.log("==== Deployment Summary ====");
  console.log(`Total gas used: ${totalGasUsed}`);
  console.log(`Effective gas price (last tx): ${hre.ethers.formatUnits(effectiveGasPrice, "gwei")} gwei`);
  console.log(`Total cost: ${hre.ethers.formatEther(totalCost)} ETH`);
  console.log("\n⚠️  IMPORTANT: Update contract addresses in frontend/src/constants/contracts.ts");
  console.log("\n📝 Don't forget to clear your browser localStorage for a fresh start!");
  console.log("   Run in browser console: localStorage.clear()");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
