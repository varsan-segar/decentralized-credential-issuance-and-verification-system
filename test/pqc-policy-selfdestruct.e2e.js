const { expect } = require("chai");
const hre = require("hardhat");

/**
 * End-to-end integration test of:
 * - Issuer/verifier registration and role binding
 * - Certificate issuance with expiry (self-destruction)
 * - Field-level policy registration in FieldPolicyRegistry
 * - Access control checks on CertificateSoulbound
 */
describe("PQC + Policy + Self-Destruct integration", function () {
  const ISSUER_ROLE = hre.ethers.encodeBytes32String("ISSUER");
  const VERIFIER_ROLE = hre.ethers.encodeBytes32String("VERIFIER");

  async function deployAll() {
    const [deployer, issuer, verifier, user] = await hre.ethers.getSigners();

    const IssuerRegistry = await hre.ethers.getContractFactory("IssuerRegistry", deployer);
    const issuerRegistry = await IssuerRegistry.deploy();
    await issuerRegistry.waitForDeployment();

    const VerifierRegistry = await hre.ethers.getContractFactory("VerifierRegistry", deployer);
    const verifierRegistry = await VerifierRegistry.deploy();
    await verifierRegistry.waitForDeployment();

    const Certificate = await hre.ethers.getContractFactory("CertificateSoulbound", deployer);
    const certificate = await Certificate.deploy(issuerRegistry.target, verifierRegistry.target);
    await certificate.waitForDeployment();

    const FieldPolicyRegistry = await hre.ethers.getContractFactory("FieldPolicyRegistry", deployer);
    const fieldPolicyRegistry = await FieldPolicyRegistry.deploy(certificate.target, issuerRegistry.target);
    await fieldPolicyRegistry.waitForDeployment();

    return { deployer, issuer, verifier, user, issuerRegistry, verifierRegistry, certificate, fieldPolicyRegistry };
  }

  it("runs end-to-end issuance, policy, access, and self-destruct", async function () {
    const {
      deployer,
      issuer,
      verifier,
      user,
      issuerRegistry,
      verifierRegistry,
      certificate,
      fieldPolicyRegistry,
    } = await deployAll();

    // --- Register & approve issuer ---
    await issuerRegistry.connect(issuer).registerIssuer("IssuerCo", "cid-doc", "issuer-pubkey");
    await issuerRegistry.connect(deployer).approveIssuer(issuer.address);
    expect(await issuerRegistry.isApprovedIssuer(issuer.address)).to.equal(true);

    // --- Register & approve verifier with role ---
    await verifierRegistry.connect(verifier).registerVerifier("VerifierCo", "cid-meta", "verifier-pubkey", VERIFIER_ROLE);
    await verifierRegistry.connect(deployer).approveVerifier(verifier.address);
    expect(await verifierRegistry.isApprovedVerifier(verifier.address)).to.equal(true);
    const role = await verifierRegistry.getVerifierRole(verifier.address);
    expect(role).to.equal(VERIFIER_ROLE);

    // --- Mint certificate with expiry (self-destruct window) ---
    const now = Math.floor(Date.now() / 1000);
    const expiresAt = now + 60; // 60 seconds from "now"
    const txMint = await certificate.connect(issuer).mintCertificate(
      user.address,
      "Test Cert",
      "ipfs://cert-cid",
      expiresAt
    );
    await txMint.wait();
    const tokenId = 1;
    expect(await certificate.isCertificateAlive(tokenId)).to.equal(true);

    // --- Register field policy for "gpa" bound to verifier role ---
    const fieldId = "gpa";
    const ruleSchemaHash = hre.ethers.keccak256(hre.ethers.toUtf8Bytes("schema:gpa-min"));
    const ruleParamsHash = hre.ethers.keccak256(hre.ethers.toUtf8Bytes('{"min":3.5}'));
    const policyHash = await fieldPolicyRegistry.computePolicyHash(
      VERIFIER_ROLE,
      ruleSchemaHash,
      ruleParamsHash,
      expiresAt,
      issuer.address
    );

    await fieldPolicyRegistry
      .connect(issuer)
      .registerFieldPolicy(tokenId, fieldId, VERIFIER_ROLE, ruleSchemaHash, ruleParamsHash, expiresAt);

    const storedPolicy = await fieldPolicyRegistry.getFieldPolicy(tokenId, fieldId);
    expect(storedPolicy).to.equal(policyHash);

    const policyDetails = await fieldPolicyRegistry.getPolicyDetails(policyHash);
    expect(policyDetails.verifierRole).to.equal(VERIFIER_ROLE);
    expect(policyDetails.ruleSchemaHash).to.equal(ruleSchemaHash);
    expect(policyDetails.ruleParametersHash).to.equal(ruleParamsHash);
    expect(policyDetails.expiryTimestamp).to.equal(expiresAt);

    // --- Access control: verifier approval and lookup ---
    expect(await certificate.verifierHasAccess(tokenId, verifier.address)).to.equal(false);
    await certificate.connect(user).approveVerifierForToken(tokenId, verifier.address);
    expect(await certificate.verifierHasAccess(tokenId, verifier.address)).to.equal(true);

    // --- Self-destruction: advance time beyond expiry and assert invalid ---
    await hre.network.provider.send("evm_increaseTime", [120]); // +120s
    await hre.network.provider.send("evm_mine");

    expect(await certificate.isCertificateAlive(tokenId)).to.equal(false);
    expect(await certificate.isValid(tokenId)).to.equal(false);
  });
});


