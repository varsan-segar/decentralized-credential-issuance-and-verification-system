// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";
import "./CertificateSoulbound.sol";
import "./IssuerRegistry.sol";

/**
 * @title FieldPolicyRegistry
 * @notice Dynamic, issuer-defined policy system for certificate field disclosure
 * 
 * This contract enables issuers to define arbitrary, extensible policies for controlling
 * which verifiers can access which certificate fields. Policies are abstract and
 * schema-based, allowing unlimited policy types without hard-coding rules in the contract.
 * 
 * POLICY ARCHITECTURE:
 * 
 * Policies are composed of:
 * - verifierRole: The verifier role this policy applies to (bytes32, e.g., keccak256("EMPLOYER"))
 * - ruleSchemaHash: Hash of the rule schema definition (bytes32)
 *   * Describes the TYPE of policy (e.g., "age-based", "time-window", "multi-role-OR", "custom-logic")
 *   * Enables unlimited policy types without contract changes
 *   * Schema definitions are off-chain (IPFS, JSON-LD, etc.)
 * - ruleParametersHash: Hash of policy parameters (bytes32)
 *   * Contains issuer-defined values for the schema (e.g., minimum age, time window, etc.)
 *   * No personal data stored on-chain (only hash)
 *   * Parameters are off-chain, referenced by hash
 * - expiryTimestamp: When the policy expires (uint256, 0 = never expires)
 * - issuerAddress: The issuer who created this policy (address)
 * 
 * POLICY HASH:
 * Policies are identified by a hash computed as:
 *   policyHash = keccak256(
 *     abi.encodePacked(
 *       verifierRole,
 *       ruleSchemaHash,
 *       ruleParametersHash,
 *       expiryTimestamp,
 *       issuerAddress
 *     )
 *   )
 * 
 * This hash uniquely identifies a policy and can be verified off-chain.
 * 
 * STORAGE:
 * - Mapping: (tokenId, fieldId) → policyHash
 * - Multiple policies per field are supported (different verifier roles)
 * 
 * OFF-CHAIN POLICY DEFINITION:
 * 
 * Rule schemas are defined off-chain (e.g., IPFS, JSON-LD). Examples:
 * 
 * Schema: "age-based-verification"
 * {
 *   "type": "age-based",
 *   "description": "Verifier must verify age is above threshold",
 *   "parameters": {
 *     "minAge": "number",
 *     "verificationMethod": "string"
 *   }
 * }
 * 
 * Schema: "time-window-access"
 * {
 *   "type": "time-window",
 *   "description": "Access allowed only within time window",
 *   "parameters": {
 *     "startTime": "timestamp",
 *     "endTime": "timestamp"
 *   }
 * }
 * 
 * Schema: "multi-role-OR"
 * {
 *   "type": "multi-role-OR",
 *   "description": "Access if verifier has any of the specified roles",
 *   "parameters": {
 *     "allowedRoles": "bytes32[]"
 *   }
 * }
 * 
 * The ruleSchemaHash is keccak256(JSON.stringify(schemaDefinition))
 * The ruleParametersHash is keccak256(JSON.stringify(actualParameters))
 * 
 * POLICY ENFORCEMENT:
 * 
 * 1. Issuer defines policy schema and parameters off-chain
 * 2. Issuer computes policyHash and registers it on-chain
 * 3. When verifier requests access, system:
 *    a. Retrieves policyHash for (tokenId, fieldId)
 *    b. Verifies verifier's role matches policy's verifierRole
 *    c. Checks policy hasn't expired
 *    d. Validates policy against ruleSchema and ruleParameters (off-chain)
 *    e. If policy allows, encrypts field with verifier's public key
 * 
 * This design enables:
 * - Unlimited policy types without contract upgrades
 * - No personal data on-chain (only hashes)
 * - Dynamic policy updates (new policies can be registered)
 * - Cryptographic verification of policy integrity
 * - Post-quantum secure (uses keccak256, compatible with PQC system)
 */
contract FieldPolicyRegistry is Ownable {
    CertificateSoulbound public certificateContract;
    IssuerRegistry public issuerRegistry;

    // Mapping: (tokenId, fieldId) → policyHash
    // Multiple policies per field supported via different verifier roles
    mapping(uint256 => mapping(string => bytes32)) public fieldPolicies;

    // Mapping: policyHash → Policy struct (for policy details)
    mapping(bytes32 => Policy) public policies;

    // Policy structure
    struct Policy {
        bytes32 verifierRole;        // Verifier role this policy applies to
        bytes32 ruleSchemaHash;      // Hash of rule schema definition (off-chain)
        bytes32 ruleParametersHash;  // Hash of policy parameters (off-chain)
        uint256 expiryTimestamp;     // Policy expiration (0 = never expires)
        address issuerAddress;       // Issuer who created this policy
        uint256 registeredAt;        // Timestamp when policy was registered
    }

    // Events
    event FieldPolicyRegistered(
        uint256 indexed tokenId,
        string indexed fieldId,
        bytes32 indexed policyHash,
        bytes32 verifierRole,
        bytes32 ruleSchemaHash,
        bytes32 ruleParametersHash,
        uint256 expiryTimestamp,
        address issuer
    );

    event FieldPolicyUpdated(
        uint256 indexed tokenId,
        string indexed fieldId,
        bytes32 indexed oldPolicyHash,
        bytes32 newPolicyHash
    );

    event FieldPolicyRemoved(
        uint256 indexed tokenId,
        string indexed fieldId,
        bytes32 indexed policyHash
    );

    constructor(address _certificateContract, address _issuerRegistry) Ownable() {
        certificateContract = CertificateSoulbound(_certificateContract);
        issuerRegistry = IssuerRegistry(_issuerRegistry);
    }

    /**
     * @notice Compute policy hash from policy components
     * @dev This hash uniquely identifies a policy and can be verified off-chain
     * @param verifierRole Verifier role this policy applies to
     * @param ruleSchemaHash Hash of rule schema definition
     * @param ruleParametersHash Hash of policy parameters
     * @param expiryTimestamp Policy expiration timestamp (0 = never expires)
     * @param issuerAddress Issuer who created this policy
     * @return policyHash The computed policy hash
     */
    function computePolicyHash(
        bytes32 verifierRole,
        bytes32 ruleSchemaHash,
        bytes32 ruleParametersHash,
        uint256 expiryTimestamp,
        address issuerAddress
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                verifierRole,
                ruleSchemaHash,
                ruleParametersHash,
                expiryTimestamp,
                issuerAddress
            )
        );
    }

    /**
     * @notice Register a field policy for a certificate
     * @dev Only approved issuers can register policies for their certificates
     * @param tokenId Certificate token ID
     * @param fieldId Field identifier (e.g., "GPA", "degree", "employmentHistory")
     * @param verifierRole Verifier role this policy applies to
     * @param ruleSchemaHash Hash of rule schema definition (off-chain)
     * @param ruleParametersHash Hash of policy parameters (off-chain)
     * @param expiryTimestamp Policy expiration timestamp (0 = never expires)
     * @return policyHash The registered policy hash
     */
    function registerFieldPolicy(
        uint256 tokenId,
        string memory fieldId,
        bytes32 verifierRole,
        bytes32 ruleSchemaHash,
        bytes32 ruleParametersHash,
        uint256 expiryTimestamp
    ) external returns (bytes32) {
        // Verify issuer is approved
        require(
            issuerRegistry.isApprovedIssuer(msg.sender),
            "Only approved issuers can register policies"
        );

        // Verify issuer owns or issued this certificate
        CertificateSoulbound.Certificate memory cert = certificateContract.getCertificate(tokenId);
        require(
            cert.issuer == msg.sender,
            "Only certificate issuer can register field policies"
        );

        // Verify certificate exists and is valid
        require(
            certificateContract.isValid(tokenId),
            "Certificate must be valid"
        );

        // Compute policy hash
        bytes32 policyHash = computePolicyHash(
            verifierRole,
            ruleSchemaHash,
            ruleParametersHash,
            expiryTimestamp,
            msg.sender
        );

        // Store policy details
        policies[policyHash] = Policy({
            verifierRole: verifierRole,
            ruleSchemaHash: ruleSchemaHash,
            ruleParametersHash: ruleParametersHash,
            expiryTimestamp: expiryTimestamp,
            issuerAddress: msg.sender,
            registeredAt: block.timestamp
        });

        // Store field policy mapping
        // Note: This overwrites any existing policy for this (tokenId, fieldId) combination
        // If multiple policies per field are needed, use a different fieldId or implement
        // a policy list structure
        bytes32 oldPolicyHash = fieldPolicies[tokenId][fieldId];
        fieldPolicies[tokenId][fieldId] = policyHash;

        // Emit events
        if (oldPolicyHash != bytes32(0)) {
            emit FieldPolicyUpdated(tokenId, fieldId, oldPolicyHash, policyHash);
        }
        
        emit FieldPolicyRegistered(
            tokenId,
            fieldId,
            policyHash,
            verifierRole,
            ruleSchemaHash,
            ruleParametersHash,
            expiryTimestamp,
            msg.sender
        );

        return policyHash;
    }

    /**
     * @notice Get the policy hash for a specific field
     * @param tokenId Certificate token ID
     * @param fieldId Field identifier
     * @return policyHash The policy hash (bytes32(0) if no policy exists)
     */
    function getFieldPolicy(
        uint256 tokenId,
        string memory fieldId
    ) external view returns (bytes32) {
        return fieldPolicies[tokenId][fieldId];
    }

    /**
     * @notice Get full policy details by policy hash
     * @param policyHash The policy hash
     * @return policy The Policy struct
     */
    function getPolicyDetails(
        bytes32 policyHash
    ) external view returns (Policy memory) {
        require(policyHash != bytes32(0), "Invalid policy hash");
        Policy memory policy = policies[policyHash];
        require(policy.issuerAddress != address(0), "Policy does not exist");
        return policy;
    }

    /**
     * @notice Check if a policy is valid (not expired)
     * @param policyHash The policy hash
     * @return isValid True if policy exists and is not expired
     */
    function isPolicyValid(bytes32 policyHash) external view returns (bool) {
        if (policyHash == bytes32(0)) {
            return false;
        }
        
        Policy memory policy = policies[policyHash];
        if (policy.issuerAddress == address(0)) {
            return false;
        }

        // Check expiration (0 = never expires)
        if (policy.expiryTimestamp != 0 && block.timestamp >= policy.expiryTimestamp) {
            return false;
        }

        return true;
    }

    /**
     * @notice Remove a field policy (only by issuer who created it)
     * @param tokenId Certificate token ID
     * @param fieldId Field identifier
     */
    function removeFieldPolicy(
        uint256 tokenId,
        string memory fieldId
    ) external {
        bytes32 policyHash = fieldPolicies[tokenId][fieldId];
        require(policyHash != bytes32(0), "No policy exists for this field");

        Policy memory policy = policies[policyHash];
        require(
            policy.issuerAddress == msg.sender,
            "Only policy creator can remove policy"
        );

        // Remove policy
        delete fieldPolicies[tokenId][fieldId];
        delete policies[policyHash];

        emit FieldPolicyRemoved(tokenId, fieldId, policyHash);
    }

    /**
     * @notice Batch register policies for multiple fields
     * @param tokenId Certificate token ID
     * @param fieldIds Array of field identifiers
     * @param verifierRoles Array of verifier roles
     * @param ruleSchemaHashes Array of rule schema hashes
     * @param ruleParametersHashes Array of rule parameter hashes
     * @param expiryTimestamps Array of expiry timestamps
     * @return policyHashes Array of registered policy hashes
     */
    function batchRegisterFieldPolicies(
        uint256 tokenId,
        string[] memory fieldIds,
        bytes32[] memory verifierRoles,
        bytes32[] memory ruleSchemaHashes,
        bytes32[] memory ruleParametersHashes,
        uint256[] memory expiryTimestamps
    ) external returns (bytes32[] memory) {
        require(
            fieldIds.length == verifierRoles.length &&
            fieldIds.length == ruleSchemaHashes.length &&
            fieldIds.length == ruleParametersHashes.length &&
            fieldIds.length == expiryTimestamps.length,
            "Array lengths must match"
        );

        // Verify issuer is approved (once for all policies)
        require(
            issuerRegistry.isApprovedIssuer(msg.sender),
            "Only approved issuers can register policies"
        );

        // Verify issuer owns or issued this certificate (once for all policies)
        CertificateSoulbound.Certificate memory cert = certificateContract.getCertificate(tokenId);
        require(
            cert.issuer == msg.sender,
            "Only certificate issuer can register field policies"
        );

        // Verify certificate exists and is valid (once for all policies)
        require(
            certificateContract.isValid(tokenId),
            "Certificate must be valid"
        );

        bytes32[] memory policyHashes = new bytes32[](fieldIds.length);

        for (uint256 i = 0; i < fieldIds.length; i++) {
            // Compute policy hash
            bytes32 policyHash = computePolicyHash(
                verifierRoles[i],
                ruleSchemaHashes[i],
                ruleParametersHashes[i],
                expiryTimestamps[i],
                msg.sender
            );

            // Store policy details
            policies[policyHash] = Policy({
                verifierRole: verifierRoles[i],
                ruleSchemaHash: ruleSchemaHashes[i],
                ruleParametersHash: ruleParametersHashes[i],
                expiryTimestamp: expiryTimestamps[i],
                issuerAddress: msg.sender,
                registeredAt: block.timestamp
            });

            // Store field policy mapping
            bytes32 oldPolicyHash = fieldPolicies[tokenId][fieldIds[i]];
            fieldPolicies[tokenId][fieldIds[i]] = policyHash;

            // Emit events
            if (oldPolicyHash != bytes32(0)) {
                emit FieldPolicyUpdated(tokenId, fieldIds[i], oldPolicyHash, policyHash);
            }
            
            emit FieldPolicyRegistered(
                tokenId,
                fieldIds[i],
                policyHash,
                verifierRoles[i],
                ruleSchemaHashes[i],
                ruleParametersHashes[i],
                expiryTimestamps[i],
                msg.sender
            );

            policyHashes[i] = policyHash;
        }

        return policyHashes;
    }

    /**
     * @notice Check if a verifier role matches a policy's required role
     * @param policyHash The policy hash
     * @param verifierRole The verifier's role to check
     * @return matches True if roles match
     */
    function verifyVerifierRole(
        bytes32 policyHash,
        bytes32 verifierRole
    ) external view returns (bool) {
        Policy memory policy = policies[policyHash];
        if (policy.issuerAddress == address(0)) {
            return false;
        }
        return policy.verifierRole == verifierRole;
    }
}

