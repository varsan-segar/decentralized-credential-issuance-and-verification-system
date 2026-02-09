// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";

contract VerifierRegistry is Ownable {
    enum Status { None, Pending, Approved, Rejected }

    struct Verifier {
        string name;
        string metadataCID;
        string publicKey;  // Verifier's public key for encryption
        string did;        // Decentralized Identifier (did:ethr:0x...)
        bytes32 role;      // Immutable verifier role (e.g., "EMPLOYER", "EDUCATION", "GOVERNMENT")
        Status status;
    }

    mapping(address => Verifier) public verifiers;
    address[] public verifierList;

    event VerifierRegistered(address indexed verifier, string name, string metadataCID, string publicKey, string did, bytes32 role);
    event VerifierApproved(address indexed verifier, bytes32 role);
    event VerifierRejected(address indexed verifier);
    event VerifierPublicKeySet(address indexed verifier, string publicKey);

    constructor() Ownable() {}

    // Helper function to compute DID from address
    function computeDID(address _address) internal pure returns (string memory) {
        return string(abi.encodePacked("did:ethr:", _toAsciiString(_address)));
    }

    // Convert address to hex string
    function _toAsciiString(address _addr) internal pure returns (string memory) {
        bytes memory s = new bytes(42);
        s[0] = '0';
        s[1] = 'x';
        for (uint i = 0; i < 20; i++) {
            bytes1 b = bytes1(uint8(uint(uint160(_addr)) / (2**(8*(19 - i)))));
            bytes1 hi = bytes1(uint8(b) / 16);
            bytes1 lo = bytes1(uint8(b) - 16 * uint8(hi));
            s[2*i+2] = char(hi);
            s[2*i+3] = char(lo);
        }
        return string(s);
    }

    function char(bytes1 b) internal pure returns (bytes1 c) {
        if (uint8(b) < 10) return bytes1(uint8(b) + 0x30);
        else return bytes1(uint8(b) + 0x57);
    }

    /**
     * Register a new verifier with a cryptographic role
     * 
     * ROLE REQUIREMENT FOR CRYPTOGRAPHIC POLICY ENFORCEMENT:
     * Verifier roles are essential for post-quantum cryptographic policy enforcement:
     * 
     * 1. Per-Field Disclosure Policies: Issuers define which roles can access which certificate
     *    fields. The role is cryptographically bound to the verifier and cannot be changed,
     *    ensuring policy integrity.
     * 
     * 2. Pre-Encryption Policy Enforcement: Before encrypting certificate data, the system
     *    checks the verifier's role against issuer-defined policies. Only fields allowed for
     *    that role are encrypted with the verifier's public key.
     * 
     * 3. Cryptographic Verification: Roles are stored on-chain and signed with Dilithium
     *    signatures, allowing cryptographic verification of role authenticity without relying
     *    on classical cryptography.
     * 
     * 4. Immutability: Once approved, roles cannot be changed, preventing role escalation
     *    attacks and ensuring long-term policy consistency.
     * 
     * @param _name Verifier organization name
     * @param _metadataCID IPFS CID of verifier metadata
     * @param _publicKey Verifier's Kyber public key for encryption
     * @param _role Verifier role (bytes32, e.g., keccak256("EMPLOYER"), keccak256("EDUCATION"))
     */
    function registerVerifier(
        string memory _name, 
        string memory _metadataCID, 
        string memory _publicKey,
        bytes32 _role
    ) external {
        require(bytes(_name).length > 0, "Name required");
        require(bytes(_metadataCID).length > 0, "Metadata required");
        require(bytes(_publicKey).length > 0, "Public key required");
        require(_role != bytes32(0), "Role required");
        require(verifiers[msg.sender].status == Status.None, "Already registered or pending");

        string memory verifierDID = computeDID(msg.sender);

        verifiers[msg.sender] = Verifier({ 
            name: _name, 
            metadataCID: _metadataCID, 
            publicKey: _publicKey,
            did: verifierDID,
            role: _role,
            status: Status.Pending 
        });
        verifierList.push(msg.sender);
        emit VerifierRegistered(msg.sender, _name, _metadataCID, _publicKey, verifierDID, _role);
    }

    // Set/update verifier's public key
    function setVerifierPublicKey(string memory _publicKey) external {
        require(verifiers[msg.sender].status == Status.Approved, "Not an approved verifier");
        require(bytes(_publicKey).length > 0, "Public key required");
        
        verifiers[msg.sender].publicKey = _publicKey;
        emit VerifierPublicKeySet(msg.sender, _publicKey);
    }

    // Get verifier's public key
    function getVerifierPublicKey(address _verifier) external view returns (string memory) {
        return verifiers[_verifier].publicKey;
    }

    /**
     * Approve a verifier registration
     * Once approved, the verifier's role becomes immutable and cannot be changed.
     * This ensures cryptographic policy enforcement integrity.
     */
    function approveVerifier(address _verifier) external onlyOwner {
        require(verifiers[_verifier].status == Status.Pending, "Not pending");
        bytes32 role = verifiers[_verifier].role;
        verifiers[_verifier].status = Status.Approved;
        emit VerifierApproved(_verifier, role);
    }

    function rejectVerifier(address _verifier) external onlyOwner {
        require(verifiers[_verifier].status == Status.Pending, "Not pending");
        verifiers[_verifier].status = Status.Rejected;
        emit VerifierRejected(_verifier);
    }

    function isApprovedVerifier(address _verifier) external view returns (bool) {
        return verifiers[_verifier].status == Status.Approved;
    }

    /**
     * Get verifier's cryptographic role
     * 
     * The role is immutable after approval and is used for:
     * - Per-field disclosure policy enforcement
     * - Cryptographic pre-encryption policy checks
     * - Role-based access control verification
     * 
     * @param _verifier Verifier address
     * @return role Verifier's immutable role (bytes32)
     */
    function getVerifierRole(address _verifier) external view returns (bytes32) {
        require(verifiers[_verifier].status != Status.None, "Verifier not registered");
        return verifiers[_verifier].role;
    }

    function getVerifierListLength() external view returns (uint256) {
        return verifierList.length;
    }

    // Get verifier's DID
    function getVerifierDID(address _verifier) external view returns (string memory) {
        require(verifiers[_verifier].status != Status.None, "Verifier not registered");
        return verifiers[_verifier].did;
    }
}