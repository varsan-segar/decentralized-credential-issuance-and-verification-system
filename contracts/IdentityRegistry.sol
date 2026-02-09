// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract IdentityRegistry {
    struct Identity {
        string name;
        string metadataCID; // IPFS, Arweave, etc.
        string publicKey;   // User's public key for encryption
        string did;         // Decentralized Identifier (did:ethr:0x...)
        bool registered;
    }

    mapping(address => Identity) public identities;
    // User-specific verifier public keys (verifier => user => publicKey)
    mapping(address => mapping(address => string)) public userVerifierKeys;

    event IdentityCreated(address indexed user, string name, string metadataCID, string publicKey, string did);
    event IdentityUpdated(address indexed user, string name, string metadataCID, string publicKey, string did);
    event UserPublicKeySet(address indexed user, string publicKey);
    event VerifierKeyShared(address indexed user, address indexed verifier, string publicKey);

    // Helper function to compute DID from address (for gas optimization)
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

    function createIdentity(string memory _name, string memory _metadataCID, string memory _publicKey) external {
        require(!identities[msg.sender].registered, "Already registered");
        require(bytes(_name).length > 0, "Name required");
        require(bytes(_publicKey).length > 0, "Public key required");

        string memory userDID = computeDID(msg.sender);

        identities[msg.sender] = Identity({
            name: _name,
            metadataCID: _metadataCID,
            publicKey: _publicKey,
            did: userDID,
            registered: true
        });

        emit IdentityCreated(msg.sender, _name, _metadataCID, _publicKey, userDID);
    }

    function updateIdentity(string memory _name, string memory _metadataCID, string memory _publicKey) external {
        require(identities[msg.sender].registered, "Not registered");

        identities[msg.sender].name = _name;
        identities[msg.sender].metadataCID = _metadataCID;
        identities[msg.sender].publicKey = _publicKey;
        // DID remains unchanged as it's derived from address

        emit IdentityUpdated(msg.sender, _name, _metadataCID, _publicKey, identities[msg.sender].did);
    }

    // Set/update user's public key
    function setUserPublicKey(string memory _publicKey) external {
        require(identities[msg.sender].registered, "Not registered");
        require(bytes(_publicKey).length > 0, "Public key required");
        
        identities[msg.sender].publicKey = _publicKey;
        emit UserPublicKeySet(msg.sender, _publicKey);
    }

    // Share verifier's public key with specific user
    function shareVerifierKeyWithUser(address _user, string memory _verifierPublicKey) external {
        require(identities[_user].registered, "User not registered");
        require(bytes(_verifierPublicKey).length > 0, "Public key required");
        
        userVerifierKeys[_user][msg.sender] = _verifierPublicKey;
        emit VerifierKeyShared(_user, msg.sender, _verifierPublicKey);
    }

    // Get user's public key
    function getUserPublicKey(address _user) external view returns (string memory) {
        return identities[_user].publicKey;
    }

    // Get verifier's public key for specific user
    function getVerifierKeyForUser(address _user, address _verifier) external view returns (string memory) {
        return userVerifierKeys[_user][_verifier];
    }

    function isRegistered(address _user) external view returns (bool) {
        return identities[_user].registered;
    }

    // Get user's DID
    function getUserDID(address _user) external view returns (string memory) {
        require(identities[_user].registered, "User not registered");
        return identities[_user].did;
    }
}