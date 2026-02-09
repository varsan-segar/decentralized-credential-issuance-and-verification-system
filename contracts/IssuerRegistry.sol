// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";

contract IssuerRegistry is Ownable {
    enum Status { None, Pending, Approved, Rejected }

    struct Issuer {
        string name;
        string documentCID;
        string publicKey;  // Issuer's public key for encryption
        string did;        // Decentralized Identifier (did:ethr:0x...)
        Status status;
    }

    mapping(address => Issuer) public issuers;
    address[] public issuerList;

    event IssuerRegistered(address indexed issuer, string name, string documentCID, string publicKey, string did);
    event IssuerApproved(address indexed issuer);
    event IssuerRejected(address indexed issuer);
    event IssuerPublicKeySet(address indexed issuer, string publicKey);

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

    function registerIssuer(string memory _name, string memory _documentCID, string memory _publicKey) external {
        require(bytes(_name).length > 0, "Name required");
        require(bytes(_documentCID).length > 0, "Document required");
        require(bytes(_publicKey).length > 0, "Public key required");
        require(issuers[msg.sender].status == Status.None, "Already registered or pending");

        string memory issuerDID = computeDID(msg.sender);

        issuers[msg.sender] = Issuer({ 
            name: _name, 
            documentCID: _documentCID, 
            publicKey: _publicKey,
            did: issuerDID,
            status: Status.Pending 
        });
        issuerList.push(msg.sender);
        emit IssuerRegistered(msg.sender, _name, _documentCID, _publicKey, issuerDID);
    }

    function approveIssuer(address _issuer) external onlyOwner {
        require(issuers[_issuer].status == Status.Pending, "Not pending");
        issuers[_issuer].status = Status.Approved;
        emit IssuerApproved(_issuer);
    }

    function rejectIssuer(address _issuer) external onlyOwner {
        require(issuers[_issuer].status == Status.Pending, "Not pending");
        issuers[_issuer].status = Status.Rejected;
        emit IssuerRejected(_issuer);
    }

    function isApprovedIssuer(address _issuer) external view returns (bool) {
        return issuers[_issuer].status == Status.Approved;
    }

    function getIssuerListLength() external view returns (uint256) {
        return issuerList.length;
    }

    function setIssuerPublicKey(string memory _publicKey) external {
        require(issuers[msg.sender].status != Status.None, "Not registered");
        require(bytes(_publicKey).length > 0, "Public key required");
        
        issuers[msg.sender].publicKey = _publicKey;
        emit IssuerPublicKeySet(msg.sender, _publicKey);
    }

    function getIssuerPublicKey(address _issuer) external view returns (string memory) {
        return issuers[_issuer].publicKey;
    }

    // Get issuer's DID
    function getIssuerDID(address _issuer) external view returns (string memory) {
        require(issuers[_issuer].status != Status.None, "Issuer not registered");
        return issuers[_issuer].did;
    }
}