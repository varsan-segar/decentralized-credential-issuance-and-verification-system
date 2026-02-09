// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC721/extensions/ERC721URIStorage.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "./IssuerRegistry.sol";
import "./VerifierRegistry.sol";

contract CertificateSoulbound is ERC721URIStorage, Ownable {
    struct Certificate {
        uint256 id;
        address issuer;
        address recipient;
        string issuerDID;   // Issuer's DID (did:ethr:0x...)
        string recipientDID; // Recipient's DID (did:ethr:0x...)
        string name;
        uint256 issuedAt;
        uint256 expiresAt;
        bool revoked;
    }

    uint256 public nextId;
    mapping(uint256 => Certificate) public certificates;
    IssuerRegistry public issuerRegistry;
    VerifierRegistry public verifierRegistry;

    // verifier access requests: tokenId => verifier => requested(bool)
    mapping(uint256 => mapping(address => bool)) public accessRequested;
    // approved access: tokenId => verifier => approved(bool)
    mapping(uint256 => mapping(address => bool)) public accessApproved;

    event CertificateMinted(uint256 indexed id, address indexed to, address indexed issuer, string issuerDID, string recipientDID);
    event CertificateRevoked(uint256 indexed id);
    event VerifierAccessRequested(uint256 indexed tokenId, address indexed verifier);
    event VerifierAccessApproved(uint256 indexed tokenId, address indexed verifier);
    event VerifierAccessRevoked(uint256 indexed tokenId, address indexed verifier);

    constructor(address _issuerRegistry, address _verifierRegistry)
        ERC721("SoulboundCertificate", "SBC")
        Ownable()
    {
        issuerRegistry = IssuerRegistry(_issuerRegistry);
        verifierRegistry = VerifierRegistry(_verifierRegistry);
        nextId = 0;
    }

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

    // ---------- Minting & Revocation ----------
    function mintCertificate(
        address _to,
        string memory _name,
        string memory _tokenURI,
        uint256 _expiresAt
    ) external {
        require(issuerRegistry.isApprovedIssuer(msg.sender), "Not an approved issuer");
        require(bytes(_name).length > 0, "Certificate name required");

        uint256 tokenId = ++nextId;
        _safeMint(_to, tokenId);
        _setTokenURI(tokenId, _tokenURI);

        string memory issuerDID = computeDID(msg.sender);
        string memory recipientDID = computeDID(_to);

        certificates[tokenId] = Certificate({
            id: tokenId,
            issuer: msg.sender,
            recipient: _to,
            issuerDID: issuerDID,
            recipientDID: recipientDID,
            name: _name,
            issuedAt: block.timestamp,
            expiresAt: _expiresAt,
            revoked: false
        });

        emit CertificateMinted(tokenId, _to, msg.sender, issuerDID, recipientDID);
    }

    function revokeCertificate(uint256 _tokenId) external {
        Certificate storage cert = certificates[_tokenId];
        require(cert.issuer == msg.sender, "Only issuer can revoke");
        require(!cert.revoked, "Already revoked");
        cert.revoked = true;

        emit CertificateRevoked(_tokenId);
    }

    // ---------- Soulbound enforcement ----------
    function _beforeTokenTransfer(
        address from,
        address to,
        uint256 tokenId,
        uint256 batchSize
    ) internal override {
        // Allow mint (from == 0) and burn (to == 0) only
        require(from == address(0) || to == address(0), "Soulbound: transfer disabled");
        super._beforeTokenTransfer(from, to, tokenId, batchSize);
    }

    // ---------- Access request / approval flow (for verifiers) ----------
    function requestAccess(uint256 tokenId) external {
        require(verifierRegistry.isApprovedVerifier(msg.sender), "Not an approved verifier");
        require(_exists(tokenId), "Token doesn't exist");

        accessRequested[tokenId][msg.sender] = true;
        emit VerifierAccessRequested(tokenId, msg.sender);
    }

    function approveVerifierForToken(uint256 tokenId, address verifier) external {
        require(_exists(tokenId), "Token doesn't exist");
        require(ownerOf(tokenId) == msg.sender, "Only token owner can approve");
        require(verifierRegistry.isApprovedVerifier(verifier), "Verifier not approved");

        accessApproved[tokenId][verifier] = true;
        accessRequested[tokenId][verifier] = false;
        emit VerifierAccessApproved(tokenId, verifier);
    }

    function revokeVerifierForToken(uint256 tokenId, address verifier) external {
        require(_exists(tokenId), "Token doesn't exist");
        require(ownerOf(tokenId) == msg.sender, "Only token owner can revoke");

        accessApproved[tokenId][verifier] = false;
        emit VerifierAccessRevoked(tokenId, verifier);
    }

    function verifierHasAccess(uint256 tokenId, address verifier) public view returns (bool) {
        if (!verifierRegistry.isApprovedVerifier(verifier)) return false;
        return accessApproved[tokenId][verifier];
    }

    // ---------- tokenURI privacy gate ----------
    function tokenURI(uint256 tokenId) public view override returns (string memory) {
        require(_exists(tokenId), "ERC721Metadata: URI query for nonexistent token");

        address caller = msg.sender;
        Certificate memory cert = certificates[tokenId];

        bool isOwner = ownerOf(tokenId) == caller;
        bool isIssuer = cert.issuer == caller;
        bool isContractOwner = owner() == caller;
        bool isVerifierAllowed = verifierHasAccess(tokenId, caller);

        require(isOwner || isIssuer || isContractOwner || isVerifierAllowed, "Not authorized to view tokenURI");

        return super.tokenURI(tokenId);
    }

    function getRevoked(uint256 _tokenId) external view returns (bool) {
        return certificates[_tokenId].revoked;
    }

    /**
     * Check if certificate is still alive (not expired)
     * This function is used for cryptographic self-destruction enforcement
     * Returns true if certificate has not expired, false if expired
     * Note: Revoked certificates are considered "alive" for expiry purposes (separate check)
     */
    function isCertificateAlive(uint256 _tokenId) external view returns (bool) {
        require(_exists(_tokenId), "Token does not exist");
        
        Certificate memory cert = certificates[_tokenId];
        
        // If no expiry set (expiresAt == 0), certificate is always alive
        if (cert.expiresAt == 0) {
            return true;
        }
        
        // Check if current time is before expiry
        return block.timestamp < cert.expiresAt;
    }

    function isValid(uint256 _tokenId) external view returns (bool) {
        require(_exists(_tokenId), "Token does not exist");
    
        Certificate memory cert = certificates[_tokenId];

        // Explicit checks
        if (cert.revoked) {
            return false; // revoked certificates are never valid
        }
    
        if (cert.expiresAt != 0 && block.timestamp >= cert.expiresAt) {
            return false; // expired certificates are invalid
        }

        return true; // certificate is valid
    }

    // Get certificate details by token ID
    function getCertificate(uint256 _tokenId) external view returns (Certificate memory) {
        require(_exists(_tokenId), "Token does not exist");
        return certificates[_tokenId];
    }

    // Get certificate name by token ID (public, no auth required)
    function getCertificateName(uint256 _tokenId) external view returns (string memory) {
        require(_exists(_tokenId), "Token does not exist");
        return certificates[_tokenId].name;
    }

    // Get certificate issuer name by token ID
    function getCertificateIssuerName(uint256 _tokenId) external view returns (string memory) {
        require(_exists(_tokenId), "Token does not exist");
        address issuerAddr = certificates[_tokenId].issuer;
        (string memory name,,,,) = issuerRegistry.issuers(issuerAddr);
        return name;
    }

    // Get certificate recipient address by token ID
    function getCertificateRecipient(uint256 _tokenId) external view returns (address) {
        require(_exists(_tokenId), "Token does not exist");
        return certificates[_tokenId].recipient;
    }

    // Get certificate issuer DID by token ID
    function getCertificateIssuerDID(uint256 _tokenId) external view returns (string memory) {
        require(_exists(_tokenId), "Token does not exist");
        return certificates[_tokenId].issuerDID;
    }

    // Get certificate recipient DID by token ID
    function getCertificateRecipientDID(uint256 _tokenId) external view returns (string memory) {
        require(_exists(_tokenId), "Token does not exist");
        return certificates[_tokenId].recipientDID;
    }

    // Get all certificate IDs issued by a specific issuer
    function getCertificatesByIssuer(address _issuer) external view returns (uint256[] memory) {
        uint256[] memory issuerCertificates = new uint256[](nextId);
        uint256 count = 0;
        
        for (uint256 i = 1; i <= nextId; i++) {
            if (certificates[i].issuer == _issuer) {
                issuerCertificates[count] = i;
                count++;
            }
        }
        
        // Resize array to actual count
        uint256[] memory result = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            result[i] = issuerCertificates[i];
        }
        
        return result;
    }

    // Get total number of certificates
    function totalSupply() external view returns (uint256) {
        return nextId; // nextId represents the total number of minted tokens
    }

    // Get all certificate IDs owned by a specific address
    function getCertificatesByOwner(address _owner) external view returns (uint256[] memory) {
        uint256[] memory ownerCertificates = new uint256[](nextId);
        uint256 count = 0;
        
        for (uint256 i = 1; i <= nextId; i++) {
            if (ownerOf(i) == _owner) {
                ownerCertificates[count] = i;
                count++;
            }
        }
        
        // Resize array to actual count
        uint256[] memory result = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            result[i] = ownerCertificates[i];
        }
        
        return result;
    }

    // Public function to get tokenURI without access control (for public viewing)
    function getTokenURI(uint256 _tokenId) external view returns (string memory) {
        require(_exists(_tokenId), "ERC721Metadata: URI query for nonexistent token");
        return super.tokenURI(_tokenId);
    }
}