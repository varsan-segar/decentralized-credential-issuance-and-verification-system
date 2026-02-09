// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title CertificateRequestRegistry
 * @notice Gas-optimized contract for managing certificate requests
 * @dev Uses IPFS for data storage to minimize on-chain storage costs
 */
contract CertificateRequestRegistry is Ownable {
    /// @notice Request status enumeration
    enum RequestStatus { None, Pending, Approved, Rejected, Completed }

    /// @notice Certificate request structure (gas-optimized packing)
    struct CertificateRequest {
        uint256 id;
        uint256 requestedAt;
        uint256 respondedAt;
        uint256 completedAt;
        uint256 tokenId; // Certificate token ID after minting
        address userAddress;
        address issuerAddress;
        string userDID;      // User's DID (did:ethr:0x...)
        string issuerDID;    // Issuer's DID (did:ethr:0x...)
        string encryptedDataCID; // IPFS hash of encrypted request data
        RequestStatus status;
    }

    /// @dev Custom errors save gas compared to require strings
    error InvalidAddress();
    error EmptyCID();
    error RequestNotFound();
    error Unauthorized();
    error InvalidStatus();
    error AlreadyProcessed();

    uint256 public nextRequestId;
    mapping(uint256 => CertificateRequest) public requests;
    
    // User's requests: userAddress => requestId[]
    mapping(address => uint256[]) public userRequests;
    
    // Issuer's requests: issuerAddress => requestId[]
    mapping(address => uint256[]) public issuerRequests;

    event CertificateRequestCreated(
        uint256 indexed requestId,
        address indexed userAddress,
        address indexed issuerAddress,
        string userDID,
        string issuerDID,
        string encryptedDataCID
    );
    event CertificateRequestApproved(uint256 indexed requestId, address indexed issuer);
    event CertificateRequestRejected(uint256 indexed requestId, address indexed issuer);
    event CertificateRequestCompleted(uint256 indexed requestId, uint256 indexed tokenId);

    constructor() Ownable() {
        nextRequestId = 1; // Start from 1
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

    /**
     * @notice Create a certificate request with encrypted data in IPFS
     * @dev Uses calldata for string parameter to save gas
     * @param _issuerAddress Address of the issuer
     * @param _encryptedDataCID IPFS CID of encrypted request data
     * @return requestId The ID of the created request
     */
    function createCertificateRequest(
        address _issuerAddress,
        string calldata _encryptedDataCID
    ) external returns (uint256) {
        if (_issuerAddress == address(0)) revert InvalidAddress();
        if (bytes(_encryptedDataCID).length == 0) revert EmptyCID();

        uint256 requestId = nextRequestId;
        unchecked {
            nextRequestId = requestId + 1;
        }
        
        string memory userDID = computeDID(msg.sender);
        string memory issuerDID = computeDID(_issuerAddress);
        
        requests[requestId] = CertificateRequest({
            id: requestId,
            requestedAt: block.timestamp,
            respondedAt: 0,
            completedAt: 0,
            tokenId: 0,
            userAddress: msg.sender,
            issuerAddress: _issuerAddress,
            userDID: userDID,
            issuerDID: issuerDID,
            encryptedDataCID: _encryptedDataCID,
            status: RequestStatus.Pending
        });

        userRequests[msg.sender].push(requestId);
        issuerRequests[_issuerAddress].push(requestId);

        emit CertificateRequestCreated(requestId, msg.sender, _issuerAddress, userDID, issuerDID, _encryptedDataCID);
        
        return requestId;
    }

    /**
     * @notice Approve a certificate request (issuer only)
     * @param _requestId ID of the request to approve
     */
    function approveCertificateRequest(uint256 _requestId) external {
        CertificateRequest storage request = requests[_requestId];
        if (request.id == 0) revert RequestNotFound();
        if (request.issuerAddress != msg.sender) revert Unauthorized();
        if (request.status != RequestStatus.Pending) revert InvalidStatus();

        request.status = RequestStatus.Approved;
        request.respondedAt = block.timestamp;

        emit CertificateRequestApproved(_requestId, msg.sender);
    }

    /**
     * @notice Reject a certificate request (issuer only)
     * @param _requestId ID of the request to reject
     */
    function rejectCertificateRequest(uint256 _requestId) external {
        CertificateRequest storage request = requests[_requestId];
        if (request.id == 0) revert RequestNotFound();
        if (request.issuerAddress != msg.sender) revert Unauthorized();
        if (request.status != RequestStatus.Pending) revert InvalidStatus();

        request.status = RequestStatus.Rejected;
        request.respondedAt = block.timestamp;

        emit CertificateRequestRejected(_requestId, msg.sender);
    }

    /**
     * @notice Complete a certificate request after minting (issuer only)
     * @param _requestId ID of the request to complete
     * @param _tokenId Token ID of the minted certificate
     */
    function completeCertificateRequest(uint256 _requestId, uint256 _tokenId) external {
        CertificateRequest storage request = requests[_requestId];
        if (request.id == 0) revert RequestNotFound();
        if (request.issuerAddress != msg.sender) revert Unauthorized();
        
        RequestStatus currentStatus = request.status;
        if (currentStatus != RequestStatus.Approved && currentStatus != RequestStatus.Pending) {
            revert InvalidStatus();
        }

        request.status = RequestStatus.Completed;
        request.completedAt = block.timestamp;
        request.tokenId = _tokenId;

        emit CertificateRequestCompleted(_requestId, _tokenId);
    }

    // Get a single certificate request
    function getCertificateRequest(uint256 _requestId) external view returns (CertificateRequest memory) {
        require(requests[_requestId].id != 0, "Request does not exist");
        return requests[_requestId];
    }

    // Get user DID from request
    function getUserDIDFromRequest(uint256 _requestId) external view returns (string memory) {
        require(requests[_requestId].id != 0, "Request does not exist");
        return requests[_requestId].userDID;
    }

    // Get issuer DID from request
    function getIssuerDIDFromRequest(uint256 _requestId) external view returns (string memory) {
        require(requests[_requestId].id != 0, "Request does not exist");
        return requests[_requestId].issuerDID;
    }

    // Get all requests for a user
    function getUserRequests(address _userAddress) external view returns (uint256[] memory) {
        return userRequests[_userAddress];
    }

    // Get all requests for an issuer
    function getIssuerRequests(address _issuerAddress) external view returns (uint256[] memory) {
        return issuerRequests[_issuerAddress];
    }

    /**
     * @notice Get pending requests for an issuer
     * @dev Gas-optimized with cached array length and unchecked increments
     * @param _issuerAddress Address of the issuer
     * @return pendingRequests Array of pending request IDs
     */
    function getIssuerPendingRequests(address _issuerAddress) external view returns (uint256[] memory pendingRequests) {
        uint256[] memory allRequests = issuerRequests[_issuerAddress];
        uint256 length = allRequests.length;
        uint256 pendingCount;

        // Count pending requests (cached length, unchecked increment)
        for (uint256 i = 0; i < length;) {
            if (requests[allRequests[i]].status == RequestStatus.Pending) {
                unchecked {
                    ++pendingCount;
                }
            }
            unchecked {
                ++i;
            }
        }

        // Create array of pending request IDs
        pendingRequests = new uint256[](pendingCount);
        uint256 index;
        for (uint256 i = 0; i < length;) {
            if (requests[allRequests[i]].status == RequestStatus.Pending) {
                pendingRequests[index] = allRequests[i];
                unchecked {
                    ++index;
                }
            }
            unchecked {
                ++i;
            }
        }
    }

    /**
     * @notice Get total number of requests
     * @return Total number of requests created
     */
    function getTotalRequests() external view returns (uint256) {
        unchecked {
            return nextRequestId - 1;
        }
    }
}