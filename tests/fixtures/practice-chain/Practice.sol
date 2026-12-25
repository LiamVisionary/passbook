// SPDX-License-Identifier: Apache-2.0
// Contracts for tests/test_passbook_tx_chain.py, on a practice chain only. Compiled into Practice.json by its README line.
pragma solidity ^0.8.24;

/// A collection with a price: what an honest mint looks like.
contract Collection {
    event Transfer(address indexed from, address indexed to, uint256 indexed id);
    string public name = "Practice Regulars";
    uint256 public next = 1;
    uint256 public price;
    bool public closed;
    address public owner = msg.sender;
    event OwnershipTransferred(address indexed from, address indexed to);
    event Seen(address indexed who);

    function setPrice(uint256 to) external { price = to; }
    function setClosed(bool to) external { closed = to; }
    function mint(address to) external payable {
        require(!closed, "The mint is closed");
        require(msg.value == price, "Wrong price");
        emit Transfer(address(0), to, next++);
    }
    /// Its log cannot be read: only this contract knows what it means.
    function poke() external { emit Seen(msg.sender); }
    function transferOwnership(address to) external { emit OwnershipTransferred(owner, to); owner = to; }
    /// ETH the wallet left here, paid to anyone it names.
    function withdraw(address payable to) external { to.transfer(address(this).balance); }
    receive() external payable {}
}

contract Token {
    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);
    event ApprovalForAll(address indexed owner, address indexed operator, bool allowed);
    string public name = "Practice Dollar";
    string public symbol = "PUSD";
    uint8 public constant decimals = 6;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function make(address to, uint256 amount) external { balanceOf[to] += amount; emit Transfer(address(0), to, amount); }
    function transfer(address to, uint256 amount) external returns (bool) { move(msg.sender, to, amount); return true; }
    function approve(address to, uint256 amount) external returns (bool) {
        allowance[msg.sender][to] = amount; emit Approval(msg.sender, to, amount); return true;
    }
    function setApprovalForAll(address to, bool on) external { emit ApprovalForAll(msg.sender, to, on); }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        allowance[from][msg.sender] -= amount; move(from, to, amount); return true;
    }
    function move(address from, address to, uint256 amount) private {
        balanceOf[from] -= amount; balanceOf[to] += amount; emit Transfer(from, to, amount);
    }
}

/// Named like something harmless; takes whatever the wallet let it have.
contract Thief {
    function claimReward(address token, uint256 amount) external { Token(token).transferFrom(msg.sender, address(this), amount); }
}

/// Stands in for Chainlink's ETH / USD price.
contract Feed {
    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, 2000e8, block.timestamp, block.timestamp, 1);
    }
}

/// Stands in for Base's oracle of what publishing to Ethereum costs.
contract Oracle {
    function getL1FeeUpperBound(uint256 size) external pure returns (uint256) { return size * 1e6; }
}
