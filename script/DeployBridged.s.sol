// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {LRC20B} from "@luxfi/bridge/LRC20B.sol";
import {LuxDollar} from "@luxfi/tokens/LUSD.sol";
import {BridgedETH} from "@luxfi/bridge/collateral/ETH.sol";
import {BridgedBTC} from "@luxfi/bridge/collateral/BTC.sol";

/// @notice The bridged assets that trade on Hanzo: LUX, LUSD, ETH, BTC. The token code is
/// luxfi/standard's canonical bridged token (LRC20B); this only instantiates it and hands the
/// roles over. The deployer keeps nothing: the Timelock owns and administers, and the bridge holds
/// MINTER_ROLE plus the admin right LRC20B requires to burn.
///   forge script script/DeployBridged.s.sol --broadcast  (env: TIMELOCK, BRIDGE)
contract DeployBridged is Script {
    struct Tokens {
        LRC20B lux;
        LuxDollar lusd;
        BridgedETH eth;
        BridgedBTC btc;
    }

    function run() external {
        vm.startBroadcast();
        (, address deployer,) = vm.readCallers();
        Tokens memory t = deploy(vm.envAddress("TIMELOCK"), vm.envAddress("BRIDGE"), deployer);
        vm.stopBroadcast();
        console2.log("LUX ", address(t.lux));
        console2.log("LUSD", address(t.lusd));
        console2.log("ETH ", address(t.eth));
        console2.log("BTC ", address(t.btc));
    }

    /// @param deployer the account that is msg.sender to each token constructor
    function deploy(address timelock, address bridge, address deployer) public returns (Tokens memory t) {
        t.lux = new LRC20B("Bridged LUX", "LUX");
        t.lusd = new LuxDollar();
        t.eth = new BridgedETH();
        t.btc = new BridgedBTC();
        _handOver(t.lux, timelock, bridge, deployer);
        _handOver(t.lusd, timelock, bridge, deployer);
        _handOver(t.eth, timelock, bridge, deployer);
        _handOver(t.btc, timelock, bridge, deployer);
    }

    function _handOver(LRC20B token, address timelock, address bridge, address deployer) private {
        token.grantAdmin(timelock);
        token.grantAdmin(bridge);
        token.grantMinter(bridge);
        token.transferOwnership(timelock);
        token.renounceRole(token.MINTER_ROLE(), deployer);
        token.renounceRole(token.DEFAULT_ADMIN_ROLE(), deployer);
    }
}
