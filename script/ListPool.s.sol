// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.31;

import {Script, console2} from "forge-std/Script.sol";
import {AMMV3Factory} from "@luxfi/amm/AMMV3Factory.sol";

/// @notice Opens one trading pair on the Hanzo V3 factory and sets its first price in the same
/// transaction, so nobody can front-run the price. The price is the caller's input: the
/// launch is fair and unseeded, so nothing here knows what AI is worth. lux.exchange lists a pair
/// once its pool emits PoolCreated; its token-list entry is kept in the exchange's own repo.
///   forge script script/ListPool.s.sol --broadcast
///   (env: FACTORY, TOKEN_A, TOKEN_B, FEE, SQRT_PRICE_X96 - price of token0 in token1, token0 < token1)
contract ListPool is Script {
    function run() external {
        vm.startBroadcast();
        address pool = list(
            AMMV3Factory(vm.envAddress("FACTORY")),
            vm.envAddress("TOKEN_A"),
            vm.envAddress("TOKEN_B"),
            uint24(vm.envUint("FEE")),
            uint160(vm.envUint("SQRT_PRICE_X96"))
        );
        vm.stopBroadcast();
        console2.log("Pool", pool);
    }

    function list(
        AMMV3Factory factory,
        address tokenA,
        address tokenB,
        uint24 fee,
        uint160 sqrtPriceX96
    )
        public
        returns (address pool)
    {
        pool = factory.createPool(tokenA, tokenB, fee);
        factory.initializePool(pool, sqrtPriceX96);
    }
}
