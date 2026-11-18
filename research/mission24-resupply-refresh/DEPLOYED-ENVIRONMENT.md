# Resupply deployed-environment reconstruction

**Date:** 2026-11-17
**Method:** read-only `eth_getCode` / `eth_getStorageAt` via `blackheart.deployed`
(`ChainClient`) against `https://eth.drpc.org`, `chain_id = 1`, block `26440582`.
**Names:** from `src/Constants.sol` @ `origin/main` `ecf72c22f883`.
**Evidence:** `evidence/deployed_environment.txt`, `evidence/onchain_verification.txt`.

No transaction was sent and no state was changed. Every address below was confirmed to
hold runtime bytecode on Ethereum mainnet.

## Protocol core and handlers

| Label | Address | Runtime size | Note |
|---|---|---|---|
| `CORE` | `0xc07e000044F95655c11fda4cD37F70A94d7e0a7d` | 2372 B | access-control root |
| `REGISTRY` | `0x10101010E0C3171D894B71B3400668aF311e7D94` | 8411 B | |
| `INSURANCE_POOL` | `0x00000000efe883b3304aFf71eaCf72Dbc3e1b577` | 10609 B | |
| `LIQUIDATION_HANDLER` | `0x63AF37417932581722c7cEeD80Cc803F018949bb` | 5610 B | **reworked build (live)** |
| `LIQUIDATION_HANDLER_OLD` | `0x88888888c227c36401493Ed9F3e3Dcc3800B2634` | 5142 B | superseded |
| `REDEMPTION_HANDLER` | `0x5eeB063d0abefBBc78F576E28d762a16b637A025` | 6926 B | |
| `REWARD_HANDLER` | `0x74747408065d6A85DFf07D23F22C921Ce7D0b4B1` | 8335 B | |

## Oracles, controllers, actors, tokens

| Label | Address | Runtime size |
|---|---|---|
| `REUSD_ORACLE` | `0x3A1E320f289eeF2636B6D7Aa5C0f9202ee9928e4` | 2276 B |
| `UNDERLYING_ORACLE` | `0x152Ce2e248A86bd11Ca01502fb8feFBec0fbd5EC` | 1092 B |
| `FEE_DEPOSIT_CONTROLLER` | `0xC700000506423Bad12d5EB6D55b35EA9F5384Df6` | 5663 B |
| `SWAPPER` | `0x042f48346be16Be381190a7397A80808243f3b2e` | 3848 B |
| `KEEPER` | `0x49F7AA38af55322dE009ADD5f10a602CD26Ee958` | 4175 B |
| `PRICE_WATCHER` | `0xAaaa0013e2ec451F76816d1e0a02ABA596dd9251` | 3056 B |
| `SREUSD` | `0x557AB1e003951A73c12D16F0fEA8490E39C33C35` | 16952 B |
| `STABLECOIN` | `0x57aB1E0003F623289CD798B1824Be09a793e4Bec` | 11171 B |

## Operator proxies (ERC-1967, 89-byte minimal proxies)

Implementation read from slot `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`:

| Proxy | Address | Resolved implementation |
|---|---|---|
| Redemption | `0x3F7C15d053Ab332D194D0040815E466d34387E40` | `0x6b7cde3f1bced8e4cb7150ba47e20be71436d8a4` (18258 B) |
| Guardian | `0xA4745e0B1F40ab3DCFD98F381835De591a8974E3` | `0x74c85620f1459862834a947db9441911bcebf066` (7710 B) |
| Treasury manager | `0x4CF97a55d58Aad14C493A46C8151a0BFffb10403` | `0x249f28538e01af803f3803b837344a4f411f6db1` (7316 B) |

## Finding: stale implementation constant

`src/Constants.sol` records
`OPERATOR_REDEMPTION_IMPLEMENTATION = 0x67BA21eA5F989A45311FE21E6Ebc75F3f39c6F69`
(13206 B of code), but the **live** redemption proxy points at
`0x6b7cde3f1bced8e4cb7150ba47e20be71436d8a4` (18258 B). The two implementations
differ in size and address.

Classification: **hygiene, not vulnerability.** The proxy storage slot is the
authoritative source of truth; the constant is documentation that has drifted. Any
future review of the redemption operator must read the implementation from the proxy
slot, not from `Constants.sol`.

## Handler-build confirmation

Selector fingerprinting distinguishes the two liquidation-handler builds without a
block explorer:

```
0x63AF…49bb (current):  setLiquidateIncentiveShareBps(uint256) 0xd189cdbe  present
                        setMaxLiquidateIncentive(uint256)      0x3464e07f  present
                        liquidateIncentiveShareBps()           0xe3ce9a67  present
                        maxLiquidateIncentive()                0x97440eea  present
                        setLiquidationIncentive(uint256)       0xa8431081  absent
                        liquidateIncentive()                   0xfef6771c  absent

0x8888…2634 (old):      the inverse (old selectors present, new absent)
```

So the reworked handler (§1.1 of the report) is the one deployed, matching
`src/Constants.sol`.
