# BLACKHEART tool config templates — copy next to your target and adjust.

# --- Echidna (echidna.yaml) ---
# testMode: property
# testLimit: 50000
# contractAddr: "0x00a329c0648769A73afAc7F9381E08FB43dBEA72"
# seqLen: 100
# shrinkLimit: 5000
# corpusDir: "corpus"
# coverageDir: "coverage"

# --- Medusa (medusa.json) ---
# {
#   "fuzzing": {
#     "workers": 4,
#     "testLimit": 100000,
#     "callSequenceLength": 100,
#     "targetContracts": ["MyContract"]
#   },
#   "compilation": { "platform": "crytic-compile" }
# }

# --- Slither (slither.config.json) ---
# {
#   "filter_paths": "lib|node_modules|test",
#   "exclude_dependencies": true,
#   "solc_remaps": ["@openzeppelin/=lib/openzeppelin-contracts/"],
#   "detectors_to_exclude": "naming-convention"
# }

# --- Aderyn (aderyn.toml) ---
# [analyzer]
# src = "src"
# exclude = ["test", "script"]
