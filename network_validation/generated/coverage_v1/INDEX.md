# Saved coverage batch

Seed: `20261217`. These inputs are frozen before execution.

A/B/C are the configurable source/destination/other actors.
Every history learns and caches paths first, checks all six actor pairs after
each action, and ends with an additional clear-policy recovery check.

| History | Six core actions in order |
|---|---|
| generated_history_01 | block_C → repeat → move_C → block_ABC → invalid → move_A |
| generated_history_02 | move_A → move_A → repeat → block_B → block_C → block_B |
| generated_history_03 | block_B → repeat → move_A → clear → clear → move_A |
| generated_history_04 | move_A → move_C → block_C → block_C → block_BC → block_C |
| generated_history_05 | block_C → block_ABC → block_C → invalid → clear → block_B |
| generated_history_06 | block_B → move_A → move_B → block_ABC → block_ABC → block_B |
| generated_history_07 | block_B → block_B → block_BC → move_A → block_BC → move_B |
| generated_history_08 | move_B → move_C → block_B → block_ABC → move_A → block_ABC |
| generated_history_09 | block_ABC → move_B → block_B → invalid → invalid → block_C |
| generated_history_10 | block_C → move_A → block_C → clear → block_ABC → move_C |
| generated_history_11 | move_C → move_B → block_C → move_C → clear → move_B |
| generated_history_12 | move_B → invalid → move_C → move_C → move_A → invalid |
| generated_history_13 | invalid → move_B → block_BC → block_B → move_C → invalid |
| generated_history_14 | invalid → block_BC → block_BC → invalid → repeat → block_ABC |
| generated_history_15 | block_ABC → block_BC → clear → invalid → block_ABC → repeat |
| generated_history_16 | repeat → move_B → move_B → repeat → repeat → invalid |
| generated_history_17 | invalid → block_B → move_B → move_A → block_B → clear |
| generated_history_18 | clear → block_BC → move_C → repeat → block_C → move_B |
| generated_history_19 | move_B → clear → move_C → block_BC → block_ABC → clear |
| generated_history_20 | clear → repeat → block_BC → repeat → clear → block_C |

`block_ABC` blocks the three actors, not every host in a larger network.
`repeat` resubmits the current blocklist. `invalid` is a request that must be rejected.

| New topology | Switches | Hosts | Components | Maximum switch hops |
|---|---:|---:|---:|---:|
| generated_chain_3_switches_4_hosts | 3 | 4 | 1 | 2 |
| generated_star_4_switches_6_hosts | 4 | 6 | 1 | 2 |
| generated_broom_5_switches_8_hosts | 5 | 8 | 1 | 3 |
| generated_asymmetric_5_switches_7_hosts | 5 | 7 | 1 | 3 |
| generated_chain_and_island_5_switches_8_hosts | 5 | 8 | 2 | 3 |

See `manifest.json` for hashes, measured coverage, phase sizes, and limitations.
