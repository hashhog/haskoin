# Changelog

## Unreleased

### Consensus & script
- Match Bitcoin Core's script interpreter on `OP_IF`/`OP_ELSE` condition stacks (O(1) tracking and failing unbalanced conditionals at script end), precomputed BIP-143/BIP-341 sighash digests, and five script verification flag checks.
- Match Core's block and chain validation: BIP-30 zero-output transaction handling, BIP-68 relative locktime coin MTP resolution on P2P block paths, assume-valid time and ancestor checks (using a height index instead of a linear walk), header-version gating, testnet4 genesis and regtest parameters, and starting reorgs strictly from the connected tip.
- Keep failed and side-branch blocks across restarts, recompute the best header on reload, reload headers above the connected tip as header-only unless their body is stored, and align `reconsiderblock` equal-work tie-breaking and `submitblock` validation order (`CheckBlock` PoW/merkle first, `duplicate`, `duplicate-invalid`, `bad-prevblk`, `prev-blk-not-found`) with Core.

### Storage & pruning
- Fix `--prune` so pruning deletes stored block bodies and undo records from RocksDB and compacts the database to reclaim disk space; drop `NODE_NETWORK` when running pruned or from a snapshot and report blocks below the prune floor as unavailable.

### P2P & sync
- Add Bitcoin Core's anti-DoS headers presync/redownload work gate before accepting low-work header chains.
- Serve BIP-152 compact blocks (`cmpctblock` and `blocktxn`) to peers, gate `cmpctblock` headers before constructing partial blocks, match short IDs against cached mempool `wtxid`s, and reject `getblocktxn` index-gap overflows.
- Harden P2P networking and sync: draw BIP-324 handshake keys and garbage from the CSPRNG, key bans and discouragement by IP with bounded maps, cap and prune address manager indexes and file gossip under the sending peer, feed inbound eviction real ping/block/tx times and keyed netgroups, release outbound netgroups on disconnect, serve `getdata` lazily without amplification, read socket frames linearly, record block `notfound` only for in-flight hashes, check block mutation before marking a block failed, and store out-of-order block bodies without stalling on a slow peer.
- Answer per-block fork points from the best-header index instead of a linear walk, and default the per-peer in-flight block window to 128 for a single `--connect` peer.

### Mempool & policy
- Add `--maxmempool` (default 300 MB) sized by Core's `DynamicMemoryUsage`, and check mempool scripts with Core's `STANDARD_SCRIPT_VERIFY_FLAGS` (with the native Pay-to-Anchor exemption).
- Serialize mempool admission and removal under the chain lock, bound cluster-limit searches, check in-pool conflicts for package RBF, evict RBF conflicts only after replacement checks pass, count conflicting clusters for RBF rule 5, and move/re-add mempool entries across `invalidateblock`, `reconsiderblock`, `preciousblock`, and reorgs (dropping non-final transactions and immature coinbase spends).

### RPC, REST & metrics
- Remove the built-in default RPC username/password; require `.cookie` authentication or explicit `--rpcuser` and `--rpcpassword`, and refuse non-loopback `Host` headers on loopback RPC.
- Bind the Prometheus `/metrics` listener to `127.0.0.1` by default, add `--metricsbind` (and `metricsbind=` in `haskoin.conf`), and cap concurrent metrics connections.
- Fix `getblocktemplate` to order parent transactions before children, emit 1-based `depends`, compute `default_witness_commitment`, and report full `sigops` cost.
- Align RPC and REST behavior with Bitcoin Core v31.1 across `getrawmempool` (verbose chunk/depends/spentby fields), `getmempoolentry`, `getmempoolinfo` (`usage`), `testmempoolaccept` (packages and `reject-details`), `submitpackage`, `sendrawtransaction` (error order and unbroadcast tracking), `getblock` (boolean verbosity), `getblockheader`, `getrawtransaction`, `getblockchaininfo`, `getchaintips`, `getchaintxstats`, `getpeerinfo` (`addrbind`/`addrlocal`), `stop`, strict transaction hex decoding, and `/rest/mempool/info.json`.

### Wallet
- Add `--fallbackfee` (default `0`, disabled) and fail wallet sends when fee estimation has insufficient data and no fallback fee is configured.
- Enforce `walletpassphrase` unlock checks on key-exporting and signing RPCs, persist encrypted master keys across reloads on `encryptwallet`, make wallet backups self-contained, and route every wallet RPC through `/wallet/<name>` URI selection.
- Return active HD descriptors from `listdescriptors` (persisting `blank` and `disable_private_keys` flags), credit loaded wallets on `submitblock`, report immature coinbase maturity accurately in `listtransactions`, remove legacy balance fields from `getwalletinfo`, and add `getbalances`, `send`, `walletprocesspsbt`, `backupwallet`, and file-based `restorewallet`.

## v1.0.2 — 2026-09-11

Changes since `v1.0.0`:

- fix: fork-aware download serves historical getdata only to NODE_NETWORK peers and reorgs a downloaded heavier prefix (does not wait for the header tip)
- feat: RPC parity for error codes, `createpsbt` object outputs, WIF sign header, `utxoupdatepsbt`, and `descriptorprocesspsbt`
- feat: script-verification counter; `getchainstates` `validated` is accurate for `--load-snapshot`
- fix: `dumpTxOutSetFromDB` streams one txid group at a time instead of materialising the whole coin set in RAM
- fix: `gettxoutsetinfo` streams coins instead of hashing from a materialised list of every coin
- fix: stage snapshot coins and hash them before they can touch the live chainstate; fix dead snapshot hash gate
- fix: UTXO-iterating RPCs and `submitblock` compare against the validated tip, not the best header
- feat: `HASHHOG_UNSAFE_SNAPSHOT_HEIGHT` — accept an un-anchored UTXO snapshot for testing
