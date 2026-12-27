// EIP-8025 `new_payload_request_root`: the SSZ hash_tree_root of the Engine
// API NewPayloadRequest of the block under proof — the guest's public output.
//
//   NewPayloadRequest(ProgressiveContainer, 4 fields)   consensus-specs gloas
//     execution_payload:        ExecutionPayload  (ProgressiveContainer, 19 fields)
//     versioned_hashes:         List[Bytes32, MAX_BLOB_COMMITMENTS_PER_BLOCK=4096]
//     parent_beacon_block_root: Bytes32
//     execution_requests:       ExecutionRequests (ProgressiveContainer, 5 fields)
//
// Every field is taken from data the guest validated: the rebuilt header,
// its computed hash, the tx envelopes, the withdrawals, the requests and
// the BAL produced by execution. That is the Amsterdam schema. A block of an
// earlier fork commits to the containers of the forks before it, as reth and
// geth do: ExecutionPayload with the 17 fields of Deneb (no block_access_list,
// no slot_number) and ExecutionRequests with the 3 lists of Electra (no
// EIP-8282 builder requests).

#pragma once

#include <evmc/evmc.hpp>

namespace zeg {

struct BlockHeader;
class ConsensusInfo;
class Transactions;
class ZiskStateDB;

evmc::bytes32 new_payload_request_root(const BlockHeader&   header,
                                       const evmc::bytes32& block_hash,
                                       const Transactions&  transactions,
                                       const ConsensusInfo& consensus,
                                       const ZiskStateDB&   state);

}  // namespace zeg
