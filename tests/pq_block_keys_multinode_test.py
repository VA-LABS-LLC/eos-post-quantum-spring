#!/usr/bin/env python3

import json
import signal
import subprocess
import time

from TestHarness import Cluster, TestHelper, Utils, WalletMgr
from TestHarness.Node import BlockType

###############################################################
# pq_block_keys_multinode_test
#
#  Post-quantum block signing keys (PQ_BLOCK_SIGNING_KEYS) on a network of several nodes under Savanna finality.
#
#  Four producer/finalizer nodes, one non-producing node, and one node that joins at the end and syncs from
#  genesis. The producers start on K1 keys. Each producer node is also started with a new key as an extra
#  signature provider; a privileged contract then sets a schedule in which the first producer signs with
#  FN-DSA-512, the second with FN-DSA-1024, the third with ML-DSA-65 and the fourth with its K1 key, an
#  ML-DSA-44 key and an ML-DSA-87 key together (all required; K1 with FN-DSA-512 together is in pq_block_keys_tests).
#  Checks: the features are active; every producer's blocks carry the expected signatures and every node accepts
#  them; finality goes on (finalizer keys stay BLS); a producer restarts and signs again; the non-producing node
#  replays its block log with --force-all-checks, checking every producer signature; the late node syncs all of it;
#  the schedule goes back to K1 keys. Bytes per block are taken from the growth of the block log.
#
###############################################################
Print = Utils.Print

args = TestHelper.parse_args({"--dump-error-details", "--keep-logs", "-v", "--leave-running", "--wallet-port", "--unshared"})
Utils.Debug = args.v

producerNodes = 4
apiNodes = 1
lateNodes = 1
totalNodes = producerNodes + apiNodes + lateNodes

cluster = Cluster(unshared=args.unshared, keepRunning=args.leave_running, keepLogs=args.keep_logs)
walletMgr = WalletMgr(True, port=args.wallet_port)
testSuccessful = False
results = []

# ---- settings of this branch: blocks per producer turn (config::producer_repetitions) and the signature type
# indices (the variant order of fc::crypto::signature). alcor-chain: 30 blocks of 0.2 s per turn; EM and ED keys
# come before the post-quantum keys.
REPS = 30
SIG_TYPES = {"SIG_K1_": 0, "SIG_R1_": 1, "SIG_WA_": 2, "SIG_EM_": 3, "SIG_ED_": 4, "SIG_MLDSA65_": 5,
             "SIG_SLHDSA128S_": 6, "SIG_FNDSA512_": 7, "SIG_FNDSA1024_": 8, "SIG_MLDSA44_": 9,
             "SIG_MLDSA87_": 10}
# ----
TYPE_NAMES = {SIG_TYPES["SIG_K1_"]: "K1", SIG_TYPES["SIG_MLDSA65_"]: "ML-DSA-65",
              SIG_TYPES["SIG_SLHDSA128S_"]: "SLH-DSA-SHA2-128s", SIG_TYPES["SIG_FNDSA512_"]: "FN-DSA-512",
              SIG_TYPES["SIG_FNDSA1024_"]: "FN-DSA-1024", SIG_TYPES["SIG_MLDSA44_"]: "ML-DSA-44",
              SIG_TYPES["SIG_MLDSA87_"]: "ML-DSA-87"}
K1 = SIG_TYPES["SIG_K1_"]
ROUND = REPS * producerNodes   # blocks in one production round


def check(name, ok, detail=""):
    results.append((name, bool(ok)))
    Print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" -- {detail}" if detail else ""))
    return bool(ok)


def cleos(node, *a, ok=True):
    cmd = ([Utils.EosClientPath] + node.endpointArgs.split() + walletMgr.getWalletEndpointArgs().split()
           + Utils.MiscEosClientArgs.split() + list(a))
    p = subprocess.run(cmd, capture_output=True, text=True)
    if ok and p.returncode != 0:
        raise RuntimeError(f"cleos {' '.join(a)[:200]} failed: {p.stderr[-600:]} {p.stdout[-600:]}")
    return p


def create_key(kind):
    # a throwaway key pair for this test network. This script does not print the private key, but it goes on the
    # nodeos command line (--signature-provider), which the test harness prints and writes to each node's start.cmd
    p = subprocess.run([Utils.EosClientPath, "create", "key", "--key-type", kind, "--to-console"],
                       capture_output=True, text=True, check=True)
    found = {}
    for line in p.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            found[k.strip()] = v.strip()
    return found["Public key"], found["Private key"]


def sig_type(s):
    for prefix, t in SIG_TYPES.items():
        if s.startswith(prefix):
            return t
    return -1


def block(node, num):
    return json.loads(cleos(node, "get", "block", str(num)).stdout)


def sig_types(blk):
    # producer signature, then the additional signatures: get block shows the additional block signatures extension
    # (block extension 2) as "additional_signatures": {"signatures": [...]} (abi_serializer.hpp)
    types = [sig_type(blk["producer_signature"])]
    types += [sig_type(s) for s in blk.get("additional_signatures", {}).get("signatures", [])]
    return sorted(types)


def schedule(node):
    return node.processUrllibRequest("chain", "get_producer_schedule")["payload"]


def authority(keys, threshold=1):
    return ["block_signing_authority_v0", {"threshold": threshold, "keys": [{"key": k, "weight": 1} for k in keys]}]


def schedule_keys(sched):
    return {p["producer_name"]: sorted(k["key"] for k in p["authority"][1]["keys"]) for p in sched["producers"]}


def wait_active(node, want, timeout=240):
    end = time.time() + timeout
    while time.time() < end:
        active = schedule(node)["active"]
        if schedule_keys(active) == want:
            return active
        time.sleep(1)
    return None


def log_point(node):
    # (last irreversible block, block log size): the block log holds the irreversible blocks
    path = node.data_dir / "blocks" / "blocks.log"
    for _ in range(10):
        lib = node.getIrreversibleBlockNum()
        size = path.stat().st_size
        if node.getIrreversibleBlockNum() == lib:
            return lib, size
        time.sleep(0.1)
    return lib, size


def bytes_per_block(node, nblocks):
    lib0, size0 = log_point(node)
    node.waitForBlock(lib0 + nblocks, timeout=nblocks, blockType=BlockType.lib)
    lib1, size1 = log_point(node)
    return (size1 - size0) / max(lib1 - lib0, 1), lib1 - lib0


def wasm_setprods():
    # apply(receiver, code, action): require_auth(receiver); set_proposed_producers_ex(1, action data)
    def leb(n):
        out = b""
        while True:
            b, n = n & 0x7f, n >> 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out

    def vec(items):
        return leb(len(items)) + b"".join(items)

    def s(x):
        return leb(len(x)) + x.encode()

    def sec(i, payload):
        return bytes([i]) + leb(len(payload)) + payload

    types = vec([b"\x60\x01\x7e\x00",                  # (i64)
                 b"\x60\x00\x01\x7f",                  # () -> i32
                 b"\x60\x02\x7f\x7f\x01\x7f",          # (i32 i32) -> i32
                 b"\x60\x03\x7e\x7f\x7f\x01\x7e",      # (i64 i32 i32) -> i64
                 b"\x60\x03\x7e\x7e\x7e\x00"])         # (i64 i64 i64)
    imports = vec([s("env") + s("require_auth") + b"\x00\x00",
                   s("env") + s("action_data_size") + b"\x00\x01",
                   s("env") + s("read_action_data") + b"\x00\x02",
                   s("env") + s("set_proposed_producers_ex") + b"\x00\x03"])
    body = (b"\x01\x01\x7f"                          # one i32 local
            b"\x20\x00\x10\x00"                      # require_auth(receiver)
            b"\x10\x01\x21\x03"                      # n = action_data_size()
            b"\x41\x10\x20\x03\x10\x02\x1a"          # read_action_data(16, n)
            b"\x42\x01\x41\x10\x20\x03\x10\x03\x1a"  # set_proposed_producers_ex(1, 16, n)
            b"\x0b")
    return (b"\x00asm\x01\x00\x00\x00" + sec(1, types) + sec(2, imports) + sec(3, vec([b"\x04"]))
            + sec(5, vec([b"\x00\x01"])) + sec(7, vec([s("apply") + b"\x00\x04"])) + sec(10, vec([leb(len(body)) + body])))


ABI = {
    "version": "eosio::abi/1.1",
    "types": [],
    "structs": [
        {"name": "key_weight", "base": "", "fields": [{"name": "key", "type": "public_key"}, {"name": "weight", "type": "uint16"}]},
        {"name": "block_signing_authority_v0", "base": "",
         "fields": [{"name": "threshold", "type": "uint32"}, {"name": "keys", "type": "key_weight[]"}]},
        {"name": "producer_authority", "base": "",
         "fields": [{"name": "producer_name", "type": "name"}, {"name": "authority", "type": "block_signing_authority"}]},
        {"name": "setprods", "base": "", "fields": [{"name": "schedule", "type": "producer_authority[]"}]},
    ],
    "actions": [{"name": "setprods", "type": "setprods", "ricardian_contract": ""}],
    "tables": [], "ricardian_clauses": [], "error_messages": [], "abi_extensions": [],
    "variants": [{"name": "block_signing_authority", "types": ["block_signing_authority_v0"]}],
}

try:
    TestHelper.printSystemInfo("BEGIN")
    cluster.setWalletMgr(walletMgr)

    # node -> (label, [(key type, ...)], threshold); a threshold above the number of new keys adds the node's K1 key
    plan = {0: ("FN-DSA-512", ["FNDSA512"], 1), 1: ("FN-DSA-1024", ["FNDSA1024"], 1), 2: ("ML-DSA-65", ["MLDSA65"], 1),
            3: ("K1, ML-DSA-44 and ML-DSA-87, all required", ["MLDSA44", "MLDSA87"], 3)}
    new_keys = {i: [create_key(k) for k in kinds] for i, (_, kinds, _) in plan.items()}
    specific = {i: " ".join(f"--signature-provider {pub}=KEY:{priv}" for pub, priv in ks) for i, ks in new_keys.items()}
    if cluster.launch(pnodes=producerNodes, totalNodes=totalNodes, totalProducers=producerNodes, unstartedNodes=lateNodes,
                      loadSystemContract=False, activateIF=True, biosFinalizer=False,
                      specificExtraNodeosArgs=specific) is False:
        Utils.errorExit("Failed to stand up the cluster.")
    cluster.validateAccounts(None)
    cluster.biosNode.kill(signal.SIGTERM)
    cluster.waitOnClusterSync(blockAdvancing=5)

    prods = [cluster.getNode(i) for i in range(producerNodes)]
    api = cluster.getNode(producerNodes)
    started = prods + [api]

    # ---- 1. the features are active on every node
    def active_features(node):
        fs = node.processUrllibRequest("chain", "get_activated_protocol_features", {"limit": 100})["payload"]["activated_protocol_features"]
        return {spec["value"] for f in fs for spec in f["specification"] if spec["name"] == "builtin_feature_codename"}

    wanted = ["SAVANNA", "PQ_KEYS", "PQ_FNDSA_PRESTANDARD", "PQ_BLOCK_SIGNING_KEYS"]
    for i, n in enumerate(started):
        active = active_features(n)
        check(f"node {i}: {', '.join(wanted)} active", all(w in active for w in wanted),
              "" if all(w in active for w in wanted) else f"missing {[w for w in wanted if w not in active]}")

    # ---- 2. K1 schedule as launched; bytes per block with K1 producer signatures
    k1_sched = schedule(api)["active"]
    k1_keys = schedule_keys(k1_sched)
    names = [p.producerName for p in prods]
    check(f"producers {', '.join(names)} on K1 keys, version {k1_sched['version']}",
          sorted(k1_keys) == sorted(names) and all(len(v) == 1 and (v[0].startswith("EOS") or v[0].startswith("PUB_K1_"))
                                                     for v in k1_keys.values()))
    k1_bpb, k1_n = bytes_per_block(api, 2 * ROUND)
    Print(f"K1 producer signatures: {k1_bpb:.0f} bytes per block in the block log ({k1_n} blocks)")

    # ---- 3. a privileged contract that hands its action data to set_proposed_producers_ex
    walletMgr.create("pq")
    setter_key = cleos(api, "wallet", "create_key", "-n", "pq", "K1").stdout.split('"')[1]
    cleos(api, "create", "account", "eosio", "pqprodset", setter_key, setter_key)
    api.waitForHeadToAdvance(2)
    wasm_path = api.data_dir / "pqprodset.wasm"
    abi_path = api.data_dir / "pqprodset.abi"
    wasm_path.write_bytes(wasm_setprods())
    abi_path.write_text(json.dumps(ABI))
    cleos(api, "set", "code", "pqprodset", str(wasm_path), "-p", "pqprodset@active")
    cleos(api, "set", "abi", "pqprodset", str(abi_path), "-p", "pqprodset@active")
    cleos(api, "push", "action", "eosio", "setpriv", json.dumps(["pqprodset", 1]), "-p", "eosio@active")
    api.waitForHeadToAdvance(2)

    def set_schedule(entries):
        data = {"schedule": [{"producer_name": n, "authority": authority(keys, thr)} for n, keys, thr in entries]}
        return cleos(api, "push", "action", "pqprodset", "setprods", json.dumps(data), "-p", "pqprodset@active", "-j")

    # ---- 4. the post-quantum schedule
    entries, want_keys, want_types = [], {}, {}
    for i, p in enumerate(prods):
        label, kinds, thr = plan[i]
        keys = [pub for pub, _ in new_keys[i]] + (k1_keys[p.producerName] if thr > len(kinds) else [])
        entries.append((p.producerName, keys, thr))
        want_keys[p.producerName] = sorted(keys)
        want_types[p.producerName] = sorted([SIG_TYPES["SIG_" + k + "_"] for k in kinds] + ([K1] if thr > len(kinds) else []))
    entries.sort()
    set_schedule(entries)
    pq_sched = wait_active(api, want_keys)
    check("post-quantum schedule active", pq_sched is not None,
          f"version {pq_sched['version']}" if pq_sched else json.dumps(schedule_keys(schedule(api)["active"]))[:300])
    switch_head = api.getHeadBlockNum()
    api.waitForBlock(switch_head + 2 * ROUND, timeout=2 * ROUND, blockType=BlockType.head)

    def check_blocks(first, last, expect, what):
        seen, wrong = {}, {}
        for num in range(first, last + 1):
            b = block(api, num)
            p, types = b["producer"], sig_types(b)
            seen[p] = seen.get(p, 0) + 1
            if p in expect and types != expect[p]:
                wrong.setdefault(p, []).append((num, types))
        for n, types in sorted(expect.items()):
            bad = wrong.get(n, [])
            check(f"{what}: {n} signs with {' + '.join(TYPE_NAMES.get(t, str(t)) for t in types)}",
                  seen.get(n, 0) >= REPS // 2 and not bad,
                  f"{seen.get(n, 0)} blocks" + (f", {len(bad)} wrong, first {bad[:3]}" if bad else ""))
        return seen

    # the first blocks after the switch may still be in the old round; look at the last full round and a half
    last = api.getHeadBlockNum()
    check_blocks(last - ROUND - ROUND // 2, last, want_types, "post-quantum schedule")
    lib = api.getIrreversibleBlockNum()
    check(f"finality goes on: last irreversible block {lib} past the switch at {switch_head}", lib > switch_head + ROUND)
    pq_bpb, pq_n = bytes_per_block(api, 2 * ROUND)
    Print(f"post-quantum producer signatures: {pq_bpb:.0f} bytes per block in the block log ({pq_n} blocks)")

    def same_chain(nodes, num, what):
        ids = {block(n, num)["id"] for n in nodes}
        return check(f"{what}: block {num} has the same id on {len(nodes)} nodes", len(ids) == 1)

    target = api.getHeadBlockNum()
    # (not timeout=60: waitForObj raises at exactly 60 s instead of returning False)
    all_lib = all(n.waitForBlock(target, timeout=90, blockType=BlockType.lib) for n in started)
    check(f"block {target} final on all {len(started)} nodes", all_lib)
    same_chain(started, target, "all nodes")

    # ---- 5. a producer restarts and signs with its post-quantum key again
    restarted = prods[0]
    restarted.kill(signal.SIGTERM)
    time.sleep(2)
    check(f"producer node 0 ({restarted.producerName}) restarts", restarted.relaunch())
    after = api.getHeadBlockNum()
    api.waitForBlock(after + 2 * ROUND, timeout=2 * ROUND + 30)
    mine = [b for b in (block(api, num) for num in range(after, api.getHeadBlockNum() + 1))
            if b["producer"] == restarted.producerName]
    check(f"{restarted.producerName} produces again after the restart, signing with FN-DSA-512",
          len(mine) >= REPS // 2 and all(sig_types(b) == want_types[restarted.producerName] for b in mine),
          f"{len(mine)} blocks")

    # ---- 6. the non-producing node replays its block log and checks every producer signature
    api.kill(signal.SIGTERM)
    time.sleep(2)
    check("node 4 restarts with --replay-blockchain --force-all-checks", api.relaunch(chainArg="--replay-blockchain --force-all-checks"))
    head = prods[1].getHeadBlockNum()
    check("node 4 is back at the head after the replay, and that block is final",
          api.waitForBlock(head, timeout=120, blockType=BlockType.lib))
    same_chain([prods[1], api], head, "replayed node against a producer")

    # ---- 7. a node that was not there syncs everything from genesis
    cluster.launchUnstarted(lateNodes)
    late = cluster.getNodes()[-1]
    target = prods[1].getHeadBlockNum()
    check("late node syncs from genesis past the switch", late.waitForBlock(target, timeout=240, blockType=BlockType.lib))
    same_chain([prods[1], late], target, "late node against a producer")
    same_chain([prods[1], late], switch_head + ROUND, "late node against a producer")

    # ---- 8. back to the K1 keys the producers started with
    set_schedule(sorted((n, keys, 1) for n, keys in k1_keys.items()))
    back = wait_active(api, k1_keys)
    check("K1 schedule active again", back is not None, f"version {back['version']}" if back else "")
    back_head = api.getHeadBlockNum()
    api.waitForBlock(back_head + ROUND + ROUND // 2, timeout=ROUND + 60)
    last = api.getHeadBlockNum()
    check_blocks(last - ROUND, last, {n: [K1] for n in names}, "back on K1")
    lib = api.getIrreversibleBlockNum()
    check(f"finality goes on after going back: last irreversible block {lib}", lib > back_head)
    final = prods[1].getHeadBlockNum()
    all_lib = all(n.waitForBlock(final, timeout=90, blockType=BlockType.lib) for n in started + [late])
    check(f"block {final} final on all {len(started) + 1} nodes", all_lib)
    same_chain(started + [late], final, "all nodes at the end")

    Print(f"== bytes per block in the block log (empty blocks, 4 finalizers): K1 {k1_bpb:.0f}, "
          f"post-quantum schedule {pq_bpb:.0f} (+{pq_bpb - k1_bpb:.0f})")
    passed = sum(ok for _, ok in results)
    Print(f"{passed}/{len(results)} checks passed")
    testSuccessful = passed == len(results)
finally:
    TestHelper.shutdown(cluster, walletMgr, testSuccessful=testSuccessful, dumpErrorDetails=args.dump_error_details)

exit(0 if testSuccessful else 1)
