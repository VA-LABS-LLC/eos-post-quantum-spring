#!/usr/bin/env python3

import base64
import json
import os
import signal
import subprocess
import time

from TestHarness import Cluster, TestHelper, Utils, WalletMgr
from TestHarness.Node import BlockType

###############################################################
# pq_finalizer_keys_multinode_test
#
#  Post-quantum finalizer keys (PQ_FINALIZER_KEYS, prototype of option A in docs/pq_finalizers_design.md) on a
#  network of several nodes.
#
#  Four producer/finalizer nodes, one non-producing node, and one node that joins at the end and syncs from
#  genesis. Each finalizer node gets one post-quantum key of each key type used (PQ_CHECKED; by default FN-DSA-512,
#  FN-DSA-1024, ML-DSA-65, ML-DSA-44 and ML-DSA-87) through finalizer-pq-key in its config.ini. A privileged contract hands its action data to
#  set_finalizers format 1; the policy goes through those key types in turn, with a BLS-only policy (the bios
#  setfinalizer action, format 0) between two of them, since a finalizer keeps its post-quantum key while a policy
#  that names it is active or pending.
#  For each key type: the policy becomes active on every node, finality goes on, the bytes
#  per block (growth of the block log) and the distance from head to last irreversible block. Under FN-DSA-512 a
#  finalizer node restarts and its votes count again (another finalizer is then stopped, and finality goes on only
#  with the restarted one's votes). Then the non-producing node replays its block log with --force-all-checks,
#  checking every QC, and the late node syncs all of it.
#  SLH-DSA-SHA2-128s is not a finalizer key type: in the first runs (2026-12-17) its 1.3 s signatures stopped
#  finality at 0.5 s blocks.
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

# (label, cleos key type, pq_fin_key_type)
KINDS = [("FN-DSA-512", "FNDSA512", 0), ("FN-DSA-1024", "FNDSA1024", 1), ("ML-DSA-65", "MLDSA65", 2),
         ("ML-DSA-44", "MLDSA44", 4), ("ML-DSA-87", "MLDSA87", 5),
         # candidates, measurement only (PQ_CANDIDATES)
         ("MAYO-1", "MAYO1", 6), ("MAYO-2", "MAYO2", 7)]
BY_KIND = {k[1]: k for k in KINDS}
# PQ_CHECKED: the key types checked in turn; PQ_MEASURED: the one measured at the end (nothing checked after it)
CHECKED = [BY_KIND[k] for k in os.environ.get("PQ_CHECKED", "FNDSA512,FNDSA1024,MLDSA65,MLDSA44,MLDSA87").split(",")]
_measured = os.environ.get("PQ_MEASURED", "")   # empty: none
MEASURED = BY_KIND[_measured] if _measured else None
USED = CHECKED + ([MEASURED] if MEASURED else [])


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


def create_pq_key(kind):
    # a throwaway key for this test network: (private key, whole public key as PQFIN_<TYPE>_<hex>). This script does
    # not print the private key; it goes into the node's config.ini
    p = subprocess.run([Utils.EosClientPath, "create", "key", "--key-type", kind, "--to-console"],
                       capture_output=True, text=True, check=True)
    found = {}
    for line in p.stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            found[k.strip()] = v.strip()
    return found["Private key"], found["Finalizer key"]


def bls_bytes(pub):
    # PUB_BLS_<base64url of the 96-byte affine key and a 4-byte checksum>
    data = pub[len("PUB_BLS_"):]
    raw = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    assert len(raw) == 100, len(raw)
    return raw[:96].hex()


def finalizer_info(node):
    return node.processUrllibRequest("chain", "get_finalizer_info")["payload"]


def active_pq_type(node):
    # the key type of the active policy's post-quantum keys, None for a BLS-only policy
    keys = finalizer_info(node)["active_finalizer_policy"].get("pq_keys", [])
    return keys[0]["type"] if keys else None


def wait_policy(node, pq_type, timeout=240):
    end = time.time() + timeout
    while time.time() < end:
        info = finalizer_info(node)
        if active_pq_type(node) == pq_type and not info.get("pending_finalizer_policy"):
            return info["active_finalizer_policy"]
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


def finality_lag(node, samples=20):
    lags = []
    for _ in range(samples):
        info = node.getInfo()
        lags.append(info["head_block_num"] - info["last_irreversible_block_num"])
        time.sleep(0.5)
    return sum(lags) / len(lags), max(lags)


def wasm_setfin():
    # apply(receiver, code, action): require_auth(receiver); set_finalizers(1, action data)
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
                 b"\x60\x03\x7e\x7f\x7f\x00",          # (i64 i32 i32)
                 b"\x60\x03\x7e\x7e\x7e\x00"])         # (i64 i64 i64)
    imports = vec([s("env") + s("require_auth") + b"\x00\x00",
                   s("env") + s("action_data_size") + b"\x00\x01",
                   s("env") + s("read_action_data") + b"\x00\x02",
                   s("env") + s("set_finalizers") + b"\x00\x03"])
    body = (b"\x01\x01\x7f"                          # one i32 local
            b"\x20\x00\x10\x00"                      # require_auth(receiver)
            b"\x10\x01\x21\x03"                      # n = action_data_size()
            b"\x41\x10\x20\x03\x10\x02\x1a"          # read_action_data(16, n)
            b"\x42\x01\x41\x10\x20\x03\x10\x03"      # set_finalizers(1, 16, n)
            b"\x0b")
    return (b"\x00asm\x01\x00\x00\x00" + sec(1, types) + sec(2, imports) + sec(3, vec([b"\x04"]))
            + sec(5, vec([b"\x00\x04"])) + sec(7, vec([s("apply") + b"\x00\x04"])) + sec(10, vec([leb(len(body)) + body])))


ABI = {
    "version": "eosio::abi/1.1",
    "types": [],
    "structs": [
        {"name": "pq_key", "base": "", "fields": [{"name": "type", "type": "uint8"}, {"name": "data", "type": "bytes"}]},
        {"name": "finalizer", "base": "",
         "fields": [{"name": "description", "type": "string"}, {"name": "weight", "type": "uint64"},
                    {"name": "public_key", "type": "bytes"}, {"name": "pq_public_key", "type": "pq_key"}]},
        {"name": "setfin", "base": "",
         "fields": [{"name": "threshold", "type": "uint64"}, {"name": "finalizers", "type": "finalizer[]"}]},
    ],
    "actions": [{"name": "setfin", "type": "setfin", "ricardian_contract": ""}],
    "tables": [], "ricardian_clauses": [], "error_messages": [], "abi_extensions": [], "variants": [],
}

try:
    TestHelper.printSystemInfo("BEGIN")
    cluster.setWalletMgr(walletMgr)

    if cluster.launch(pnodes=producerNodes, totalNodes=totalNodes, totalProducers=producerNodes, unstartedNodes=lateNodes,
                      loadSystemContract=False, activateIF=True, biosFinalizer=False) is False:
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

    wanted = ["SAVANNA", "PQ_KEYS", "PQ_FNDSA_PRESTANDARD", "PQ_FINALIZER_KEYS"]
    if any(t >= 6 for _, _, t in USED):
        wanted += ["PQ_MLDSA44", "PQ_MLDSA87", "PQ_CANDIDATES"]
    for i, n in enumerate(started):
        active = active_features(n)
        check(f"node {i}: {', '.join(wanted)} active", all(w in active for w in wanted),
              "" if all(w in active for w in wanted) else f"missing {[w for w in wanted if w not in active]}")

    # ---- 2. BLS-only policy as launched: bytes per block and finality lag
    bls_policy = wait_policy(api, None)
    check("BLS-only policy active as launched", bls_policy is not None and len(bls_policy["finalizers"]) == producerNodes)
    measured = {}
    bpb, n = bytes_per_block(api, 60)
    lag = finality_lag(api)
    measured["BLS only"] = (bpb, lag)
    Print(f"BLS only: {bpb:.0f} bytes per block in the block log ({n} blocks), head - LIB {lag[0]:.1f} on average, {lag[1]} at most")

    # ---- 3. five post-quantum keys for each finalizer node, in its config.ini; restart the nodes one by one
    pq = {}    # (node index, kind) -> whole public key (hex)
    for i, p in enumerate(prods):
        bls_pub = p.keys[0].blspubkey
        lines = []
        for label, kind, t in USED:
            priv, fin_key = create_pq_key(kind)
            prefix = f"PQFIN_{kind}_"
            assert fin_key.startswith(prefix), fin_key[:40]
            pq[(i, kind)] = fin_key[len(prefix):]
            lines.append(f"finalizer-pq-key = {bls_pub}=KEY:{priv}\n")
        with open(p.config_dir / "config.ini", "a") as f:
            f.writelines(lines)
        p.kill(signal.SIGTERM)
        time.sleep(2)
        check(f"finalizer node {i} restarts with {len(USED)} post-quantum keys", p.relaunch())
        p.waitForHeadToAdvance(3)
    head = api.getHeadBlockNum()
    check("finality goes on after the restarts", api.waitForBlock(head, timeout=60, blockType=BlockType.lib))

    # ---- 4. the privileged contract for set_finalizers format 1
    walletMgr.create("pq")
    setter_key = cleos(api, "wallet", "create_key", "-n", "pq", "K1").stdout.split('"')[1]
    cleos(api, "create", "account", "eosio", "pqfinset", setter_key, setter_key)
    api.waitForHeadToAdvance(2)
    wasm_path = api.data_dir / "pqfinset.wasm"
    abi_path = api.data_dir / "pqfinset.abi"
    wasm_path.write_bytes(wasm_setfin())
    abi_path.write_text(json.dumps(ABI))
    cleos(api, "set", "code", "pqfinset", str(wasm_path), "-p", "pqfinset@active")
    cleos(api, "set", "abi", "pqfinset", str(abi_path), "-p", "pqfinset@active")
    cleos(api, "push", "action", "eosio", "setpriv", json.dumps(["pqfinset", 1]), "-p", "eosio@active")
    api.waitForHeadToAdvance(2)

    def set_pq_policy(kind, t):
        data = {"threshold": producerNodes * 2 // 3 + 1,
                "finalizers": [{"description": p.producerName, "weight": 1, "public_key": bls_bytes(p.keys[0].blspubkey),
                                "pq_public_key": {"type": t, "data": pq[(i, kind)]}} for i, p in enumerate(prods)]}
        path = api.data_dir / f"setfin-{kind}.json"
        path.write_text(json.dumps(data))
        return cleos(api, "push", "action", "pqfinset", "setfin", str(path), "-p", "pqfinset@active", "-j")

    def set_bls_policy():
        return cluster.setFinalizers(prods, node=api)

    # ---- 5. each key type in turn
    switch_heads = {}
    for k, (label, kind, t) in enumerate(CHECKED):
        if k > 0:
            set_bls_policy()
            check(f"back to a BLS-only policy before {label}", wait_policy(api, None) is not None)
        set_pq_policy(kind, t)
        active = wait_policy(api, t)
        ok = active is not None and [x["data"] for x in active["pq_keys"]] == [pq[(i, kind)] for i in range(producerNodes)]
        check(f"{label}: policy active with the four finalizers' keys", ok,
              f"generation {active['generation']}" if active else "")
        switch_heads[kind] = api.getHeadBlockNum()
        # the others may be a block behind the API node
        same = all(wait_policy(n, t) is not None for n in started)
        check(f"{label}: every node has the same active policy", same)
        lib0 = api.getIrreversibleBlockNum()
        bpb, n = bytes_per_block(api, 60)
        lag = finality_lag(api)
        measured[label] = (bpb, lag)
        check(f"{label}: finality goes on", api.getIrreversibleBlockNum() >= lib0 + 50,
              f"{bpb:.0f} bytes per block ({n} blocks), head - LIB {lag[0]:.1f} on average, {lag[1]} at most")

        if kind == "FNDSA512":
            # ---- 6. a finalizer restarts; its votes count again: with another finalizer stopped, finality needs it
            restarted, stopped = prods[0], prods[1]
            restarted.kill(signal.SIGTERM)
            time.sleep(2)
            check(f"{label}: finalizer node 0 restarts", restarted.relaunch())
            restarted.waitForHeadToAdvance(3)
            stopped.kill(signal.SIGTERM)
            lib1 = api.getIrreversibleBlockNum()
            moved = api.waitForBlock(lib1 + 24, timeout=60, blockType=BlockType.lib)
            check(f"{label}: with node 1 stopped, finality goes on (needs the votes of the restarted node 0)", moved)
            check(f"{label}: finalizer node 1 restarts", stopped.relaunch())
            stopped.waitForHeadToAdvance(3)

    # ---- 7. back to BLS only
    set_bls_policy()
    check("back to a BLS-only policy at the end", wait_policy(api, None) is not None)

    def same_chain(nodes, num, what):
        ids = {n.processUrllibRequest("chain", "get_block", {"block_num_or_id": num})["payload"]["id"] for n in nodes}
        return check(f"{what}: block {num} has the same id on {len(nodes)} nodes", len(ids) == 1)

    # ---- 8. the non-producing node replays its block log, checking every QC
    api.kill(signal.SIGTERM)
    time.sleep(2)
    check("node 4 restarts with --replay-blockchain --force-all-checks", api.relaunch(chainArg="--replay-blockchain --force-all-checks"))
    head = prods[2].getHeadBlockNum()
    check("node 4 is back at the head after the replay, and that block is final",
          api.waitForBlock(head, timeout=180, blockType=BlockType.lib))
    same_chain([prods[2], api], head, "replayed node against a producer")

    # ---- 9. a node that was not there syncs everything from genesis
    cluster.launchUnstarted(lateNodes)
    late = cluster.getNodes()[-1]
    target = prods[2].getHeadBlockNum()
    check(f"late node syncs from genesis through the {len(CHECKED)} post-quantum policies",
          late.waitForBlock(target, timeout=300, blockType=BlockType.lib))
    for kind, h in switch_heads.items():
        same_chain([prods[2], late], h, f"late node against a producer under {kind}")

    # ---- 10. the measured type, if any (PQ_MEASURED); nothing is checked after this
    if MEASURED:
        label, kind, t = MEASURED
        lib0, head0, t0 = api.getIrreversibleBlockNum(), api.getHeadBlockNum(), time.time()
        set_pq_policy(kind, t)
        pending_at = active_at = None
        lib_samples = []
        while time.time() - t0 < 180:
            info = finalizer_info(api)
            if pending_at is None and (info.get("pending_finalizer_policy") or active_pq_type(api) == t):
                pending_at = time.time() - t0
            if active_at is None and active_pq_type(api) == t:
                active_at = time.time() - t0
            lib_samples.append((time.time() - t0, api.getIrreversibleBlockNum()))
            time.sleep(2)
        i = api.getInfo()
        Print(f"[INFO] {label}: pending after {pending_at and round(pending_at)} s, active after "
              f"{active_at and round(active_at)} s (of 180 s); LIB {lib0} -> {i['last_irreversible_block_num']}, "
              f"head {head0} -> {i['head_block_num']}, head - LIB {i['head_block_num'] - i['last_irreversible_block_num']} at the end")
        Print(f"[INFO] {label}: LIB every 20 s: {[l for _, l in lib_samples][::10]}")

    Print("== bytes per block in the block log (empty blocks, 4 finalizers) and head - LIB:")
    base = measured["BLS only"][0]
    for label, (bpb, lag) in measured.items():
        Print(f"   {label:18s} {bpb:8.0f} bytes (+{bpb - base:.0f}), head - LIB {lag[0]:.1f} on average, {lag[1]} at most")
    passed = sum(ok for _, ok in results)
    Print(f"{passed}/{len(results)} checks passed")
    testSuccessful = passed == len(results)
finally:
    TestHelper.shutdown(cluster, walletMgr, testSuccessful=testSuccessful, dumpErrorDetails=args.dump_error_details)

exit(0 if testSuccessful else 1)
