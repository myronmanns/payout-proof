"""Zero-knowledge proof that hidden transactions and mixed-tier fees sum to a public bank payout."""
import hashlib, json, secrets, sys, time
from coincurve import PrivateKey, PublicKey

# secp256k1 group order q
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
N_BITS = 32
G = PublicKey.from_secret((1).to_bytes(32, "big"))


def hash_to_point(tag: bytes) -> PublicKey:
    """Nothing-up-my-sleeve generator H via try-and-increment SHA-256."""
    ctr = 0
    while True:
        h = hashlib.sha256(tag + ctr.to_bytes(4, "big")).digest()
        for prefix in (b"\x02", b"\x03"):
            try:
                return PublicKey(prefix + h)
            except Exception:
                pass
        ctr += 1


H = hash_to_point(b"ReconLab-Pedersen-H-v1")


def mul_point(P: PublicKey, s: int) -> PublicKey:
    s %= Q
    if s == 0:
        raise ValueError("scalar 0")
    return P.multiply(s.to_bytes(32, "big"))


def neg_point(P: PublicKey) -> PublicKey:
    return mul_point(P, Q - 1)


def add_points(*pts: PublicKey) -> PublicKey:
    return PublicKey.combine_keys(list(pts))


def commit(v: int, r: int) -> PublicKey:
    """Pedersen commitment C = v*G + r*H (v >= 0)."""
    v_mod = v % Q
    rH = mul_point(H, r)
    return rH if v_mod == 0 else add_points(mul_point(G, v_mod), rH)


def challenge(*items: bytes) -> int:
    h = hashlib.sha256(b"ReconLab-ZK-v1" + b"".join(items)).digest()
    return int.from_bytes(h, "big") % Q


# Clean CDS94 OR-proof transmitting (c0, c1, z0, z1) so verifier reconstructs A0, A1 and checks c0 + c1 == H(...)
def prove_bit(b: int, r: int, C_bit: PublicKey, ctx: bytes) -> dict:
    assert b in (0, 1)
    k = secrets.randbelow(Q - 1) + 1
    sim_c = secrets.randbelow(Q)
    sim_z = secrets.randbelow(Q - 1) + 1
    C_bytes = C_bit.format(compressed=True)

    if b == 0:
        A0 = mul_point(H, k)
        C1 = add_points(C_bit, neg_point(G))
        A1 = add_points(mul_point(H, sim_z), neg_point(mul_point(C1, sim_c)))
        c = challenge(ctx, C_bytes, A0.format(True), A1.format(True))
        c0 = (c - sim_c) % Q
        c1 = sim_c
        z0 = (k + c0 * r) % Q
        z1 = sim_z
    else:
        A0 = add_points(mul_point(H, sim_z), neg_point(mul_point(C_bit, sim_c)))
        A1 = mul_point(H, k)
        c = challenge(ctx, C_bytes, A0.format(True), A1.format(True))
        c0 = sim_c
        c1 = (c - sim_c) % Q
        z0 = sim_z
        z1 = (k + c1 * r) % Q

    return {"C": C_bytes.hex(), "c0": hex(c0), "c1": hex(c1), "z0": hex(z0), "z1": hex(z1)}


def verify_bit(proof: dict, ctx: bytes) -> bool:
    try:
        C_bit = PublicKey(bytes.fromhex(proof["C"]))
        c0 = int(proof["c0"], 16) % Q
        c1 = int(proof["c1"], 16) % Q
        z0 = int(proof["z0"], 16) % Q
        z1 = int(proof["z1"], 16) % Q
        A0 = mul_point(H, z0) if c0 == 0 else add_points(mul_point(H, z0), neg_point(mul_point(C_bit, c0)))
        C1 = add_points(C_bit, neg_point(G))
        A1 = mul_point(H, z1) if c1 == 0 else add_points(mul_point(H, z1), neg_point(mul_point(C1, c1)))
        c = challenge(ctx, C_bit.format(True), A0.format(True), A1.format(True))
        return (c0 + c1) % Q == c
    except Exception:
        return False


def prove_range(v: int, n_bits: int, ctx: bytes, r_fixed: int | None = None) -> tuple[PublicKey, int, list[dict]]:
    """Commit to 0 <= v < 2^n_bits and return (C, r, bit_proofs)."""
    if not (0 <= v < (1 << n_bits)):
        raise ValueError(f"v={v} out of [0, 2^{n_bits})")
    if r_fixed is None:
        rs = [secrets.randbelow(Q - 1) + 1 for _ in range(n_bits)]
        r_total = sum((rs[j] << j) for j in range(n_bits)) % Q
    else:
        rs = [secrets.randbelow(Q - 1) + 1 for _ in range(n_bits - 1)]
        partial = sum((rs[j] << j) for j in range(n_bits - 1)) % Q
        r_last = ((r_fixed - partial) * pow(1 << (n_bits - 1), -1, Q)) % Q
        if r_last == 0:
            return prove_range(v, n_bits, ctx, r_fixed)
        rs.append(r_last)
        r_total = r_fixed % Q
    bits = []
    for j in range(n_bits):
        bj = (v >> j) & 1
        Cj = commit(bj, rs[j])
        bits.append(prove_bit(bj, rs[j], Cj, ctx + j.to_bytes(1, "big")))
    C = commit(v, r_total)
    return C, r_total, bits


def verify_range(C_hex: str, bits: list[dict], n_bits: int, ctx: bytes) -> bool:
    if len(bits) != n_bits:
        return False
    try:
        C = PublicKey(bytes.fromhex(C_hex))
        weighted = []
        for j, bp in enumerate(bits):
            if not verify_bit(bp, ctx + j.to_bytes(1, "big")):
                return False
            Cj = PublicKey(bytes.fromhex(bp["C"]))
            weighted.append(mul_point(Cj, 1 << j))
        return add_points(*weighted).format(True) == C.format(True)
    except Exception:
        return False


def prove_range32(v: int, ctx: bytes) -> tuple[PublicKey, int, list[dict]]:
    return prove_range(v, N_BITS, ctx)


def verify_range32(C_hex: str, bits: list[dict], ctx: bytes) -> bool:
    return verify_range(C_hex, bits, N_BITS, ctx)


def prove_payout(pos_vals: list[int], fee_vals: list[int], payout: int, ctx: bytes = b"payout") -> dict:
    """Prove sum(pos_vals) - sum(fee_vals) == payout, with all amounts in [0, 2^32) hidden."""
    assert sum(pos_vals) - sum(fee_vals) == payout
    pos_items, fee_items = [], []
    r_net = 0
    for i, v in enumerate(pos_vals):
        C, r, bits = prove_range32(v, ctx + b"P" + i.to_bytes(2, "big"))
        pos_items.append({"C": C.format(True).hex(), "bits": bits})
        r_net = (r_net + r) % Q
    for i, f in enumerate(fee_vals):
        C, r, bits = prove_range32(f, ctx + b"F" + i.to_bytes(2, "big"))
        fee_items.append({"C": C.format(True).hex(), "bits": bits})
        r_net = (r_net - r) % Q
    return {"payout": payout, "pos": pos_items, "fees": fee_items, "R": hex(r_net)}


def verify_payout(proof: dict, ctx: bytes = b"payout") -> bool:
    try:
        payout = int(proof["payout"])
        R = int(proof["R"], 16) % Q
        if R == 0 or not proof["pos"]:
            return False
        terms = []
        for i, item in enumerate(proof["pos"]):
            if not verify_range32(item["C"], item["bits"], ctx + b"P" + i.to_bytes(2, "big")):
                return False
            terms.append(PublicKey(bytes.fromhex(item["C"])))
        for i, item in enumerate(proof["fees"]):
            if not verify_range32(item["C"], item["bits"], ctx + b"F" + i.to_bytes(2, "big")):
                return False
            terms.append(neg_point(PublicKey(bytes.fromhex(item["C"]))))
        lhs = add_points(*terms)
        rhs = commit(payout, R)
        return lhs.format(True) == rhs.format(True)
    except Exception:
        return False


def prove_payout_with_fees(pos_vals: list[int], fee_vals: list[int], payout: int, bps: int, fixed_cents: int, ctx: bytes = b"payout_fee") -> dict:
    """Prove sum(pos_vals) - sum(fee_vals) == payout AND each fee_i = round(bps*v_i/10000) + fixed_cents."""
    assert len(pos_vals) == len(fee_vals)
    assert sum(pos_vals) - sum(fee_vals) == payout
    pos_items, fee_items, fee_rate_proofs = [], [], []
    r_net = 0
    for i, (v, f) in enumerate(zip(pos_vals, fee_vals)):
        Cv, rv, bv = prove_range(v, N_BITS, ctx + b"P" + i.to_bytes(2, "big"))
        Cf, rf, bf = prove_range(f, N_BITS, ctx + b"F" + i.to_bytes(2, "big"))
        pos_items.append({"C": Cv.format(True).hex(), "bits": bv})
        fee_items.append({"C": Cf.format(True).hex(), "bits": bf})
        r_net = (r_net + rv - rf) % Q
        e = 10000 * f - bps * v - 10000 * fixed_cents + 5000
        re = (10000 * rf - bps * rv) % Q
        _, _, be_lo = prove_range(e, 14, ctx + b"EL" + i.to_bytes(2, "big"), r_fixed=re)
        _, _, be_hi = prove_range(10000 - e, 14, ctx + b"EH" + i.to_bytes(2, "big"), r_fixed=(-re) % Q)
        fee_rate_proofs.append({"e_lo": be_lo, "e_hi": be_hi})
    return {"payout": payout, "bps": bps, "fixed_cents": fixed_cents,
            "pos": pos_items, "fees": fee_items, "fee_rate_proofs": fee_rate_proofs, "R": hex(r_net)}


def verify_payout_with_fees(proof: dict, ctx: bytes = b"payout_fee") -> bool:
    if not verify_payout(proof, ctx):
        return False
    try:
        bps, fixed = int(proof["bps"]), int(proof["fixed_cents"])
        pos, fees, frp = proof["pos"], proof["fees"], proof["fee_rate_proofs"]
        if len(pos) != len(fees) or len(pos) != len(frp):
            return False
        shift = 5000 - 10000 * fixed
        for i, (pi, fi, rp) in enumerate(zip(pos, fees, frp)):
            Cv = PublicKey(bytes.fromhex(pi["C"]))
            Cf = PublicKey(bytes.fromhex(fi["C"]))
            # Ce = 10000*Cf - bps*Cv + (5000 - 10000*fixed)*G
            parts = [mul_point(Cf, 10000), neg_point(mul_point(Cv, bps))]
            if shift > 0:
                parts.append(mul_point(G, shift))
            elif shift < 0:
                parts.append(neg_point(mul_point(G, -shift)))
            Ce = add_points(*parts)
            Ce_hi = add_points(mul_point(G, 10000), neg_point(Ce))
            if not verify_range(Ce.format(True).hex(), rp["e_lo"], 14, ctx + b"EL" + i.to_bytes(2, "big")):
                return False
            if not verify_range(Ce_hi.format(True).hex(), rp["e_hi"], 14, ctx + b"EH" + i.to_bytes(2, "big")):
                return False
        return True
    except Exception:
        return False


def _ce_pair(Cv: PublicKey, Cf: PublicKey, bps: int, fixed: int) -> tuple[PublicKey, PublicKey]:
    shift = 5000 - 10000 * fixed
    parts = [mul_point(Cf, 10000), neg_point(mul_point(Cv, bps))]
    if shift > 0:
        parts.append(mul_point(G, shift))
    elif shift < 0:
        parts.append(neg_point(mul_point(G, -shift)))
    Ce = add_points(*parts)
    return Ce, add_points(mul_point(G, 10000), neg_point(Ce))


def _prep_real_tier(val: int, r_fixed: int, n_bits: int = 14) -> tuple[list[dict], list[bytes]]:
    rs = [secrets.randbelow(Q - 1) + 1 for _ in range(n_bits - 1)]
    partial = sum((rs[j] << j) for j in range(n_bits - 1)) % Q
    r_last = ((r_fixed - partial) * pow(1 << (n_bits - 1), -1, Q)) % Q
    if r_last == 0:
        return _prep_real_tier(val, r_fixed, n_bits)
    rs.append(r_last)
    state, transcript = [], []
    for j in range(n_bits):
        bj = (val >> j) & 1
        Cj = commit(bj, rs[j])
        k = secrets.randbelow(Q - 1) + 1
        sim_c = secrets.randbelow(Q)
        sim_z = secrets.randbelow(Q - 1) + 1
        if bj == 0:
            A0 = mul_point(H, k)
            A1 = add_points(mul_point(H, sim_z), neg_point(mul_point(add_points(Cj, neg_point(G)), sim_c)))
        else:
            A0 = add_points(mul_point(H, sim_z), neg_point(mul_point(Cj, sim_c)))
            A1 = mul_point(H, k)
        transcript.extend([Cj.format(True), A0.format(True), A1.format(True)])
        state.append((bj, rs[j], Cj, k, sim_c, sim_z))
    return state, transcript


def _finish_real_tier(state: list, tier_c: int) -> list[dict]:
    out = []
    for bj, rj, Cj, k, sim_c, sim_z in state:
        c_real = (tier_c - sim_c) % Q
        z_real = (k + c_real * rj) % Q
        c0, c1, z0, z1 = (c_real, sim_c, z_real, sim_z) if bj == 0 else (sim_c, c_real, sim_z, z_real)
        out.append({"C": Cj.format(True).hex(), "c0": hex(c0), "c1": hex(c1), "z0": hex(z0), "z1": hex(z1)})
    return out


def _sim_tier(C_target: PublicKey, tier_c: int, n_bits: int = 14) -> tuple[list[dict], list[bytes]]:
    Cs, weighted = [], []
    for j in range(n_bits - 1):
        Cj = mul_point(H, secrets.randbelow(Q - 1) + 1)
        Cs.append(Cj); weighted.append(mul_point(Cj, 1 << j))
    rem = add_points(C_target, neg_point(add_points(*weighted)))
    Cs.append(mul_point(rem, pow(1 << (n_bits - 1), -1, Q)))
    out, transcript = [], []
    for Cj in Cs:
        c0 = secrets.randbelow(Q)
        c1 = (tier_c - c0) % Q
        z0 = secrets.randbelow(Q - 1) + 1
        z1 = secrets.randbelow(Q - 1) + 1
        A0 = mul_point(H, z0) if c0 == 0 else add_points(mul_point(H, z0), neg_point(mul_point(Cj, c0)))
        C1 = add_points(Cj, neg_point(G))
        A1 = mul_point(H, z1) if c1 == 0 else add_points(mul_point(H, z1), neg_point(mul_point(C1, c1)))
        transcript.extend([Cj.format(True), A0.format(True), A1.format(True)])
        out.append({"C": Cj.format(True).hex(), "c0": hex(c0), "c1": hex(c1), "z0": hex(z0), "z1": hex(z1)})
    return out, transcript


def prove_payout_multitier(pos_vals: list[int], fee_vals: list[int], payout: int, tiers: list[tuple[int, int]], ctx: bytes = b"mtier") -> dict:
    """Prove sum(pos_vals)-sum(fee_vals)==payout AND each (v_i,f_i) matches at least one tier in tiers."""
    assert len(tiers) == 2 and sum(pos_vals) - sum(fee_vals) == payout
    pos_items, fee_items, or_proofs = [], [], []
    r_net = 0
    for i, (v, f) in enumerate(zip(pos_vals, fee_vals)):
        Cv, rv, bv = prove_range(v, N_BITS, ctx + b"P" + i.to_bytes(2, "big"))
        Cf, rf, bf = prove_range(f, N_BITS, ctx + b"F" + i.to_bytes(2, "big"))
        pos_items.append({"C": Cv.format(True).hex(), "bits": bv})
        fee_items.append({"C": Cf.format(True).hex(), "bits": bf})
        r_net = (r_net + rv - rf) % Q
        es = [10000 * f - b * v - 10000 * fx + 5000 for b, fx in tiers]
        t_star = 0 if 0 <= es[0] <= 10000 else 1
        assert 0 <= es[t_star] <= 10000, f"txn {i} matches neither tier"
        re_star = (10000 * rf - tiers[t_star][0] * rv) % Q
        c_sim = secrets.randbelow(Q)
        st_lo, tr_lo = _prep_real_tier(es[t_star], re_star)
        st_hi, tr_hi = _prep_real_tier(10000 - es[t_star], (-re_star) % Q)
        Ce_other, Ce_hi_other = _ce_pair(Cv, Cf, *tiers[1 - t_star])
        sim_lo, tr_slo = _sim_tier(Ce_other, c_sim)
        sim_hi, tr_shi = _sim_tier(Ce_hi_other, c_sim)
        tr_all = (tr_lo + tr_hi, tr_slo + tr_shi) if t_star == 0 else (tr_slo + tr_shi, tr_lo + tr_hi)
        c = challenge(ctx, b"OR", i.to_bytes(2, "big"), *tr_all[0], *tr_all[1])
        c_real = (c - c_sim) % Q
        real_lo, real_hi = _finish_real_tier(st_lo, c_real), _finish_real_tier(st_hi, c_real)
        branches = ([{"lo": real_lo, "hi": real_hi}, {"lo": sim_lo, "hi": sim_hi}] if t_star == 0
                    else [{"lo": sim_lo, "hi": sim_hi}, {"lo": real_lo, "hi": real_hi}])
        c_tiers = [c_real, c_sim] if t_star == 0 else [c_sim, c_real]
        or_proofs.append({"c_tiers": [hex(x) for x in c_tiers], "branches": branches})
    return {"payout": payout, "tiers": tiers, "pos": pos_items, "fees": fee_items, "or_proofs": or_proofs, "R": hex(r_net)}


def _check_branch(bits: list[dict], C_target: PublicKey, tier_c: int, n_bits: int = 14) -> list[bytes] | None:
    if len(bits) != n_bits:
        return None
    weighted, tr = [], []
    for j, bp in enumerate(bits):
        Cj = PublicKey(bytes.fromhex(bp["C"]))
        c0 = int(bp["c0"], 16) % Q; c1 = int(bp["c1"], 16) % Q
        if (c0 + c1) % Q != tier_c:
            return None
        z0 = int(bp["z0"], 16) % Q; z1 = int(bp["z1"], 16) % Q
        A0 = mul_point(H, z0) if c0 == 0 else add_points(mul_point(H, z0), neg_point(mul_point(Cj, c0)))
        C1 = add_points(Cj, neg_point(G))
        A1 = mul_point(H, z1) if c1 == 0 else add_points(mul_point(H, z1), neg_point(mul_point(C1, c1)))
        weighted.append(mul_point(Cj, 1 << j))
        tr.extend([Cj.format(True), A0.format(True), A1.format(True)])
    if add_points(*weighted).format(True) != C_target.format(True):
        return None
    return tr


def verify_payout_multitier(proof: dict, ctx: bytes = b"mtier") -> bool:
    if not verify_payout(proof, ctx):
        return False
    try:
        tiers = proof["tiers"]
        if len(tiers) != 2:
            return False
        for i, (pi, fi, op) in enumerate(zip(proof["pos"], proof["fees"], proof["or_proofs"])):
            Cv = PublicKey(bytes.fromhex(pi["C"]))
            Cf = PublicKey(bytes.fromhex(fi["C"]))
            c_tiers = [int(x, 16) % Q for x in op["c_tiers"]]
            trs = []
            for t in range(2):
                Ce, Ce_hi = _ce_pair(Cv, Cf, tiers[t][0], tiers[t][1])
                tr_lo = _check_branch(op["branches"][t]["lo"], Ce, c_tiers[t])
                tr_hi = _check_branch(op["branches"][t]["hi"], Ce_hi, c_tiers[t])
                if tr_lo is None or tr_hi is None:
                    return False
                trs.append(tr_lo + tr_hi)
            c = challenge(ctx, b"OR", i.to_bytes(2, "big"), *trs[0], *trs[1])
            if (c_tiers[0] + c_tiers[1]) % Q != c:
                return False
        return True
    except Exception:
        return False


def batch_merkle_root(batch_id: str, pos_cs: list[str], fee_cs: list[str]) -> bytes:
    """Compute SHA-256 Merkle root over all (index, C_v, C_f) leaves in the settlement batch."""
    assert len(pos_cs) == len(fee_cs) and len(pos_cs) > 0
    nodes = [
        hashlib.sha256(f"{batch_id}|{i}|{cv}|{cf}".encode()).digest()
        for i, (cv, cf) in enumerate(zip(pos_cs, fee_cs))
    ]
    while len(nodes) > 1:
        if len(nodes) % 2 == 1:
            nodes.append(nodes[-1])
        nodes = [hashlib.sha256(nodes[i] + nodes[i + 1]).digest() for i in range(0, len(nodes), 2)]
    return nodes[0]


def sign_batch(sk: PrivateKey, batch_id: str, pos_cs: list[str], fee_cs: list[str], payout: int) -> dict:
    """Issuer/oracle signs (batch_id, n_txns, merkle_root, payout) without seeing plaintext amounts."""
    root = batch_merkle_root(batch_id, pos_cs, fee_cs)
    msg = f"{batch_id}|{len(pos_cs)}|{root.hex()}|{payout}".encode()
    return {"batch_id": batch_id, "n_txns": len(pos_cs), "merkle_root": root.hex(), "sig": sk.sign(msg).hex()}


def verify_authenticated_batch(proof: dict, issuer_pk: PublicKey, ctx: bytes = b"mtier") -> bool:
    """Verify authenticity (issuer signature), completeness (exact Merkle root & count), balance, and 2-tier fees."""
    try:
        auth = proof["batch_auth"]
        pos_cs = [x["C"] for x in proof["pos"]]
        fee_cs = [x["C"] for x in proof["fees"]]
        if len(pos_cs) != auth["n_txns"] or len(fee_cs) != auth["n_txns"]:
            return False
        root = batch_merkle_root(auth["batch_id"], pos_cs, fee_cs)
        if root.hex() != auth["merkle_root"]:
            return False
        msg = f"{auth['batch_id']}|{auth['n_txns']}|{root.hex()}|{proof['payout']}".encode()
        if not issuer_pk.verify(bytes.fromhex(auth["sig"]), msg):
            return False
        return verify_payout_multitier(proof, ctx)
    except Exception:
        return False


def main():
    # 1. Adversarial tests
    p_valid = prove_payout([12500, 34000, 8950], [200, 501, 150], 54599)
    assert verify_payout(p_valid), "Valid proof failed!"

    p_bad_sum = json.loads(json.dumps(p_valid))
    p_bad_sum["payout"] += 1
    assert not verify_payout(p_bad_sum), "Wrong payout accepted!"

    p_bad_c = json.loads(json.dumps(p_valid))
    p_bad_c["pos"][0]["C"] = mul_point(G, 999).format(True).hex()
    assert not verify_payout(p_bad_c), "Tampered commitment accepted!"

    r1, r2 = secrets.randbelow(Q - 1) + 1, secrets.randbelow(Q - 1) + 1
    C1, C2 = commit(54599 + 100, r1), commit(Q - 100, r2)
    p_overflow = {
        "payout": 54599,
        "pos": [{"C": C1.format(True).hex(), "bits": p_valid["pos"][0]["bits"]},
                {"C": C2.format(True).hex(), "bits": p_valid["pos"][1]["bits"]}],
        "fees": [],
        "R": hex((r1 + r2) % Q),
    }
    assert not verify_payout(p_overflow), "Overflow attack accepted!"
    print("Adversarial tests (balance): 3/3 REJECTED as expected.")

    # 2. Synthetic Stripe/Adyen-style fee-netted payout benchmark (5 txns, 140 bps + 25 cents)
    txns = [4999, 12900, 2450, 8900, 15000]
    fees = [round(0.014 * v) + 25 for v in txns]
    net = sum(txns) - sum(fees)
    t0 = time.time(); pz = prove_payout_with_fees(txns, fees, net, 140, 25); t_prove = (time.time() - t0) * 1000
    t0 = time.time(); ok = verify_payout_with_fees(pz); t_ver = (time.time() - t0) * 1000
    assert ok
    kb = len(json.dumps(pz).encode()) / 1024
    print(f"Fee-netted + fee-rate proof (5 txns + 5 fees, 140bps+25c): ok={ok}, size={kb:.1f} KB, prove={t_prove:.1f} ms, verify={t_ver:.1f} ms")

    for delta, label in ((+1, "overcharge +1c"), (-1, "undercharge -1c")):
        bad_fees = list(fees); bad_fees[0] += delta
        bad_net = sum(txns) - sum(bad_fees)
        p_cheat = prove_payout(txns, bad_fees, bad_net, ctx=b"payout_fee")
        p_cheat["bps"] = 140; p_cheat["fixed_cents"] = 25
        p_cheat["fee_rate_proofs"] = pz["fee_rate_proofs"]
        assert not verify_payout_with_fees(p_cheat), f"Fee {label} accepted!"
    print("Adversarial tests (fee rate): 2/2 REJECTED as expected.")

    # 2b. Multi-tier fee OR-proof (Tier 0: 140bps+25c, Tier 1: 290bps+25c; 3 domestic + 2 international)
    tiers = [(140, 25), (290, 25)]
    mt_txns = [4999, 12900, 2450, 8900, 15000]
    mt_fees = [round(0.014 * mt_txns[0]) + 25, round(0.029 * mt_txns[1]) + 25,
               round(0.014 * mt_txns[2]) + 25, round(0.029 * mt_txns[3]) + 25,
               round(0.014 * mt_txns[4]) + 25]
    mt_net = sum(mt_txns) - sum(mt_fees)
    t0 = time.time(); pm = prove_payout_multitier(mt_txns, mt_fees, mt_net, tiers); t_mp = (time.time() - t0) * 1000
    t0 = time.time(); mok = verify_payout_multitier(pm); t_mv = (time.time() - t0) * 1000
    assert mok
    mkb = len(json.dumps(pm).encode()) / 1024
    print(f"Multi-tier OR-proof (5 txns, 2 tiers): ok={mok}, size={mkb:.1f} KB, prove={t_mp:.1f} ms, verify={t_mv:.1f} ms")

    bad_mt_fees = list(mt_fees); bad_mt_fees[0] = round(0.020 * mt_txns[0]) + 25
    bad_mt_net = sum(mt_txns) - sum(bad_mt_fees)
    p_mt_cheat = prove_payout(mt_txns, bad_mt_fees, bad_mt_net, ctx=b"mtier")
    p_mt_cheat["tiers"] = tiers; p_mt_cheat["or_proofs"] = pm["or_proofs"]
    assert not verify_payout_multitier(p_mt_cheat), "Unauthorized fee tier accepted!"
    print("Adversarial test (unauthorized fee tier): 1/1 REJECTED as expected.")

    # 3. Authenticated Merkle-batch completeness + authenticity layer
    issuer_sk = PrivateKey()
    pm["batch_auth"] = sign_batch(issuer_sk, "batch-2026-12-07", [x["C"] for x in pm["pos"]], [x["C"] for x in pm["fees"]], mt_net)
    assert verify_authenticated_batch(pm, issuer_sk.public_key), "Authenticated batch failed!"

    # Attack: omit 1 transaction (completeness failure)
    p_omit = json.loads(json.dumps(pm))
    p_omit["pos"].pop(); p_omit["fees"].pop(); p_omit["or_proofs"].pop()
    assert not verify_authenticated_batch(p_omit, issuer_sk.public_key), "Omitted txn accepted!"

    # Attack: fabricate/swap 1 transaction in the batch
    p_fab = prove_payout_multitier([10000, 12900, 2450, 8900, 15000],
                                   [round(0.014 * 10000) + 25] + mt_fees[1:],
                                   mt_net + (10000 - 4999) - (round(0.014 * 10000) - round(0.014 * 4999)), tiers)
    p_fab["batch_auth"] = pm["batch_auth"]
    assert not verify_authenticated_batch(p_fab, issuer_sk.public_key), "Fabricated txn accepted!"

    # Attack: wrong issuer key
    assert not verify_authenticated_batch(pm, PrivateKey().public_key), "Wrong issuer key accepted!"
    print("Authenticated batch + completeness tests: PASS (3/3 attacks REJECTED).")


if __name__ == "__main__":
    main()
