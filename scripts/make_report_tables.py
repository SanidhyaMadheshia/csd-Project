"""Generate the lab report's extra tables from the result files, so every
number in paper/lab-report traces to results/.

Usage: python scripts/make_report_tables.py results/<date> [results/<older date>]
Run scripts/make_paper_tables.py first; the report also uses its output.
Writes paper/lab-report/tables/*.tex.
"""
import csv
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
res = sys.argv[1]
older = sys.argv[2] if len(sys.argv) > 2 else None
out = os.path.join(ROOT, "paper", "lab-report", "tables")
os.makedirs(out, exist_ok=True)
NL = " \\\\\n"


def write(name, text):
    with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def g(v):
    return f"{v:,.0f}".replace(",", "{,}")


def tex(s):
    for a, b in (("\\", r"\textbackslash "), ("&", r"\&"), ("%", r"\%"), ("_", r"\_"), ("#", r"\#"),
                 ("^", r"\^{}"), ("->", r"$\rightarrow$"), ("c~", r"$\tilde c$")):
        s = s.replace(a, b)
    parts = s.split("`")
    return "".join(p if i % 2 == 0 else r"\texttt{" + p + "}" for i, p in enumerate(parts))


def load(d, name):
    with open(os.path.join(d, name), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


summary = load(res, "summary.csv")
runs = load(res, "runs.csv")
by = {(r["config"], int(r["n"])): r for r in summary}
sizes = sorted({int(r["n"]) for r in summary})
A1, A2, A3 = "A1-attestation", "A2-groth16-per-op", "A3-groth16-batch"

# --- all 45 security cases (inputs and raw program output: results/security.md)
CHECKS = {
    "all checks pass": "all checks pass",
    "all checks pass; nonce 0 -> 1 on-chain": "all checks pass",
    "FIPS 204 verify": "bundler: signature",
    "FIPS 204 verify (hint decoding)": "bundler: signature",
    "FIPS 204 verify (length)": "bundler: signature",
    "FIPS 204 verify over the recomputed opHash": "bundler: signature",
    "nonce order (runs before the signature check)": "bundler: nonce",
    "chain id (runs before the signature check)": "bundler: chain id",
    "wallet address (runs before the signature check)": "bundler: wallet address",
    "key binding (runs before the signature check)": "bundler: key binding",
    "key binding": "bundler: key binding",
    "sender registered in the wallet": "bundler: registration",
    "bundler's (sender, nonce) record": "bundler: seen before",
    "on-chain nonce read by the bundler (1, not 0)": "bundler: on-chain nonce",
    "on-chain nonce": "wallet: nonce",
    "on-chain nonce (o1 already consumed in this tx)": "wallet: nonce",
    "calldata length": "wallet: length",
    "Groth16 verifier (recomputed digest differs)": "verifier: digest",
    "Groth16 verifier (pairing)": "verifier: pairing",
    "Groth16 verifier (precompile rejects the points)": "verifier: curve points",
    "Groth16 verifier (precompile: point off the curve)": "verifier: curve points",
    "Groth16 verifier (program id is fixed in the wallet)": "verifier: program id",
    "Groth16 verifier (wallet uses CHAINID)": "verifier: chain id",
    "Groth16 verifier (wallet uses ADDRESS)": "verifier: wallet address",
    "none: no on-chain check covers the signature": "no check covers it",
}
cases = json.load(open(os.path.join(ROOT, "results", "security.json"), encoding="utf-8"))
t, last = "", None
for c in cases:
    if c["category"] != last:
        if last is not None:
            t += "\\addlinespace[2pt]\n"
        n = sum(x["category"] == c["category"] for x in cases)
        t += r"\multicolumn{5}{@{}l}{\emph{" + tex(c["category"].capitalize()) + f" ({n})" + "}}" + NL
        last = c["category"]
    name = c["case"].replace("1 valid ops", "1 valid op")
    t += " & ".join([c["id"], tex(name[0].upper() + name[1:]), CHECKS[c["check"]],
                     c["expected"].split()[0], c["observed"].split()[0].rstrip(":")]) + NL
write("security_cases.tex", t)

# --- A1, A2 and A3 at every batch size, saving against the executed verifiers
with open(os.path.join(ROOT, "paper", "revised", "tables", "macros.tex"), encoding="utf-8") as fh:
    paper = dict(re.findall(r"\\newcommand\{\\(\w+)\}\{(.*)\}", fh.read()))
packed, main = float(paper["NativeExecRaw"]), float(paper["NativeExecMainRaw"])
al = ""
for n in sizes:
    f = lambda cfg, k: float(by[(cfg, n)][k])
    q = f(A3, "gas_per_op_mean")
    al += " & ".join([str(n)] + [g(f(c, "gas_per_op_mean")) for c in (A1, A2, A3)]
                     + [f"{(1 - q / packed) * 100:.1f}", f"{(1 - q / main) * 100:.1f}"]
                     + [f"{f(c, 'e2e_ms_mean'):.1f}" if c != A2 else g(f(c, "e2e_ms_mean")) for c in (A1, A2, A3)]) + NL
write("all_sizes.tex", al)

# --- main A3 table for Chapter 7 -------------------------------------------
m = ""
for n in sizes:
    r = by[(A3, n)]
    f = lambda k: float(r[k])
    m += " & ".join([str(n), g(f("gas_total_mean")), g(f("gas_per_op_mean")), f"{f('prove_ms_mean'):.1f}",
                     f"{f('verify_offchain_ms_mean'):.1f}", f"{f('verify_evm_ms_mean'):.1f}",
                     f"{f('e2e_ms_mean'):.1f} $\\pm$ {f('e2e_ms_std'):.1f}", f"{f('peak_heap_mib_max'):.1f}"]) + NL
write("a3_main.tex", m)


# --- fixed and per-operation gas (least squares over the raw runs) ---------
def fit(cfg, col):
    pts = [(int(r["n"]), float(r[col])) for r in runs if r["config"] == cfg]
    mx = sum(x for x, _ in pts) / len(pts)
    my = sum(y for _, y in pts) / len(pts)
    b = sum((x - mx) * (y - my) for x, y in pts) / sum((x - mx) ** 2 for x, _ in pts)
    a = my - b * mx
    r2 = 1 - sum((y - a - b * x) ** 2 for x, y in pts) / sum((y - my) ** 2 for _, y in pts)
    return a, b, r2, max(abs(y - a - b * x) for x, y in pts)


a3, b3, r3, worst3 = fit(A3, "gas_total")
a1, b1, r1, _ = fit(A1, "gas_total")
ca, cb, _, _ = fit(A3, "calldata_gas")
assert min(r3, r1) > 0.999999
mac = {"FixedGas": g(a3), "SlopeGas": g(b3), "FixedGasAttest": g(a1), "SlopeGasAttest": g(b1),
       "FitWorst": g(worst3), "FixedGasRaw": f"{a3:.0f}", "SlopeGasRaw": f"{b3:.0f}"}

# Split by protocol prices (Cancun). The last line is what remains.
fixed = [("Transaction base cost", 21000), ("Pairing check, 4 pairs (EIP-1108)", 45000 + 4 * 34000),
         ("5 \\texttt{ecMul} and 5 \\texttt{ecAdd}", 5 * 6150),
         ("Calldata: proof and batch size (measured)", ca)]
per = [("2 cold storage reads (key, nonce)", 4200), ("1 storage write (nonce)", 2900),
       ("Calldata: 128-byte record (measured)", cb)]
s = ""
for title, rows, total in (("Fixed, once per batch", fixed, a3), ("Per operation", per, b3)):
    s += r"\multicolumn{2}{@{}l}{\emph{" + title + "}}" + NL
    for name, v in rows:
        s += f"\\quad {name} & {g(v)}" + NL
    s += f"\\quad Hashing, memory, calls and control flow (remainder) & {g(total - sum(v for _, v in rows))}" + NL
    s += f"\\quad \\textbf{{Total from the fitted line}} & \\textbf{{{g(total)}}}" + NL
    if rows is fixed:
        s += "\\midrule\n"
write("gas_split.tex", s)

# --- where the A3 end-to-end time goes -------------------------------------
tl = ""
for n in sizes:
    r = by[(A3, n)]
    e, v, p, x = (float(r[k]) for k in ("e2e_ms_mean", "mldsa_verify_ms_mean", "prove_ms_mean", "verify_evm_ms_mean"))
    tl += f"{n},{v:.4f},{p:.4f},{x:.4f},{e - v - p - x:.4f}\n"
write("latency_split.csv", "n,mldsa,prove,evm,other\n" + tl)

# --- projected waiting time of the largest batch with a sound proof (12.4 s/op)
mac.update({"WaitOneProver": f"{sizes[-1] * 12.4 / 60:.0f}", "WaitSixteenProvers": f"{-(-sizes[-1] // 16) * 12.4 / 60:.1f}"})

# --- repeatability against an older run ------------------------------------
if older:
    old = {(r["config"], int(r["n"])): r for r in load(older, "summary.csv")}
    keys = [k for k in by if k[0] in (A1, A2, A3) and k in old]
    dg = max(abs(float(by[k]["gas_per_op_mean"]) - float(old[k]["gas_per_op_mean"])) for k in keys)
    de = [(float(by[k]["e2e_ms_mean"]) / float(old[k]["e2e_ms_mean"]) - 1) * 100 for k in keys]
    mac.update({"RepeatGas": f"{dg:.1f}", "RepeatTimeLow": f"{min(de):.0f}", "RepeatTimeHigh": f"{max(de):.0f}"})
write("macros.tex", "".join(f"\\newcommand{{\\{k}}}{{{v}}}\n" for k, v in mac.items()))
print("\n".join(f"{k} = {v}" for k, v in mac.items()))
