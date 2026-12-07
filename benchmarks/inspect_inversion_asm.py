"""Catalog one emitted LLVM assembly function; this is not a CT proof.
Usage: python benchmarks/inspect_inversion_asm.py <assembly.s> [fe_inv_chain]
Reports branch contexts for human review, named calls, direct stack allocation,
and scalar zero stores. Does not infer register taint or total call-chain stack.
"""
import argparse
from collections import Counter
import hashlib
from pathlib import Path
import re

parser = argparse.ArgumentParser()
parser.add_argument("assembly", type=Path)
parser.add_argument("function", nargs="?", default="fe_inv_chain")
args = parser.parse_args()
lines = args.assembly.read_text(encoding="utf-8").splitlines()
start = next(i for i, line in enumerate(lines)
             if re.fullmatch(r"_RN\w*" + re.escape(args.function) + r":", line))
end = next(i for i in range(start, len(lines)) if re.fullmatch(r"\.Lfunc_end\d+:", lines[i]))
body = lines[start:end + 1]
print("symbol:", lines[start], "lines:", start + 1, end + 1)
print("body_sha256:", hashlib.sha256(("\n".join(body) + "\n").encode()).hexdigest())
print("direct_allocations:", [line.strip() for line in body if ".seh_stackalloc" in line])
print("push_count:", sum(bool(re.match(r"\s+pushq\s", line)) for line in body))
calls = Counter(line.split()[-1] for line in body if re.match(r"\s+callq\s", line))
print("named_calls:", dict(calls))
zero_offsets = [int(match[1]) for line in body
                if (match := re.match(r"\s+movq\s+\$0,\s*(\d+)\(%rsp\)", line))]
print("scalar_zero_store_offsets:", zero_offsets)
print("indexed_addresses:", [line.strip() for line in body
      if re.search(r"\([^)]*,[^)]*,[^)]*\)", line)])
print("conditional_branch_contexts:")
for index, line in enumerate(body):
    if re.match(r"\s+j(?!mp)\w+\s", line):
        print(" | ".join(part.strip() for part in body[max(0, index - 2):index + 2]))
print("Diagnostic only: inspect loop origins and callees before CT claims.")
