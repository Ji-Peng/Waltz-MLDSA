"""Gate-level Boolean circuit builder, bit-sliced evaluator, and Bristol Fashion I/O.

Wire representation inside Circuit:
  - Constant 0 is represented by the sentinel wire ID -2.
  - Constant 1 is represented by the sentinel wire ID -1.
  - Non-negative integers 0, 1, ... are real circuit wires (inputs first, then
    gate outputs in topological order).

Input bundles are tagged with an owner party in {"P0", "P1", "joint-random"}.
Output bundles are tagged with a receiver in {"P0", "P1", "both", "secret"}.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

CONST_0 = -2
CONST_1 = -1

VALID_OWNERS = ("P0", "P1", "joint-random")
VALID_RECEIVERS = ("P0", "P1", "both", "secret")


@dataclass(frozen=True)
class PortSpec:
    name: str
    width: int
    role: str  # owner for inputs, receiver for outputs
    wires: Tuple[int, ...]


class Circuit:
    """Gate-level Boolean circuit over {XOR, AND, INV} with constant folding."""

    def __init__(self, name: str = "circuit") -> None:
        self.name = name
        self.inputs: List[PortSpec] = []
        self.outputs: List[PortSpec] = []
        self._input_map: Dict[str, PortSpec] = {}
        self._output_map: Dict[str, PortSpec] = {}
        # Gate tuple: (op, in0, in1_or_-1, out_wire)
        # op is "XOR", "AND", or "INV"
        self.gates: List[Tuple[str, int, int, int]] = []
        self._next_wire: int = 0
        self._and_count: int = 0
        self._xor_count: int = 0
        self._inv_count: int = 0
        # Phase tracking: list of (phase_name, start_and, end_and)
        self._phases: List[Tuple[str, int, int]] = []
        self._active_phase: Optional[Tuple[str, int]] = None
        # Wire multiplicative depth (inputs and constants have depth 0)
        self._depth: List[int] = []
        # Negation map for exact INV folding: _neg[w] = inv(w) if already built
        self._neg: Dict[int, int] = {CONST_0: CONST_1, CONST_1: CONST_0}
        # Structural hash-consing for XOR and AND gates within a circuit
        self._xor_cache: Dict[Tuple[int, int], int] = {}
        self._and_cache: Dict[Tuple[int, int], int] = {}

    @property
    def num_wires(self) -> int:
        return self._next_wire

    @property
    def and_count(self) -> int:
        return self._and_count

    @property
    def xor_count(self) -> int:
        return self._xor_count

    @property
    def inv_count(self) -> int:
        return self._inv_count

    @property
    def total_gates(self) -> int:
        return len(self.gates)

    @property
    def and_depth(self) -> int:
        if not self._depth:
            return 0
        return max(self._depth)

    def start_phase(self, label: str) -> None:
        if self._active_phase is not None:
            self.end_phase()
        self._active_phase = (label, self._and_count)

    def end_phase(self) -> None:
        if self._active_phase is not None:
            label, start = self._active_phase
            self._phases.append((label, start, self._and_count))
            self._active_phase = None

    def phase_and_counts(self) -> Dict[str, int]:
        if self._active_phase is not None:
            self.end_phase()
        out: Dict[str, int] = {}
        for label, s, e in self._phases:
            out[label] = out.get(label, 0) + (e - s)
        return out

    def add_input(self, name: str, width: int, owner: str) -> List[int]:
        if owner not in VALID_OWNERS:
            raise ValueError(f"Invalid owner {owner!r}; expected one of {VALID_OWNERS}")
        if name in self._input_map:
            raise ValueError(f"Duplicate input name {name!r}")
        if self.gates:
            raise RuntimeError("All inputs must be declared before adding gates")
        wires = tuple(range(self._next_wire, self._next_wire + width))
        self._next_wire += width
        self._depth.extend([0] * width)
        port = PortSpec(name=name, width=width, role=owner, wires=wires)
        self.inputs.append(port)
        self._input_map[name] = port
        return list(wires)

    def add_output(self, name: str, wires: Sequence[int], receiver: str) -> None:
        if receiver not in VALID_RECEIVERS:
            raise ValueError(f"Invalid receiver {receiver!r}; expected one of {VALID_RECEIVERS}")
        if name in self._output_map:
            raise ValueError(f"Duplicate output name {name!r}")
        port = PortSpec(name=name, width=len(wires), role=receiver, wires=tuple(wires))
        self.outputs.append(port)
        self._output_map[name] = port

    def const(self, bit: int) -> int:
        return CONST_1 if (bit & 1) else CONST_0

    def inv(self, a: int) -> int:
        if a in self._neg:
            return self._neg[a]
        out = self._next_wire
        self._next_wire += 1
        self.gates.append(("INV", a, -1, out))
        self._inv_count += 1
        self._depth.append(self._depth[a])
        self._neg[a] = out
        self._neg[out] = a
        return out

    def xor(self, a: int, b: int) -> int:
        if a == CONST_0:
            return b
        if b == CONST_0:
            return a
        if a == CONST_1:
            return self.inv(b)
        if b == CONST_1:
            return self.inv(a)
        if a == b:
            return CONST_0
        if self._neg.get(a) == b:
            return CONST_1
        key = (a, b) if a < b else (b, a)
        if key in self._xor_cache:
            return self._xor_cache[key]
        out = self._next_wire
        self._next_wire += 1
        self.gates.append(("XOR", a, b, out))
        self._xor_count += 1
        self._depth.append(max(self._depth[a], self._depth[b]))
        self._xor_cache[key] = out
        return out

    def and_(self, a: int, b: int) -> int:
        if a == CONST_0 or b == CONST_0:
            return CONST_0
        if a == CONST_1:
            return b
        if b == CONST_1:
            return a
        if a == b:
            return a
        if self._neg.get(a) == b:
            return CONST_0
        key = (a, b) if a < b else (b, a)
        if key in self._and_cache:
            return self._and_cache[key]
        out = self._next_wire
        self._next_wire += 1
        self.gates.append(("AND", a, b, out))
        self._and_count += 1
        self._depth.append(max(self._depth[a], self._depth[b]) + 1)
        self._and_cache[key] = out
        return out

    def or_(self, a: int, b: int) -> int:
        if a == CONST_1 or b == CONST_1:
            return CONST_1
        if a == CONST_0:
            return b
        if b == CONST_0:
            return a
        if a == b:
            return a
        if self._neg.get(a) == b:
            return CONST_1
        return self.inv(self.and_(self.inv(a), self.inv(b)))

    def and_tree(self, wires: Sequence[int]) -> int:
        """Balanced binary AND tree (k - 1 AND gates for k wires)."""
        if not wires:
            return CONST_1
        cur = list(wires)
        while len(cur) > 1:
            nxt = []
            for i in range(0, len(cur), 2):
                if i + 1 < len(cur):
                    nxt.append(self.and_(cur[i], cur[i + 1]))
                else:
                    nxt.append(cur[i])
            cur = nxt
        return cur[0]

    def or_tree(self, wires: Sequence[int]) -> int:
        """Balanced binary OR tree (k - 1 AND gates for k wires)."""
        if not wires:
            return CONST_0
        return self.inv(self.and_tree([self.inv(w) for w in wires]))

    def xor_all(self, wires: Sequence[int]) -> int:
        acc = CONST_0
        for w in wires:
            acc = self.xor(acc, w)
        return acc

    def inputs_by_owner(self, owner: str) -> List[PortSpec]:
        return [p for p in self.inputs if p.role == owner]

    def outputs_by_receiver(self, receiver: str) -> List[PortSpec]:
        return [p for p in self.outputs if p.role == receiver]

    # ------------------------------------------------------------------
    # Bit-sliced evaluation (Python big-int SIMD over arbitrary lanes)
    # ------------------------------------------------------------------

    def eval_bitsliced(
        self,
        input_bitplanes: Dict[str, List[int]],
        num_lanes: int,
    ) -> Dict[str, List[int]]:
        """Evaluate the circuit on `num_lanes` inputs simultaneously.

        Each entry in `input_bitplanes[name]` is a list of `width` non-negative
        Python ints, where bit `k` of `input_bitplanes[name][j]` is bit `j` of
        input `name` in lane `k` (0 <= k < num_lanes).
        """
        mask = (1 << num_lanes) - 1
        vals = [0] * self._next_wire
        for port in self.inputs:
            planes = input_bitplanes[port.name]
            if len(planes) != port.width:
                raise ValueError(
                    f"Input {port.name!r} expects {port.width} bitplanes, got {len(planes)}"
                )
            for w, p in zip(port.wires, planes):
                vals[w] = p & mask

        for op, a, b, out in self.gates:
            if op == "XOR":
                vals[out] = vals[a] ^ vals[b]
            elif op == "AND":
                vals[out] = vals[a] & vals[b]
            else:  # INV
                vals[out] = vals[a] ^ mask

        out_planes: Dict[str, List[int]] = {}
        for port in self.outputs:
            res = []
            for w in port.wires:
                if w == CONST_0:
                    res.append(0)
                elif w == CONST_1:
                    res.append(mask)
                else:
                    res.append(vals[w])
            out_planes[port.name] = res
        return out_planes

    def eval_one(self, inputs: Dict[str, int]) -> Dict[str, int]:
        """Evaluate the circuit on a single integer value per input port."""
        bitplanes: Dict[str, List[int]] = {}
        for port in self.inputs:
            v = inputs[port.name]
            bitplanes[port.name] = [(v >> i) & 1 for i in range(port.width)]
        out_planes = self.eval_bitsliced(bitplanes, 1)
        result: Dict[str, int] = {}
        for port in self.outputs:
            acc = 0
            for i, b in enumerate(out_planes[port.name]):
                if b & 1:
                    acc |= 1 << i
            result[port.name] = acc
        return result

    # ------------------------------------------------------------------
    # Bristol Fashion export
    # ------------------------------------------------------------------

    def to_bristol_lines(self) -> Tuple[List[str], Dict[str, object]]:
        """Compile to standard Bristol Fashion lines plus metadata dict.

        In Bristol Fashion:
          - Wires 0 .. total_in - 1 are the input wires in port order.
          - Wires total_wires - total_out .. total_wires - 1 are the output
            wires in port order.
          - Gates use only XOR, AND, INV (no constant sentinels).
        """
        total_in = sum(p.width for p in self.inputs)
        if total_in == 0:
            raise ValueError("Bristol Fashion export requires at least one input wire")

        gates = list(self.gates)
        next_wire = self._next_wire
        zero_wire: Optional[int] = None
        one_wire: Optional[int] = None

        def get_zero() -> int:
            nonlocal zero_wire, next_wire
            if zero_wire is None:
                zero_wire = next_wire
                next_wire += 1
                gates.append(("XOR", 0, 0, zero_wire))
            return zero_wire

        def get_one() -> int:
            nonlocal one_wire, next_wire
            if one_wire is None:
                z = get_zero()
                one_wire = next_wire
                next_wire += 1
                gates.append(("INV", z, -1, one_wire))
            return one_wire

        # Flatten requested outputs and map every output into distinct trailing
        # wire indices [out_base .. out_base + total_out - 1] using free XOR/INV.
        flat_out_src: List[int] = []
        for port in self.outputs:
            for w in port.wires:
                if w == CONST_0:
                    flat_out_src.append(get_zero())
                elif w == CONST_1:
                    flat_out_src.append(get_one())
                else:
                    flat_out_src.append(w)

        total_out = len(flat_out_src)
        z = get_zero()
        out_wires: List[int] = []
        for src in flat_out_src:
            dst = next_wire
            next_wire += 1
            gates.append(("XOR", src, z, dst))
            out_wires.append(dst)

        assert out_wires == list(range(next_wire - total_out, next_wire))

        and_cnt = sum(1 for g in gates if g[0] == "AND")
        xor_cnt = sum(1 for g in gates if g[0] == "XOR")
        inv_cnt = sum(1 for g in gates if g[0] == "INV")
        assert and_cnt == self._and_count

        lines: List[str] = []
        lines.append(f"{len(gates)} {next_wire}")
        in_widths = " ".join(str(p.width) for p in self.inputs)
        lines.append(f"{len(self.inputs)} {in_widths}")
        out_widths = " ".join(str(p.width) for p in self.outputs)
        lines.append(f"{len(self.outputs)} {out_widths}")
        lines.append("")
        for op, a, b, out in gates:
            if op == "INV":
                lines.append(f"1 1 {a} {out} INV")
            else:
                lines.append(f"2 1 {a} {b} {out} {op}")

        meta: Dict[str, object] = {
            "name": self.name,
            "num_gates": len(gates),
            "num_wires": next_wire,
            "and_count": and_cnt,
            "xor_count": xor_cnt,
            "inv_count": inv_cnt,
            "and_depth": self.and_depth,
            "phase_and_counts": self.phase_and_counts(),
            "inputs": [
                {"name": p.name, "width": p.width, "owner": p.role}
                for p in self.inputs
            ],
            "outputs": [
                {"name": p.name, "width": p.width, "receiver": p.role}
                for p in self.outputs
            ],
        }
        return lines, meta

    def write_bristol(self, path: Path, meta_path: Optional[Path] = None) -> Dict[str, object]:
        lines, meta = self.to_bristol_lines()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        if meta_path is not None:
            meta_path.parent.mkdir(parents=True, exist_ok=True)
            meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        return meta


class BristolCircuit:
    """Standalone parser and bit-sliced evaluator for Bristol Fashion netlists."""

    def __init__(
        self,
        num_wires: int,
        input_widths: List[int],
        output_widths: List[int],
        gates: List[Tuple[str, int, int, int]],
    ) -> None:
        self.num_wires = num_wires
        self.input_widths = input_widths
        self.output_widths = output_widths
        self.gates = gates
        self.and_count = sum(1 for g in gates if g[0] == "AND")
        self.xor_count = sum(1 for g in gates if g[0] == "XOR")
        self.inv_count = sum(1 for g in gates if g[0] == "INV")

    @classmethod
    def from_file(cls, path: Path) -> "BristolCircuit":
        raw_lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        num_gates_hdr, num_wires = map(int, raw_lines[0].split())
        in_hdr = list(map(int, raw_lines[1].split()))
        out_hdr = list(map(int, raw_lines[2].split()))
        assert in_hdr[0] == len(in_hdr) - 1
        assert out_hdr[0] == len(out_hdr) - 1
        input_widths = in_hdr[1:]
        output_widths = out_hdr[1:]
        gates: List[Tuple[str, int, int, int]] = []
        for ln in raw_lines[3:]:
            toks = ln.split()
            op = toks[-1]
            if op == "INV":
                assert toks[0] == "1" and toks[1] == "1"
                gates.append(("INV", int(toks[2]), -1, int(toks[3])))
            elif op in ("XOR", "AND"):
                assert toks[0] == "2" and toks[1] == "1"
                gates.append((op, int(toks[2]), int(toks[3]), int(toks[4])))
            else:
                raise ValueError(f"Unsupported gate op {op!r}")
        assert len(gates) == num_gates_hdr
        return cls(num_wires, input_widths, output_widths, gates)

    def eval_bitsliced(
        self, input_groups: Sequence[Sequence[int]], num_lanes: int
    ) -> List[List[int]]:
        mask = (1 << num_lanes) - 1
        vals = [0] * self.num_wires
        idx = 0
        for w_expected, group in zip(self.input_widths, input_groups):
            assert len(group) == w_expected
            for p in group:
                vals[idx] = p & mask
                idx += 1
        for op, a, b, out in self.gates:
            if op == "XOR":
                vals[out] = vals[a] ^ vals[b]
            elif op == "AND":
                vals[out] = vals[a] & vals[b]
            else:
                vals[out] = vals[a] ^ mask
        total_out = sum(self.output_widths)
        out_base = self.num_wires - total_out
        out_groups: List[List[int]] = []
        pos = out_base
        for w in self.output_widths:
            out_groups.append(vals[pos : pos + w])
            pos += w
        return out_groups


def pack_bitplanes(values: Sequence[int], width: int) -> List[int]:
    """Pack a sequence of integer values into `width` bitplane integers."""
    # Faster chunked packing using binary reduction for large sequences.
    n = len(values)
    if n == 0:
        return [0] * width
    # Build bytes per bitplane or shift-accumulate in small blocks for speed.
    block = 256
    planes: List[List[int]] = [[] for _ in range(width)]
    for start in range(0, n, block):
        chunk = values[start : start + block]
        for b in range(width):
            acc = 0
            shift = 0
            for v in chunk:
                if (v >> b) & 1:
                    acc |= 1 << shift
                shift += 1
            planes[b].append(acc)
    out: List[int] = []
    for b in range(width):
        # Assemble blocks via binary tree to avoid O(n^2) bigint shifts
        parts = planes[b]
        stride = block
        while len(parts) > 1:
            nxt = []
            for i in range(0, len(parts), 2):
                if i + 1 < len(parts):
                    nxt.append(parts[i] | (parts[i + 1] << stride))
                else:
                    nxt.append(parts[i])
            parts = nxt
            stride <<= 1
        out.append(parts[0])
    return out


def unpack_bitplanes(planes: Sequence[int], num_lanes: int) -> List[int]:
    """Unpack `width` bitplane integers into a list of `num_lanes` integers."""
    width = len(planes)
    out = [0] * num_lanes
    # Chunked extraction in 64-lane words avoids O(n^2) right shifts on big ints.
    chunk = 64
    mask64 = (1 << chunk) - 1
    p_cur = list(planes)
    for base in range(0, num_lanes, chunk):
        cnt = min(chunk, num_lanes - base)
        words = [p & mask64 for p in p_cur]
        p_cur = [p >> chunk for p in p_cur]
        for b in range(width):
            w = words[b]
            if not w:
                continue
            bit = 1 << b
            while w:
                lsb = w & -w
                lane = lsb.bit_length() - 1
                if lane < cnt:
                    out[base + lane] |= bit
                w ^= lsb
    return out
