#!/usr/bin/env python3
"""
Deobfuscator for Grunt-style obfuscated Python scripts.
UofTCTF 2026 - Useful for both "Baby Flag Checker" and "ML Connoisseur" challenges.

This deobfuscator handles:
1. XOR-based constant obfuscation (nested function calls that evaluate to constants)
2. Control flow flattening (while True + state variable patterns)
3. Similar variable name confusion (g0GOsquiD, gOg0sQuId, etc.)
"""

import re
import ast
import sys
from typing import Dict, Any, Optional, Tuple

class GruntDeobfuscator:
    """Deobfuscator for Grunt-style Python obfuscation."""

    def __init__(self, script_path: str):
        self.script_path = script_path
        self.functions: Dict[str, Any] = {}
        self.constants: Dict[str, Any] = {}

    def load_functions(self, num_lines: int = 200) -> Dict[str, Any]:
        """Execute the first N lines to get function definitions."""
        with open(self.script_path, 'r') as f:
            lines = f.readlines()

        exec_globals = {}
        try:
            exec(''.join(lines[:num_lines]), exec_globals)
        except Exception as e:
            print(f"[!] Warning: Error executing first {num_lines} lines: {e}")

        self.functions = {k: v for k, v in exec_globals.items() if callable(v)}
        return self.functions

    def evaluate_expression(self, expr: str) -> Optional[Any]:
        """Evaluate an obfuscated expression using loaded functions."""
        try:
            return eval(expr, self.functions)
        except Exception as e:
            return None

    def simplify_xor_expression(self, code: str) -> str:
        """Replace nested XOR function calls with their computed values."""
        # Pattern for nested function calls like:
        # G0G0SQU1D(gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(a, b), ...), ...), ...)

        # Find expressions that are likely to be computed constants
        patterns = [
            # Match G0G0SQU1D(...) expressions (addition)
            r'G0G0SQU1D\([^)]+\)',
            # Match gOg0sQuId(...) expressions (XOR)
            r'gOg0sQuId\([^)]+\)',
            # Match g0GOsquiD(...) expressions (XOR)
            r'g0GOsquiD\([^)]+\)',
            # Match G0g0sQu1D_116510(...) expressions (XOR)
            r'G0g0sQu1D_116510\([^)]+\)',
        ]

        # Iteratively simplify from innermost to outermost
        max_iterations = 100
        for _ in range(max_iterations):
            made_change = False

            for pattern in patterns:
                for match in re.finditer(pattern, code):
                    expr = match.group(0)
                    result = self.evaluate_expression(expr)
                    if result is not None and isinstance(result, (int, float)):
                        code = code.replace(expr, str(result), 1)
                        made_change = True
                        break
                if made_change:
                    break

            if not made_change:
                break

        return code

    def extract_arrays(self, code: str) -> Dict[str, list]:
        """Extract and evaluate array definitions."""
        arrays = {}

        # Look for array definitions
        array_patterns = [
            (r'G0gosQu1D\s*=\s*(\[\[.+?\]\])', 'G0gosQu1D'),
            (r'sQU1D\s*=\s*(\[.+?\])', 'sQU1D'),
            (r'SqUId\s*=\s*(\[.+?\])', 'SqUId'),
        ]

        for pattern, name in array_patterns:
            match = re.search(pattern, code, re.DOTALL)
            if match:
                array_str = match.group(1)
                # Find the complete array by matching brackets
                bracket_count = 0
                end_idx = 0
                for i, c in enumerate(array_str):
                    if c == '[':
                        bracket_count += 1
                    elif c == ']':
                        bracket_count -= 1
                        if bracket_count == 0:
                            end_idx = i + 1
                            break
                array_str = array_str[:end_idx]

                try:
                    arrays[name] = eval(array_str, self.functions)
                except Exception as e:
                    print(f"[!] Could not evaluate {name}: {e}")

        return arrays

    def decode_string_array(self, encoded: list, xor_key: int) -> str:
        """Decode a XOR-encoded string array."""
        return ''.join(chr(v ^ xor_key) for v in encoded)

    def find_xor_key(self, code: str) -> Optional[int]:
        """Find the XOR key (GgS) used for decoding."""
        # Look for GgS definition
        match = re.search(r'GgS\s*=\s*(.+?)$', code, re.MULTILINE)
        if match:
            expr = match.group(1).strip()
            result = self.evaluate_expression(expr)
            if isinstance(result, int):
                return result
        return None

    def deobfuscate_control_flow(self, code: str) -> str:
        """
        Attempt to simplify control flow flattening.

        The pattern is:
            state = initial_value
            while True:
                if state == value1:
                    # do something
                    state = next_value
                    continue
                if state == value2:
                    return result
                if state == value3:
                    break
        """
        # This is a complex transformation - for now, just annotate
        # A full implementation would require AST manipulation

        # Add comments explaining the pattern
        comments = """
# Control Flow Flattening Pattern:
# The obfuscator converts linear code into a state machine:
#   1. A state variable controls execution flow
#   2. while True loop checks state and executes corresponding block
#   3. Each block updates state and continues
#   4. break/return exit the loop
#
# To deobfuscate: trace the state transitions to reconstruct original flow
"""
        return comments + code

    def analyze(self) -> Dict[str, Any]:
        """Perform full analysis of the obfuscated script."""
        with open(self.script_path, 'r') as f:
            code = f.read()

        print(f"[*] Loading functions from {self.script_path}...")
        self.load_functions()
        print(f"    Found {len(self.functions)} functions")

        print("[*] Finding XOR key...")
        xor_key = self.find_xor_key(code)
        print(f"    XOR key (GgS) = {xor_key}")

        print("[*] Extracting arrays...")
        arrays = self.extract_arrays(code)
        for name, arr in arrays.items():
            if isinstance(arr, list) and isinstance(arr[0], list):
                print(f"    {name}: {len(arr)} sub-arrays")
            else:
                print(f"    {name}: {len(arr)} elements")

        print("[*] Decoding strings...")
        decoded = {}
        if xor_key and 'G0gosQu1D' in arrays:
            for i, chunk in enumerate(arrays['G0gosQu1D']):
                decoded[f'chunk_{i}'] = self.decode_string_array(chunk, xor_key)
                print(f"    Chunk {i}: {decoded[f'chunk_{i}']}")

        return {
            'xor_key': xor_key,
            'arrays': arrays,
            'decoded': decoded,
            'functions': list(self.functions.keys()),
        }

    def generate_simplified_script(self) -> str:
        """Generate a simplified version of the script."""
        analysis = self.analyze()

        output = []
        output.append("#!/usr/bin/env python3")
        output.append('"""Deobfuscated script"""')
        output.append("")

        # Add simplified function definitions
        output.append("# Simplified functions (all XOR/ADD operations)")
        output.append("def xor(a, b): return a ^ b")
        output.append("def add(a, b): return a + b")
        output.append("")

        # Add decoded data
        output.append("# Decoded data")
        output.append(f"XOR_KEY = {analysis['xor_key']}")
        output.append("")

        if 'decoded' in analysis:
            output.append("# Decoded chunks")
            output.append("CHUNKS = {")
            for key, value in analysis['decoded'].items():
                output.append(f"    {key!r}: {value!r},")
            output.append("}")

        return '\n'.join(output)


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <obfuscated_script.py>")
        print("\nThis deobfuscator handles Grunt-style Python obfuscation:")
        print("  - XOR-based constant encoding")
        print("  - Control flow flattening")
        print("  - Similar variable name confusion")
        sys.exit(1)

    script_path = sys.argv[1]
    deob = GruntDeobfuscator(script_path)

    print("=" * 60)
    print("Grunt-style Python Deobfuscator")
    print("=" * 60)
    print()

    analysis = deob.analyze()

    print()
    print("=" * 60)
    print("Simplified Script")
    print("=" * 60)
    print()
    print(deob.generate_simplified_script())


if __name__ == '__main__':
    main()
