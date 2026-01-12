import { WASI } from 'wasi';
import { argv, env } from 'node:process';
import fs from 'node:fs';
import url from 'node:url';

const wasi = new WASI({ version: 'preview1', args: argv, env });

const wasmBuffer = fs.readFileSync(url.fileURLToPath(import.meta.resolve('./program.wasm')));
const wasmModule = new WebAssembly.Module(wasmBuffer);
const wasmInstance = new WebAssembly.Instance(wasmModule, wasi.getImportObject());

wasi.initialize(wasmInstance);

const exports = wasmInstance.exports;

// List all exports
console.log("=== Exports ===");
for (const name of Object.keys(exports)) {
    console.log("  " + name);
}

// Try to read memory if available
if (exports.memory) {
    const mem = new Uint8Array(exports.memory.buffer);
    console.log("\n=== Memory info ===");
    console.log("  Size: " + mem.length + " bytes");

    // Look for printable strings
    console.log("\n=== Searching for password-like strings in memory ===");
    let current = '';
    let start = -1;

    for (let i = 0; i < Math.min(mem.length, 100000); i++) {
        const c = mem[i];
        if (c >= 0x20 && c <= 0x7e) {
            if (start < 0) start = i;
            current += String.fromCharCode(c);
        } else {
            if (current.length >= 25 && current.length <= 35) {
                console.log("  0x" + start.toString(16) + ": '" + current + "'");
            }
            current = '';
            start = -1;
        }
    }
}

console.log("\n=== Done ===");
