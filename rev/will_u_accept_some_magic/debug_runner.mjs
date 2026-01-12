import { WASI } from 'wasi';
import fs from 'node:fs';
import url from 'node:url';
import { stdin, stdout } from 'node:process';

// Enable debugging
process.env.NODE_OPTIONS = '--experimental-wasm-gc --inspect';

const wasi = new WASI({
    version: 'preview1',
    args: ['runner.mjs'],
    env: process.env,
    stdin: stdin.fd,
    stdout: stdout.fd,
    stderr: stdout.fd,
});

const wasmBuffer = fs.readFileSync(url.fileURLToPath(import.meta.resolve('./program.wasm')));

// Create custom imports that log calls
const originalImports = wasi.getImportObject();
const wrappedImports = { ...originalImports };

// Log WASI calls
for (const [module, funcs] of Object.entries(originalImports)) {
    wrappedImports[module] = {};
    for (const [name, func] of Object.entries(funcs)) {
        wrappedImports[module][name] = (...args) => {
            console.error(`[WASI] ${module}.${name}(${args.map(a => typeof a === 'bigint' ? a.toString() : JSON.stringify(a)).join(', ')})`);
            const result = func(...args);
            console.error(`  -> ${result}`);
            return result;
        };
    }
}

const wasmModule = new WebAssembly.Module(wasmBuffer);
const wasmInstance = new WebAssembly.Instance(wasmModule, wrappedImports);

// Get exports
console.error('Exports:', Object.keys(wasmInstance.exports));

wasi.start(wasmInstance);
