// Proper runner that calls _initialize
import { WASI } from 'wasi';
import { argv, env } from 'node:process';
import * as fs from 'node:fs';

const wasi = new WASI({
    version: 'preview1',
    args: argv,
    env,
});

const wasmBuffer = fs.readFileSync('program.wasm');
const wasmModule = new WebAssembly.Module(wasmBuffer);
const wasmInstance = new WebAssembly.Instance(wasmModule, wasi.getImportObject());

wasi.initialize(wasmInstance);
wasmInstance.exports._initialize();
