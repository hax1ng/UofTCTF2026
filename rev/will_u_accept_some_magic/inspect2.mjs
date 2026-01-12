import { WASI } from 'wasi';
import fs from 'node:fs';
import url from 'node:url';

// Create a WASI instance without running the program
const wasmBuffer = fs.readFileSync(url.fileURLToPath(import.meta.resolve('./program.wasm')));

// Parse WASM to find data section
console.log("=== Parsing WASM binary ===");

// Look for data section
let offset = 8; // Skip magic + version
while (offset < wasmBuffer.length - 10) {
    const sectionId = wasmBuffer[offset];
    let size = 0;
    let sizeLen = 1;
    let b = wasmBuffer[offset + 1];
    size = b & 0x7f;
    while (b >= 0x80) {
        b = wasmBuffer[offset + sizeLen + 1];
        size |= (b & 0x7f) << (7 * sizeLen);
        sizeLen++;
    }

    if (sectionId === 11) { // Data section
        console.log("Found data section at 0x" + offset.toString(16) + ", size=" + size);

        const dataStart = offset + 1 + sizeLen;
        const dataSection = wasmBuffer.slice(dataStart, dataStart + Math.min(size, 10000));

        // Search for 30-char sequences of printable ASCII
        console.log("\nSearching for 30-char sequences...");
        for (let i = 0; i < dataSection.length - 30; i++) {
            let allPrintable = true;
            let text = '';
            for (let j = 0; j < 30; j++) {
                const c = dataSection[i + j];
                if (c >= 0x20 && c <= 0x7e) {
                    text += String.fromCharCode(c);
                } else {
                    allPrintable = false;
                    break;
                }
            }
            if (allPrintable) {
                // Filter out obvious library strings
                const lower = text.toLowerCase();
                if (!lower.includes('kotlin') && !lower.includes('exception') &&
                    !lower.includes('error') && !lower.includes('valid') &&
                    !lower.includes('array') && !lower.includes('string') &&
                    !lower.includes('memory') && !lower.includes('scope') &&
                    !lower.includes('alloc')) {
                    console.log("  0x" + (dataStart + i).toString(16) + ": '" + text + "'");
                }
            }
        }
        break;
    }

    offset += 1 + sizeLen + size;
}

// Also check the code section for embedded string-like data
console.log("\n=== Checking for encoded data ===");

// XOR decode attempt
const xorKeys = [0x42, 0x55, 0xAA, 0x13, 0x37];
for (const key of xorKeys) {
    for (let start = 0; start < wasmBuffer.length - 30; start += 1000) {
        let text = '';
        let allPrintable = true;
        for (let j = 0; j < 30; j++) {
            const c = wasmBuffer[start + j] ^ key;
            if (c >= 0x20 && c <= 0x7e) {
                text += String.fromCharCode(c);
            } else {
                allPrintable = false;
                break;
            }
        }
        if (allPrintable && text.length === 30) {
            console.log("  XOR 0x" + key.toString(16) + " at 0x" + start.toString(16) + ": '" + text + "'");
        }
    }
}

console.log("\nDone");
