import { WASI } from 'wasi';
import fs from 'node:fs';
import url from 'node:url';
import { spawn } from 'node:child_process';

async function traceValidation(testPassword) {
    return new Promise((resolve) => {
        // Run with V8 trace flags
        const child = spawn('node', [
            '--experimental-wasm-gc',
            '--trace-wasm',
            'runner.mjs'
        ], {
            cwd: '/home/kali/Downloads/UofTCTF2026/rev/will_u_accept_some_magic',
            stdio: ['pipe', 'pipe', 'pipe'],
            env: { ...process.env }
        });

        let output = '';
        let stderr = '';
        child.stdout.on('data', (data) => { output += data.toString(); });
        child.stderr.on('data', (data) => { stderr += data.toString(); });

        setTimeout(() => {
            child.kill();
            resolve({ output, stderr });
        }, 3000);

        child.stdin.write(testPassword + '\n');
        child.stdin.end();
    });
}

// Test with a known pattern to see comparisons
const testPw = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ1234';
console.log(`Testing: ${testPw}`);

const { output, stderr } = await traceValidation(testPw);
console.log('Output:', output);
// Only show relevant parts of stderr
const lines = stderr.split('\n').filter(l => l.includes('wasm') || l.includes('compare'));
console.log('Trace:', lines.slice(0, 50).join('\n'));
