import { WASI } from 'wasi';
import { argv, env, stdin } from 'node:process';
import fs from 'node:fs';
import url from 'node:url';
import { spawn } from 'node:child_process';

const passwords = [
    "will_u_accept_some_magic?!!!!",
    "WillUAcceptSomeMagic!!!!!!!!!!",
    "accept_some_magic_please!!!!!",
    "kotlin_wasm_gc_is_magical!!!!!",
    "123456789012345678901234567890",
    "4B&@-will_u_accept_magic!!!!!",
    "accept_the_magic_will_you????",
    "WILLUACCEPTSOMEMAGICWILLUWILL",
    "will_u_accept?magic!kotlin_gc",
    "4B&@-0123456789ABCDEFGHIJ01234",
    // Based on the charset found (space through ?)
    // If indices are 0-29 for chars, maybe it's sequential
    ' !"#$%&\'()*+,-./0123456789:;',
    '!"#$%&\'()*+,-./0123456789:;<',
    "0123456789ABCDEFGHIJ0123456789",
];

async function testPassword(password) {
    return new Promise((resolve) => {
        const child = spawn('node', ['runner.mjs'], {
            cwd: '/home/kali/Downloads/UofTCTF2026/rev/will_u_accept_some_magic',
            stdio: ['pipe', 'pipe', 'pipe']
        });

        let output = '';
        child.stdout.on('data', (data) => { output += data.toString(); });
        child.stderr.on('data', (data) => { output += data.toString(); });

        setTimeout(() => {
            child.kill();
            resolve(output);
        }, 2000);

        child.stdin.write(password + '\n');
        child.stdin.end();
    });
}

async function main() {
    for (const pw of passwords) {
        const output = await testPassword(pw);
        const result = output.includes('Password: CORRECT') ? 'CORRECT' :
                       output.includes('INCORRECT') ? 'INCORRECT' : 'UNKNOWN';
        console.log(`${result.padEnd(10)} - "${pw}" (${pw.length} chars)`);

        if (result === 'CORRECT') {
            console.log('\n*** FOUND PASSWORD ***');
            console.log(`Flag: uoftctf{${pw}}`);
            break;
        }
    }
}

main();
