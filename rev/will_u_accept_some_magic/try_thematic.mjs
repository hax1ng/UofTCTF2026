import { spawn } from 'node:child_process';

async function testPassword(password) {
    return new Promise((resolve) => {
        const child = spawn('node', ['runner.mjs'], {
            cwd: '/home/kali/Downloads/UofTCTF2026/rev/will_u_accept_some_magic',
            stdio: ['pipe', 'pipe', 'pipe']
        });
        let output = '';
        child.stdout.on('data', (data) => { output += data.toString(); });
        child.stderr.on('data', (data) => { output += data.toString(); });
        setTimeout(() => { child.kill(); resolve(output); }, 2000);
        child.stdin.write(password + '\n');
        child.stdin.end();
    });
}

// Thematic passwords based on hints
const passwords = [
    // Challenge title variations (30 chars)
    "Will U Accept Some Magic? Yes!",
    "will_u_accept_some_magic??????",
    "WillUAcceptSomeMagic?Yes!!!!  ",
    "WillYouAcceptSomeMagic???????",

    // WASM GC theme (30 chars)
    "wasmgc_is_magic_no_heap_needed",
    "garbage_collection_is_magical!",
    "where_did_my_heap_go?_to_wasm!",
    "kotlin_wasm_gc_where_is_heap??",
    "no_heap_just_garbage_collected",
    "wasm_gc_proposal_is_the_future",
    "struct_new_ref_cast_array_init",

    // Magic number themes (30 chars)
    "\\0asm\\x01\\x00\\x00\\x00_is_the_magic",
    "0061736d_is_wasm_magic_number!",
    "WASM_MAGIC_NUMBER_0x0061736D!!",

    // Kotlin themes
    "kotlin_compiles_to_wasm_gc!!!!",
    "kotlinx_wasm_gc_no_linear_mem!",

    // Numbers/special (30 chars)
    "123456789012345678901234567890",
    "abcdefghijklmnopqrstuvwxyz1234",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234",
    " !\"#$%&'()*+,-./0123456789:;<",
    "!\"#$%&'()*+,-./0123456789:;<=",
    "\"#$%&'()*+,-./0123456789:;<=>",
];

for (const pw of passwords) {
    if (pw.length !== 30) continue;
    const output = await testPassword(pw);
    const result = output.includes('Password: CORRECT') ? 'CORRECT' :
                   output.includes('INCORRECT') ? 'INCORRECT' : 'UNKNOWN';
    console.log(`${result.padEnd(10)} "${pw}"`);
    if (result === 'CORRECT') {
        console.log(`\n*** FLAG: uoftctf{${pw}} ***`);
        break;
    }
}
