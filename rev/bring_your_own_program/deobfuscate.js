// Let me evaluate the obfuscated constants

// Evaluate the constant expressions
const Z = 0x1*-0x1478+0x56f+0x1f09;
console.log("Z (max file size):", Z);

const a = {};
a['r']=0x40; a['c']=0x80; a['b']=0x4000; a['s']=0x927c0; a['sl']=0x200; a['ln']=0x3d090; a['a']=0x8; a['ic']=0x4;
console.log("Config:", JSON.stringify(a, null, 2));

const y = {};
y['a']=0x1; y['b']=0x2; y['c']=0x3; y['d']=0x4; y['e']=0xa; y['f']=0xb;
console.log("Property keys (y):", JSON.stringify(y));

const A = new Set([y['a'],y['b'],y['c'],y['d'],y['e'],y['f']]);
console.log("Allowed property keys (A):", [...A]);

const u = {};
u['a']=0x1; u['b']=0x2; u['c']=0x20; u['d']=0x21; u['e']=0x30; u['f']=0x31; u['g']=0x32; u['h']=0x60; u['i']=0x61; u['j']=0x40; u['k']=0x70;
console.log("Opcodes (u):", JSON.stringify(u));

// Type bytes in constant parsing
const TYPE_FLOAT64 = -0x1e*-0x14b+0x1979*-0x1+0xc*-0x11c;
const TYPE_STRING = 0x2*-0x72b+-0x1241+0x2099;
console.log("TYPE_FLOAT64:", TYPE_FLOAT64);
console.log("TYPE_STRING:", TYPE_STRING);

// F4 constant (key for absolute file reader)
const F4 = -0x7*-0x18d+-0x15d*-0x2+-0xd95;
console.log("F4 (absolute reader key):", F4);
