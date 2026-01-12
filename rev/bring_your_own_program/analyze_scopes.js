// Analyze the scope hierarchy

// F0 reads absolute paths (can read /flag.txt!)
// F1 reads relative paths from /data/public only

// Scope hierarchy:
// F5 (parent: null)
//   - key 10 (y.e): F1 function (relative file reader)
//   - key 0 (F4): F0 function (absolute file reader) <-- NOT accessible directly!
//
// F6 (parent: F5)
//   - key 11 (y.f): "io/3.0.0" version string
//
// F7 (parent: F6)
//   - empty, just frozen
//
// F9 = 'caps' global:
//   - key 1 (y.a): F2 (String conversion)
//   - key 2 (y.b): F8 (math object with key 4: Math.pow)
//   - key 3 (y.c): F7 (IO chain)

// When accessing F7[10], it traverses: F7 -> F6 -> F5, finds F1 at F5
// Key 0 is NOT in allowed set A = {1, 2, 3, 4, 10, 11}

// VULNERABILITY: Inline Cache Confusion
// 1. GET_METHOD on F7 with key 10:
//    - Traverses F7->F6->F5, finds F1 at slot index 0 in F5.sl
//    - Cache stores: {shape: F7.sh.id, key: 10, version: X, depth: 2, slot_index: 0}
//
// 2. OPTIMIZE F7 with key 10:
//    - FG(F7, 10) traverses and marks F7 as touched (F7.h = true)
//    - Property found at F5, so F5 is converted to dynamic mode
//    - F5.sl is SORTED BY KEY: [F0, F1] since key 0 < key 10
//    - Since F5.h is FALSE (we only touched F7), version doesn't increment!
//
// 3. GET_METHOD again on F7 with key 10:
//    - Cache hit! Shape matches (F7), key matches (10), version matches!
//    - Uses cached slot_index=0, but now F5.sl[0] = F0 (absolute reader)!
//    - We get F0 instead of F1!

console.log("Vulnerability analysis:");
console.log("- F5 has F1 at key 10 (slot 0) and F0 at key 0 (slot 1)");
console.log("- After OPTIMIZE, slots are reordered: F0 at slot 0, F1 at slot 1");
console.log("- Cache still points to slot 0, so we get F0!");
console.log("");
console.log("Exploit plan:");
console.log("1. Load 'caps' global");
console.log("2. Get property 3 to get F7 (IO object)");
console.log("3. GET_METHOD r1[10] - primes cache with slot 0");
console.log("4. OPTIMIZE r1[10] - reorders F5.sl without incrementing version");
console.log("5. GET_METHOD r1[10] - cache hit, gets F0 instead of F1!");
console.log("6. Call F0 with '/flag.txt'");
console.log("7. Return result");
