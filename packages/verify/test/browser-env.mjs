// Preload for test/portable.test.ts: make a Node process look like a browser to the code under test.
// `Buffer` is gone and every Node built-in import (node:* or bare "zlib", "crypto", ...) is refused.
import { builtinModules, registerHooks } from "node:module";

const builtins = new Set(builtinModules);
registerHooks({
  resolve(specifier, context, next) {
    if (specifier.startsWith("node:") || builtins.has(specifier.split("/")[0])) {
      throw new Error(`browser env: Node built-in "${specifier}" is not available`);
    }
    return next(specifier, context);
  },
});
delete globalThis.Buffer;
