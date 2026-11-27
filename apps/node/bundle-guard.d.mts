import type { Plugin } from "esbuild";

/** Types of bundle-guard.mjs (an esbuild metafile fits MetafileLike). */
export interface MetafileLike {
  inputs: Record<string, unknown>;
  outputs: Record<string, { imports: readonly { path: string; external?: boolean }[] }>;
}
export declare const NODE_DIR: string;
export declare const API_DIR: string;
export declare const externalNpm: Plugin;
export declare function bundleProblems(metafile: MetafileLike, workingDir?: string): string[];
