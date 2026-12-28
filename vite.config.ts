import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { socraticHintApiPlugin } from "./vite.socratic-plugin";

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss(), socraticHintApiPlugin()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("/src/data/modules/")) {
            return "lesson-content";
          }

          // Monaco is about 930 kB gzipped. A named chunk also collects shared
          // helpers, so index.html would preload it on every page. Let Rollup
          // split it into the lab's own async chunk.
          if (
            id.includes("/node_modules/monaco-editor/") ||
            id.includes("/node_modules/@monaco-editor/")
          ) {
            return undefined;
          }

          if (id.includes("/node_modules/framer-motion/")) {
            return "motion-vendor";
          }

          if (
            id.includes("/node_modules/react-router/") ||
            id.includes("/node_modules/react-router-dom/")
          ) {
            return "router-vendor";
          }

          if (
            id.includes("/node_modules/react/") ||
            id.includes("/node_modules/react-dom/") ||
            id.includes("/node_modules/scheduler/")
          ) {
            return "react-vendor";
          }

          if (
            id.includes("/node_modules/react-markdown/") ||
            id.includes("/node_modules/unified/") ||
            id.includes("/node_modules/remark-") ||
            id.includes("/node_modules/rehype-")
          ) {
            return "markdown-vendor";
          }

          if (id.includes("/node_modules/lucide-react/")) {
            return "icons-vendor";
          }

          // Mermaid and its large dependencies (D3, etc.) must NOT be placed
          // in a named manualChunk. When forced into "mermaid-vendor", Rollup
          // creates a circular static dependency:
          //   vendor  ──→  mermaid-vendor  (for Vite's __vitePreload helper)
          //   mermaid-vendor ──→  vendor   (for dompurify, @mermaid-js/parser)
          // The circular eval order causes `kr (= Array.isArray)` to be
          // undefined when mermaid's init runs → "kr is not a function" crash.
          //
          // Solution: return undefined so Rollup auto-splits these packages
          // into their own async chunk, loaded only when MermaidDiagram renders.
          if (
            id.includes("/node_modules/mermaid") ||
            id.includes("/node_modules/d3") ||
            id.includes("/node_modules/dagre") ||
            id.includes("/node_modules/khroma") ||
            id.includes("/node_modules/cytoscape") ||
            id.includes("/node_modules/lodash-es") ||
            id.includes("/node_modules/elkjs") ||
            id.includes("/node_modules/katex") ||
            id.includes("/node_modules/stylis") ||
            // Mermaid's parser and layout engines and xterm were landing in the
            // eager catch-all vendor chunk (about 2 MB of source on first load).
            id.includes("/node_modules/@mermaid-js") ||
            id.includes("/node_modules/langium") ||
            id.includes("/node_modules/chevrotain") ||
            id.includes("/node_modules/layout-base") ||
            id.includes("/node_modules/cose-base") ||
            id.includes("/node_modules/@upsetjs") ||
            id.includes("/node_modules/roughjs") ||
            id.includes("/node_modules/@xterm")
          ) {
            return undefined; // auto-split async chunk, never eager
          }

          if (id.includes("node_modules")) {
            return "vendor";
          }
        },
      },
    },
  },
});
